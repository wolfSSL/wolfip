/* nxp_mcxe_enet.c
 *
 * NXP MCX E247 ethernet driver for wolfIP. Standalone: it programs the ENET
 * MAC and the PHY (clause 22, over MDIO) directly and needs no
 * vendor SDK. Board parameters are in nxp_mcxe_enet_board.h.
 *
 * Build options (see nxp_mcxe_enet.h):
 *   NXP_MCXE_ENET_IRQ          0: polled. 1: receive interrupt. The
 *                              application routes ENET IRQs 74 (receive) and
 *                              75 (error) to nxp_mcxe_enet_irq_handler().
 *   NXP_MCXE_ENET_STATS        count frames and core cycles spent in the
 *                              driver, read with nxp_mcxe_enet_stats_get().
 *   NXP_MCXE_ENET_SYSMPU       give the ENET bus master access to the
 *                              driver's buffers with a system MPU region.
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfIP TCP/IP stack.
 *
 * wolfIP is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfIP is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */
#include <stdint.h>
#include <string.h>

#include "config.h"
#include "wolfip.h"
#include "nxp_mcxe_enet.h"
#include "nxp_mcxe_enet_regs.h"

#if NXP_MCXE_ENET_SYSMPU && (NXP_MCXE_ENET_SYSMPU_RGD < 1 || \
    NXP_MCXE_ENET_SYSMPU_RGD >= SYSMPU_RGD_NUM)
/* 0 is the background region */
#error "NXP_MCXE_ENET_SYSMPU_RGD must be 1 to SYSMPU_RGD_NUM - 1"
#endif
/* The MAC and the pin tables are RMII only */
#if NXP_MCXE_ENET_T1_MII_MODE != -1 && NXP_MCXE_ENET_T1_MII_MODE != 1 && \
    NXP_MCXE_ENET_T1_MII_MODE != 2
#error "NXP_MCXE_ENET_T1_MII_MODE must be -1, 1 or 2"
#endif
#if NXP_MCXE_ENET_T1_MASTER != -1 && NXP_MCXE_ENET_T1_MASTER != 0 && \
    NXP_MCXE_ENET_T1_MASTER != 1
#error "NXP_MCXE_ENET_T1_MASTER must be -1, 0 or 1"
#endif
#if !NXP_MCXE_ENET_T1 && (NXP_MCXE_ENET_T1_MASTER != -1 || \
    NXP_MCXE_ENET_T1_MII_MODE != -1)
#error "NXP_MCXE_ENET_T1_MASTER and _MII_MODE need NXP_MCXE_ENET_T1"
#endif

#define ENET_RX_BD_NUM          8U
#define ENET_TX_BD_NUM          4U
/* Receive buffer size: a multiple of 16 that holds a maximum frame, so
 * every frame fits in one descriptor */
#define ENET_BUF_SIZE           1536U
/* Longest frame on the wire, FCS included (RCR[MAX_FL]) */
#define ENET_MAX_FRAME_LEN      1518U
#define ENET_FCS_LEN            4U
/* Longest frame send() takes: the MAC appends the FCS */
#define ENET_MAX_TX_LEN         (ENET_MAX_FRAME_LEN - ENET_FCS_LEN)
#define ENET_MIN_FRAME_LEN      60U
#define ENET_MDC_HZ             2500000U

#define PHY_LINK_POLL_US        10000U
#define PHY_LINK_POLLS          500U    /* 5 seconds */

#define MDIO_TIMEOUT_US         1000U
#define ENET_RESET_TIMEOUT_US   1000U
#define RX_BD_SNAPSHOT_TRIES    4U

/* Frame buffers. The RM asks for 16-byte alignment, but the enet dma gets
 * stuck with receive FIFO overflow (UDP flood at line rate).
 * 32 seems to work, but using 64 like other nxp enets */
#define ENET_BUF_ALIGN          __attribute__((aligned(64)))
/* Keeps every buffer of the arrays below aligned */
typedef char enet_buf_size_check[((ENET_BUF_SIZE % 64U) == 0U) ? 1 : -1];
/* wolfIP must reject a frame that eth_send() would not take before it queues
 * it: a queued packet-socket frame is retried until it is sent */
typedef char enet_link_mtu_check[(LINK_MTU <= ENET_MAX_TX_LEN) ? 1 : -1];

/* Legacy buffer descriptor, little-endian with ECR[DBSWP] set */
struct enet_bd {
    volatile uint16_t length;
    volatile uint16_t control;
    volatile uint32_t buffer;
};

/* Everything the ENET bus master reads or writes, in one block so a single
 * system MPU region covers it. The buffers come first and keep the 64-byte
 * alignment; the descriptors after them are 16-byte aligned. It must be in
 * memory outside the code cache (SRAM_U). */
struct enet_dma_mem {
    uint8_t rx_buf[ENET_RX_BD_NUM][ENET_BUF_SIZE];
    uint8_t tx_buf[ENET_TX_BD_NUM][ENET_BUF_SIZE];
    struct enet_bd rx_bd[ENET_RX_BD_NUM];
    struct enet_bd tx_bd[ENET_TX_BD_NUM];
} ENET_BUF_ALIGN;

static struct enet_dma_mem g_dma;

static uint32_t g_rx_idx;
static uint32_t g_tx_idx;
static int g_running;
/* Set when an MDIO transfer times out: later ones fail at once, so the
 * PHY waits (MDIO_TIMEOUT polls) cannot each wait for the timeout. Cleared
 * by nxp_mcxe_enet_init(). */
static int g_mdio_failed;
static int g_phy_addr = -1;
#if NXP_MCXE_ENET_T1
static int g_phy_t1;
#endif
static uint8_t g_mac[6];
static int g_speed100;
static int g_full;

#if NXP_MCXE_ENET_IRQ
static volatile uint32_t g_rx_pending;
static volatile uint32_t g_bus_error_pending;
#endif
static volatile uint32_t g_bus_errors;
#if NXP_MCXE_ENET_STATS
static struct nxp_mcxe_enet_stats g_stats;
#endif

static uint32_t core_clock_hz(void)
{
    uint32_t csr = SCG_CSR;
    uint32_t cfg;
    uint32_t src;

    switch (SCG_CSR_SCS(csr)) {
        case SCG_SCS_SOSC:
            src = NXP_MCXE_ENET_SOSC_HZ;
            break;
        case SCG_SCS_SIRC:
            src = ((SCG_SIRCCFG & SCG_SIRCCFG_RANGE) != 0U) ?
                  8000000U : 2000000U;
            break;
        case SCG_SCS_SPLL:
            cfg = SCG_SPLLCFG;
            src = (NXP_MCXE_ENET_SOSC_HZ / (SCG_SPLLCFG_PREDIV(cfg) + 1U)) *
                  (SCG_SPLLCFG_MULT(cfg) + 16U) / 2U;
            break;
        case SCG_SCS_FIRC:
        default:
            src = 48000000U;
            break;
    }
    return src / (SCG_CSR_DIVCORE(csr) + 1U);
}

/* Core cycles in us microseconds (up to about 38 s at 112 MHz), at the
 * clock the core runs now: the application may change it after init.
 * Whole milliseconds and the rest are scaled apart, so the product stays
 * within 32 bits. */
static uint32_t us_to_cycles(uint32_t us)
{
    uint32_t khz = core_clock_hz() / 1000U;

    return (us / 1000U) * khz + ((us % 1000U) * khz) / 1000U;
}

static void delay_us(uint32_t us)
{
    uint32_t start = DWT_CYCCNT;
    uint32_t ticks = us_to_cycles(us);

    while ((DWT_CYCCNT - start) < ticks) {
    }
}

static int mdio_wait(void)
{
    uint32_t start = DWT_CYCCNT;
    uint32_t ticks = us_to_cycles(MDIO_TIMEOUT_US);

    while ((ENET_EIR & ENET_EIR_MII) == 0U) {
        if ((DWT_CYCCNT - start) >= ticks) {
            g_mdio_failed = 1;
            return -1;
        }
    }
    ENET_EIR = ENET_EIR_MII;
    return 0;
}

/* MDC = core clock / (2 * (MII_SPEED + 1)) <= 2.5 MHz, MDIO hold time
 * >= 10 ns. Set from the clock the core runs now, before each transfer:
 * the application may change the clock after init. MII_SPEED is at least 1
 * (0 turns MDC off). */
static void mdio_clock_set(void)
{
    uint32_t hz = core_clock_hz();
    uint32_t mii_speed;
    uint32_t hold;
    uint32_t mscr;

    mii_speed = (hz + 2U * ENET_MDC_HZ - 1U) / (2U * ENET_MDC_HZ) - 1U;
    if (mii_speed < 1U)
        mii_speed = 1U;
    hold = (10U + 1000000000U / hz - 1U) / (1000000000U / hz);
    mscr = ENET_MSCR_MII_SPEED(mii_speed) |
           ENET_MSCR_HOLDTIME(hold > 0U ? hold - 1U : 0U);
    if (ENET_MSCR != mscr)
        ENET_MSCR = mscr;
}

static int mdio_read(uint8_t phy, uint8_t reg, uint16_t *value)
{
    int ret;

    if (g_mdio_failed)
        return -1;
    mdio_clock_set();
    ENET_EIR = ENET_EIR_MII;
    ENET_MMFR = ENET_MMFR_ST | ENET_MMFR_OP_READ | ENET_MMFR_PA(phy) |
                ENET_MMFR_RA(reg) | ENET_MMFR_TA;
    ret = mdio_wait();
    if (ret == 0)
        *value = (uint16_t)(ENET_MMFR & ENET_MMFR_DATA_MASK);
    return ret;
}

static int mdio_write(uint8_t phy, uint8_t reg, uint16_t value)
{
    if (g_mdio_failed)
        return -1;
    mdio_clock_set();
    ENET_EIR = ENET_EIR_MII;
    ENET_MMFR = ENET_MMFR_ST | ENET_MMFR_OP_WRITE | ENET_MMFR_PA(phy) |
                ENET_MMFR_RA(reg) | ENET_MMFR_TA | value;
    return mdio_wait();
}

/* MDIO accessors for nxp_phy.h. A failed read returns 0xFFFF: "no PHY" to
 * nxp_phy_detect(), "still resetting" to the reset wait, but "complete" to
 * the auto-negotiation wait, so phy_wait_link() checks the link itself. */
static uint16_t phy_read(uint32_t phy, uint32_t reg)
{
    uint16_t value = 0xFFFFU;

    if (mdio_read((uint8_t)phy, (uint8_t)reg, &value) != 0)
        value = 0xFFFFU;
    return value;
}

static int phy_write(uint32_t phy, uint32_t reg, uint16_t value)
{
    return mdio_write((uint8_t)phy, (uint8_t)reg, value);
}

/* Shared clause-22 PHY bring-up (nxp_phy_detect, nxp_phy_init). An MDIO read
 * takes about 55 us on the FRDM-MCXE247, so 90000 polls bound its reset and
 * auto-negotiation waits to about 5 s. */
#define NXP_PHY_HELPERS
#define NXP_MDIO_READ           phy_read
#define NXP_MDIO_WRITE          phy_write
#ifndef MDIO_TIMEOUT
#define MDIO_TIMEOUT            90000U
#endif
#include "../common/nxp_phy.h"

#define PHY_ANLPAR              0x05U
#define ANAR_100FD              0x0100U
#define ANAR_100HD              0x0080U
#define ANAR_10FD               0x0040U
#define ANAR_10HD               0x0020U
#define ANAR_SPEEDS             (ANAR_100FD | ANAR_100HD | ANAR_10FD | \
                                 ANAR_10HD)

/* Microchip LAN87xx with the special control/status register holding the
 * speed the PHY resolved: ID1 is the OUI, ID2 bits 15:4 the OUI rest and the
 * model (bits 3:0 the revision) */
#define PHY_ID1_MICROCHIP       0x0007U
#define PHY_ID2_MODEL_MASK      0xFFF0U
#define PHY_ID2_LAN8710_8720    0xC0F0U
#define PHY_ID2_LAN8740         0xC110U
#define PHY_ID2_LAN8741         0xC120U
#define PHY_ID2_LAN8742         0xC130U
#define PHY_LAN87XX_PSCSR       0x1FU
#define PSCSR_SPEED_MASK        0x001CU
#define PSCSR_SPEED_100         0x0008U
#define PSCSR_FULL              0x0010U

/* Speed and duplex when the link partner advertised nothing in common:
 * it does not auto-negotiate, and the PHY linked by parallel detection,
 * which finds the speed only and leaves ANLPAR without it. A LAN87xx
 * reports what it resolved; for another PHY assume 100 Mbit/s, and half
 * duplex as IEEE 802.3 parallel detection does. */
static void phy_parallel_detect(uint8_t phy, int *speed100, int *full)
{
    uint16_t id1;
    uint16_t id2;
    uint16_t pscsr;

    *speed100 = 1;
    *full = 0;
    if (mdio_read(phy, PHY_ID1, &id1) == 0 &&
            mdio_read(phy, PHY_ID2, &id2) == 0 &&
            id1 == PHY_ID1_MICROCHIP &&
            ((id2 & PHY_ID2_MODEL_MASK) == PHY_ID2_LAN8710_8720 ||
             (id2 & PHY_ID2_MODEL_MASK) == PHY_ID2_LAN8740 ||
             (id2 & PHY_ID2_MODEL_MASK) == PHY_ID2_LAN8741 ||
             (id2 & PHY_ID2_MODEL_MASK) == PHY_ID2_LAN8742) &&
            mdio_read(phy, PHY_LAN87XX_PSCSR, &pscsr) == 0 &&
            (pscsr & PSCSR_SPEED_MASK) != 0U) {
        *speed100 = ((pscsr & PSCSR_SPEED_100) != 0U);
        *full = ((pscsr & PSCSR_FULL) != 0U);
    }
}

#if NXP_MCXE_ENET_T1
/* NXP TJA110x 100BASE-T1 PHYs (TJA1101 data sheet): no auto-negotiation,
 * always 100 Mbit/s full duplex. ID1 and ID2 bits 15:10 are the OUI part of
 * the PHY ID they share (TJA1100 0x0180DC4x, TJA1101 0x0180DD0x). */
#define PHY_ID1_NXP_T1          0x0180U
#define PHY_ID2_OUI_MASK        0xFC00U
#define PHY_ID2_NXP_T1          0xDC00U
#define PHY_ID2_TJA1100         0xDC40U
#define T1_EXT_CTRL             17U
#define T1_CONFIG1              18U
#define T1_COMM_STATUS          23U
#define T1_GEN_STATUS           24U
#define T1_COMMON_CONFIG        27U
#define T1_EXT_LINK_CONTROL     0x8000U
#define T1_EXT_POWER_MODE_MASK  0x7800U
#define T1_EXT_POWER_NORMAL     0x1800U
#define T1_EXT_POWER_STANDBY    0x6000U
#define T1_EXT_CONFIG_EN        0x0004U
#define T1_CONFIG1_MASTER       0x8000U
#define T1_CONFIG1_AUTO_OP_1100 0x4000U
#define T1_CONFIG1_MII_MODE_MASK 0x0300U
#define T1_CONFIG1_MII_MODE_SHIFT 8U
#define T1_COMMON_AUTO_OP       0x8000U
#define T1_COMMON_CLK_MODE_MASK 0x3000U
#define T1_COMMON_CLK_REF_IN    0x3000U /* CLK_MODE 3: 50 MHz REF_CLK in */
/* CLK_MODE 0 is the 25 MHz crystal with no clock output */
#define T1_COMM_LINK_UP         0x8000U
#define T1_GEN_PLL_LOCKED       0x4000U
#define T1_PLL_POLLS            100U    /* 100 x 100 us */
#define T1_PLL_POLL_US          100U
#define T1_INIT_US              2000U   /* tinit(PHY), standby to normal */

#define T1_NONE                 0
#define T1_TJA1100              1
#define T1_TJA1101              2       /* or TJA1102 */

/* Returns T1_NONE, or the TJA110x register layout of the PHY */
static int phy_t1_type(uint8_t phy)
{
    uint16_t id1;
    uint16_t id2;

    if (mdio_read(phy, PHY_ID1, &id1) != 0 ||
            mdio_read(phy, PHY_ID2, &id2) != 0 ||
            id1 != PHY_ID1_NXP_T1 ||
            (id2 & PHY_ID2_OUI_MASK) != PHY_ID2_NXP_T1) {
        return T1_NONE;
    }
    if ((id2 & PHY_ID2_MODEL_MASK) == PHY_ID2_TJA1100)
        return T1_TJA1100;
    return T1_TJA1101;
}

/* Read-modify-write a TJA110x register. 0xFFFF is a PHY that did not
 * answer: do not write it back. */
static int phy_t1_modify(uint8_t phy, uint8_t reg, uint16_t clear,
                         uint16_t set)
{
    uint16_t val = 0;
    int ret;

    ret = mdio_read(phy, reg, &val);
    if (ret == 0 && val == 0xFFFFU)
        ret = -1;
    if (ret == 0)
        ret = mdio_write(phy, reg, (uint16_t)((val & ~clear) | set));
    return ret;
}

/* TJA1101 or TJA1102 common configuration: managed operation, and a clock
 * mode that matches NXP_MCXE_ENET_T1_MII_MODE. Mode 2 needs the crystal,
 * so it replaces only the 50 MHz input mode, which has none. */
static int phy_t1_common_config(uint8_t phy)
{
    uint16_t val = 0;
    int ret;

    ret = mdio_read(phy, T1_COMMON_CONFIG, &val);
    if (ret == 0 && val == 0xFFFFU)
        ret = -1;
    if (ret == 0) {
        val = (uint16_t)(val & ~T1_COMMON_AUTO_OP);
#if NXP_MCXE_ENET_T1_MII_MODE == 1
        val = (uint16_t)((val & ~T1_COMMON_CLK_MODE_MASK) |
                         T1_COMMON_CLK_REF_IN);
#elif NXP_MCXE_ENET_T1_MII_MODE == 2
        if ((val & T1_COMMON_CLK_MODE_MASK) == T1_COMMON_CLK_REF_IN)
            val = (uint16_t)(val & ~T1_COMMON_CLK_MODE_MASK);
#endif
        ret = mdio_write(phy, T1_COMMON_CONFIG, val);
    }
    return ret;
}

/* Take a TJA110x to managed operation, configure it in standby, then bring
 * it to normal mode with the link enabled. The role and the xMII mode stay
 * as strapped unless NXP_MCXE_ENET_T1_MASTER or NXP_MCXE_ENET_T1_MII_MODE
 * set them. Returns 0, or -1 on an MDIO error, a PHY that does not answer
 * or a PLL that does not lock. */
static int phy_t1_init(uint8_t phy, int type)
{
    uint16_t cfg1_clear = 0;
    uint16_t cfg1_set = 0;
    uint16_t val = 0;
    uint32_t polls;
    int ret;

    /* POWER_MODE 0 is no change: writing back a read-only mode (Silent,
     * Sleep) is a CONTROL_ERR */
    ret = phy_t1_modify(phy, T1_EXT_CTRL, T1_EXT_POWER_MODE_MASK,
                        T1_EXT_CONFIG_EN);
    /* Host configuration is ignored in autonomous operation (AUTO_OP) */
    if (ret == 0 && type == T1_TJA1100) {
        ret = phy_t1_modify(phy, T1_CONFIG1, T1_CONFIG1_AUTO_OP_1100, 0U);
    }
    else if (ret == 0) {
        ret = phy_t1_common_config(phy);
    }
    if (ret == 0) {
        ret = phy_t1_modify(phy, T1_EXT_CTRL,
                            T1_EXT_POWER_MODE_MASK | T1_EXT_LINK_CONTROL,
                            T1_EXT_POWER_STANDBY);
    }
#if NXP_MCXE_ENET_T1_MASTER >= 0
    cfg1_clear |= T1_CONFIG1_MASTER;
    if (NXP_MCXE_ENET_T1_MASTER != 0)
        cfg1_set |= T1_CONFIG1_MASTER;
#endif
#if NXP_MCXE_ENET_T1_MII_MODE >= 0
    cfg1_clear |= T1_CONFIG1_MII_MODE_MASK;
    cfg1_set |= (uint16_t)((NXP_MCXE_ENET_T1_MII_MODE <<
                            T1_CONFIG1_MII_MODE_SHIFT) &
                           T1_CONFIG1_MII_MODE_MASK);
#endif
    if (ret == 0 && cfg1_clear != 0U)
        ret = phy_t1_modify(phy, T1_CONFIG1, cfg1_clear, cfg1_set);
    if (ret == 0) {
        ret = phy_t1_modify(phy, T1_EXT_CTRL, T1_EXT_POWER_MODE_MASK,
                            T1_EXT_POWER_NORMAL);
    }
    for (polls = 0; ret == 0 && polls < T1_PLL_POLLS; polls++) {
        ret = mdio_read(phy, T1_GEN_STATUS, &val);
        /* 0xFFFF is a PHY that did not answer, not a lock */
        if (ret == 0 && val != 0xFFFFU && (val & T1_GEN_PLL_LOCKED) != 0U)
            break;
        delay_us(T1_PLL_POLL_US);
    }
    if (ret == 0 && polls == T1_PLL_POLLS)
        ret = -1;
    /* The PLL can lock before the PHY is ready for a link */
    if (ret == 0)
        delay_us(T1_INIT_US);
    if (ret == 0) {
        ret = phy_t1_modify(phy, T1_EXT_CTRL, T1_EXT_CONFIG_EN,
                            T1_EXT_LINK_CONTROL);
    }
    return ret;
}

/* 1 when a TJA110x reports the link up; LINK_STATUS in the BMSR only
 * means the receiver is synchronized */
static int phy_t1_link(uint8_t phy)
{
    uint16_t comm = 0;

    return (mdio_read(phy, T1_COMM_STATUS, &comm) == 0 &&
            comm != 0xFFFFU && (comm & T1_COMM_LINK_UP) != 0U);
}
#endif /* NXP_MCXE_ENET_T1 */

/* Copy a frame between a ring buffer and a wolfIP buffer */
static void frame_copy(uint8_t *dst, const uint8_t *src, uint32_t len)
{
#if NXP_MCXE_ENET_STATS
    uint32_t start = DWT_CYCCNT;
#endif

    memcpy(dst, src, len);
#if NXP_MCXE_ENET_STATS
    g_stats.copy_cycles += DWT_CYCCNT - start;
#endif
}

struct enet_pin {
    uint8_t port;
    uint8_t pin;
    uint8_t mux;
    uint8_t flags;
};

/* Mux the board's ENET pins (nxp_mcxe_enet_board.h) and pulse the PHY
 * reset. */
static void enet_pins_init(void)
{
    static const struct enet_pin pins[] = { NXP_MCXE_ENET_PINS };
    const struct enet_pin *p;
    uint32_t pcr;
    uint32_t i;

    for (i = 0; i < sizeof(pins) / sizeof(pins[0]); i++) {
        p = &pins[i];
        PCC_PORT(p->port) |= PCC_CGC;
        pcr = PORT_PCR_MUX(p->mux);
        if ((p->flags & NXP_MCXE_PIN_DSE) != 0U)
            pcr |= PORT_PCR_DSE;
        PORT_PCR(p->port, p->pin) = pcr;
        if ((p->flags & NXP_MCXE_PIN_GPIO_OUT) != 0U)
            GPIO_PDDR(p->port) |= (1UL << p->pin);
    }

#if NXP_MCXE_ENET_PHY_RESET
    PCC_PORT(NXP_MCXE_ENET_PHY_RESET_PORT) |= PCC_CGC;
    PORT_PCR(NXP_MCXE_ENET_PHY_RESET_PORT, NXP_MCXE_ENET_PHY_RESET_PIN) =
        PORT_PCR_MUX(1);
    GPIO_PCOR(NXP_MCXE_ENET_PHY_RESET_PORT) =
        (1UL << NXP_MCXE_ENET_PHY_RESET_PIN);
    GPIO_PDDR(NXP_MCXE_ENET_PHY_RESET_PORT) |=
        (1UL << NXP_MCXE_ENET_PHY_RESET_PIN);
    delay_us(NXP_MCXE_ENET_PHY_RESET_US);
    GPIO_PSOR(NXP_MCXE_ENET_PHY_RESET_PORT) =
        (1UL << NXP_MCXE_ENET_PHY_RESET_PIN);
    delay_us(NXP_MCXE_ENET_PHY_RESET_US);
#endif
}

#if NXP_MCXE_ENET_SYSMPU
/* Let the ENET bus master read and write g_dma, and nothing else, through
 * one system MPU region descriptor. Regions add access, so the other
 * masters' fields grant nothing here: their supervisor setting "same as
 * user" with no user access. The MPU itself stays enabled. */
static void enet_mpu_init(void)
{
    const uint32_t rgd = NXP_MCXE_ENET_SYSMPU_RGD;
    uint32_t start = (uint32_t)(uintptr_t)&g_dma;

    SYSMPU_RGD_WORD(rgd, 0) = start;
    SYSMPU_RGD_WORD(rgd, 1) = start + (uint32_t)sizeof(g_dma) - 1U;
    SYSMPU_RGD_WORD(rgd, 2) =
        SYSMPU_SM(0U, SYSMPU_SM_AS_UM) | SYSMPU_SM(1U, SYSMPU_SM_AS_UM) |
        SYSMPU_SM(2U, SYSMPU_SM_AS_UM) | SYSMPU_SM(3U, SYSMPU_SM_AS_UM) |
        SYSMPU_UM(3U, SYSMPU_UM_R | SYSMPU_UM_W);
    SYSMPU_RGD_WORD(rgd, 3) = SYSMPU_WORD3_VLD;
    __asm__ volatile ("dsb" ::: "memory");
}
#endif

static void enet_irq_disable(void)
{
    ENET_EIMR = 0U;
    NVIC_ICER(ENET_TX_IRQN / 32U) = (1UL << (ENET_TX_IRQN % 32U));
    NVIC_ICER(ENET_RX_IRQN / 32U) = (1UL << (ENET_RX_IRQN % 32U));
    NVIC_ICER(ENET_ERR_IRQN / 32U) = (1UL << (ENET_ERR_IRQN % 32U));
}

#if NXP_MCXE_ENET_IRQ
static void enet_irq_enable(void)
{
    const uint32_t irqs[2] = { ENET_RX_IRQN, ENET_ERR_IRQN };
    uint32_t i;

    g_rx_pending = 1U;  /* look at the ring once, frames may be waiting */
    ENET_EIR = ENET_EIR_ALL;
    ENET_EIMR = ENET_EIR_RXF | ENET_EIR_EBERR;
    for (i = 0; i < sizeof(irqs) / sizeof(irqs[0]); i++) {
        NVIC_IPR(irqs[i]) = (uint8_t)NXP_MCXE_ENET_IRQ_PRIO;
        NVIC_ICPR(irqs[i] / 32U) = (1UL << (irqs[i] % 32U));
        NVIC_ISER(irqs[i] / 32U) = (1UL << (irqs[i] % 32U));
    }
}

void nxp_mcxe_enet_irq_handler(void)
{
    uint32_t eir = ENET_EIR & ENET_EIMR;

    ENET_EIR = eir;
    if ((eir & ENET_EIR_RXF) != 0U)
        g_rx_pending = 1U;
    if ((eir & ENET_EIR_EBERR) != 0U) {
        g_bus_errors++;
        g_bus_error_pending = 1U;
    }
    __asm__ volatile ("dsb" ::: "memory");
}
#endif

/* Wait for link. Returns 0 with the speed and duplex the PHY negotiated,
 * from the abilities both ends advertised, or -1 without link after 5 s.
 * A failed MDIO read of either advertisement is polled again: its data
 * register does not hold the value. */
static int phy_wait_link(uint8_t phy, int *speed100, int *full)
{
    uint16_t bmsr;
    uint16_t anar;
    uint16_t anlpar;
    uint16_t common;
    uint32_t polls;

    for (polls = 0; polls < PHY_LINK_POLLS; polls++) {
        bmsr = phy_read(phy, PHY_BMSR);
        if (bmsr != 0xFFFFU && (bmsr & BMSR_LINK) != 0U &&
                (bmsr & BMSR_ANEG_COMPLETE) != 0U &&
                mdio_read(phy, PHY_ANAR, &anar) == 0 &&
                mdio_read(phy, PHY_ANLPAR, &anlpar) == 0) {
            common = (uint16_t)(anar & anlpar);
            if ((common & ANAR_SPEEDS) == 0U) {
                phy_parallel_detect(phy, speed100, full);
            }
            else {
                *speed100 = ((common & (ANAR_100FD | ANAR_100HD)) != 0U);
                if (*speed100)
                    *full = ((common & ANAR_100FD) != 0U);
                else
                    *full = ((common & ANAR_10FD) != 0U);
            }
            return 0;
        }
        delay_us(PHY_LINK_POLL_US);
    }
    return -1;
}

/* Bring up an auto-negotiating PHY. Returns 0, -2 if its setup fails or
 * -3 if the link does not come up. */
static int phy_an_start(uint8_t phy, int *speed100, int *full)
{
    /* nxp_phy_init() returns 1 when auto-negotiation has not finished
     * yet: keep waiting for it, and for the link, in phy_wait_link() */
    if (nxp_phy_init((uint32_t)phy) < 0)
        return -2;
    if (phy_wait_link(phy, speed100, full) != 0)
        return -3;
    return 0;
}

#if NXP_MCXE_ENET_T1
/* Bring up a TJA110x and wait up to 5 s for its link: always 100 Mbit/s
 * full duplex. Returns 0, -2 if its setup fails or -3 if the link does
 * not come up. */
static int phy_t1_start(uint8_t phy, int type, int *speed100, int *full)
{
    uint32_t polls;

    if (phy_t1_init(phy, type) != 0)
        return -2;
    for (polls = 0; polls < PHY_LINK_POLLS; polls++) {
        if (phy_t1_link(phy)) {
            *speed100 = 1;
            *full = 1;
            return 0;
        }
        delay_us(PHY_LINK_POLL_US);
    }
    return -3;
}
#endif

static void enet_rings_init(void)
{
    uint32_t i;

    for (i = 0; i < ENET_RX_BD_NUM; i++) {
        g_dma.rx_bd[i].buffer = (uint32_t)(uintptr_t)g_dma.rx_buf[i];
        g_dma.rx_bd[i].length = 0U;
        g_dma.rx_bd[i].control = (uint16_t)(ENET_RXBD_EMPTY |
            ((i == ENET_RX_BD_NUM - 1U) ? ENET_RXBD_WRAP : 0U));
    }
    for (i = 0; i < ENET_TX_BD_NUM; i++) {
        g_dma.tx_bd[i].buffer = (uint32_t)(uintptr_t)g_dma.tx_buf[i];
        g_dma.tx_bd[i].length = 0U;
        g_dma.tx_bd[i].control = (uint16_t)
            ((i == ENET_TX_BD_NUM - 1U) ? ENET_TXBD_WRAP : 0U);
    }
    g_rx_idx = 0U;
    g_tx_idx = 0U;
    __asm__ volatile ("dsb" ::: "memory");
}

static void enet_mac_start(const uint8_t *mac, int speed100, int full)
{
    uint32_t rcr = ENET_RCR_MAX_FL(ENET_MAX_FRAME_LEN) | ENET_RCR_CRCFWD |
                   ENET_RCR_MII_MODE | ENET_RCR_RMII_MODE;

    if (!speed100)
        rcr |= ENET_RCR_RMII_10T;
    if (!full)
        rcr |= ENET_RCR_DRT;
    ENET_RCR = rcr;
    ENET_TCR = full ? ENET_TCR_FDEN : 0U;
    ENET_TACC = 0U;
    ENET_RACC = 0U;
    ENET_TFWR = ENET_TFWR_STRFWD;
    ENET_RSFL = 0U;

    ENET_PALR = ((uint32_t)mac[0] << 24) | ((uint32_t)mac[1] << 16) |
                ((uint32_t)mac[2] << 8) | (uint32_t)mac[3];
    ENET_PAUR = (((uint32_t)mac[4] << 8) | (uint32_t)mac[5]) << 16;
    ENET_IAUR = 0U;
    ENET_IALR = 0U;
    ENET_GAUR = 0U;
    ENET_GALR = 0U;

    enet_rings_init();
    ENET_TDSR = (uint32_t)(uintptr_t)g_dma.tx_bd;
    ENET_RDSR = (uint32_t)(uintptr_t)g_dma.rx_bd;
    ENET_MRBR = ENET_BUF_SIZE;

    ENET_EIR = ENET_EIR_ALL;
#if NXP_MCXE_ENET_IRQ
    enet_irq_enable();
#endif
    ENET_ECR = ENET_ECR_ETHEREN | ENET_ECR_DBSWP;
    ENET_RDAR = ENET_RDAR_RDAR;
}

/* Give the current receive descriptor back to the MAC. */
static void rx_release(uint16_t control)
{
    struct enet_bd *bd = &g_dma.rx_bd[g_rx_idx];

    __asm__ volatile ("dmb" ::: "memory");
    bd->control = (uint16_t)((control & ENET_RXBD_WRAP) | ENET_RXBD_EMPTY);
    __asm__ volatile ("dsb" ::: "memory");
    g_rx_idx = (g_rx_idx + 1U) % ENET_RX_BD_NUM;
    ENET_RDAR = ENET_RDAR_RDAR;
}

/* A bus error clears ECR[ETHEREN] and stops the MAC. Restart it with fresh
 * rings, dropping the frames in them, so the interface does not stay dead. */
static void enet_bus_error_check(void)
{
    uint32_t err;

#if NXP_MCXE_ENET_IRQ
    /* Clear only a flag that was set: one the handler sets between the
     * read and the clear would be lost, and the stopped MAC raises no
     * more interrupts. One set after the read leads to the restart below
     * anyway. */
    err = g_bus_error_pending;
    if (err != 0U)
        g_bus_error_pending = 0U;
#else
    err = ENET_EIR & ENET_EIR_EBERR;
    if (err != 0U) {
        ENET_EIR = ENET_EIR_EBERR;
        g_bus_errors++;
    }
#endif
    if (err != 0U) {
        enet_irq_disable();
        ENET_ECR = 0U;  /* also resets the MAC's descriptor pointers */
        enet_mac_start(g_mac, g_speed100, g_full);
    }
}

/* Read a receive descriptor as one snapshot: control, then length, then
 * control again, retried until the two control reads match
 * (as ENET_GetRxBdSnapshot() in the MCUXpresso driver), so the fields come
 * from one DMA state. Returns 0, or -1 when control keeps changing; the
 * outputs are written only on success. */
static int rx_bd_snapshot(const struct enet_bd *bd, uint16_t *control,
                          uint16_t *length)
{
    uint16_t c1, c2, l;
    uint32_t tries;

    for (tries = 0; tries < RX_BD_SNAPSHOT_TRIES; tries++) {
        c1 = bd->control;
        __asm__ volatile ("dmb" ::: "memory");
        l = bd->length;
        __asm__ volatile ("dmb" ::: "memory");
        c2 = bd->control;
        if (c1 == c2) {
            *control = c1;
            *length = l;
            return 0;
        }
    }
    return -1;
}

static int eth_poll(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    struct enet_bd *bd;
    uint16_t control;
    uint16_t blen;
    uint32_t flen;
    uint32_t n;
    int ret = 0;
    (void)dev;

    /* Stopped by a failed re-init */
    if (!g_running)
        return 0;
    enet_bus_error_check();
#if NXP_MCXE_ENET_IRQ
    if (g_rx_pending == 0U)
        return 0;
#endif
    /* Skip errored frames (FIFO overruns, CRC errors) and look at the next
     * descriptor. wolfIP takes 0 as "ring empty", so returning 0 for a bad
     * frame would leave the rest of a full ring for the next poll; under a
     * flood the MAC then fills each freed descriptor with another overrun
     * fragment and the ring never drains. */
    for (n = 0; n < ENET_RX_BD_NUM && ret == 0; n++) {
        bd = &g_dma.rx_bd[g_rx_idx];
        /* Still changing: look again at the next poll (g_rx_pending stays
         * set) */
        if (rx_bd_snapshot(bd, &control, &blen) != 0)
            break;
#if NXP_MCXE_ENET_IRQ
        if ((control & ENET_RXBD_EMPTY) != 0U) {
            /* Ring drained: wait for the next receive interrupt. Look
             * again after clearing, in case a frame landed in between. */
            g_rx_pending = 0U;
            __asm__ volatile ("dmb" ::: "memory");
            if (rx_bd_snapshot(bd, &control, &blen) != 0 ||
                    (control & ENET_RXBD_EMPTY) == 0U)
                g_rx_pending = 1U;
        }
#endif
        if ((control & ENET_RXBD_EMPTY) != 0U)
            break;

        flen = blen;
        if ((control & ENET_RXBD_LAST) != 0U &&
                (control & ENET_RXBD_ERRORS) == 0U &&
                flen > 0U && flen <= len && flen <= ENET_BUF_SIZE &&
                frame != NULL) {
            /* Copy from the driver's own buffer for this descriptor, not
             * from the address in the descriptor */
            frame_copy((uint8_t *)frame, g_dma.rx_buf[g_rx_idx], flen);
            ret = (int)flen;
        }
        rx_release(control);
    }
    return ret;
}

static int eth_send(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    uint32_t idx;
    struct enet_bd *bd;
    const uint8_t *data = (const uint8_t *)frame;
    uint32_t tx_len = len;
    (void)dev;

    if (frame == NULL || len == 0U || len > ENET_MAX_TX_LEN)
        return -1;
    /* Stopped by a failed re-init: drop at once, the MAC does not run */
    if (!g_running)
        return -1;
    enet_bus_error_check();
    idx = g_tx_idx;
    bd = &g_dma.tx_bd[idx];
    /* Ring full: return at once rather than hold wolfIP_poll() until the
     * oldest frame is out. wolfIP retries: a queued TCP segment stays
     * queued, and tcp_send_ack() schedules a retry of a refused ACK. */
    if ((bd->control & ENET_TXBD_READY) != 0U) {
#if NXP_MCXE_ENET_STATS
        g_stats.tx_ring_full++;
#endif
        return -WOLFIP_EAGAIN;
    }

    /* wolfIP reuses its buffer when send() returns, so the frame is copied
     * into the ring and sent in the background */
    frame_copy(g_dma.tx_buf[idx], data, len);
    if (len < ENET_MIN_FRAME_LEN) {
        memset(g_dma.tx_buf[idx] + len, 0, ENET_MIN_FRAME_LEN - len);
        tx_len = ENET_MIN_FRAME_LEN;
    }
    bd->buffer = (uint32_t)(uintptr_t)g_dma.tx_buf[idx];
    bd->length = (uint16_t)tx_len;

    __asm__ volatile ("dmb" ::: "memory");
    bd->control = (uint16_t)(ENET_TXBD_READY | ENET_TXBD_LAST | ENET_TXBD_TC |
        ((idx == ENET_TX_BD_NUM - 1U) ? ENET_TXBD_WRAP : 0U));
    __asm__ volatile ("dsb" ::: "memory");
    ENET_TDAR = ENET_TDAR_TDAR;
    g_tx_idx = (idx + 1U) % ENET_TX_BD_NUM;
    return (int)len;
}

#if NXP_MCXE_ENET_STATS
static int eth_poll_stats(struct wolfIP_ll_dev *dev, void *frame,
                          uint32_t len)
{
    uint32_t start = DWT_CYCCNT;
    int ret = eth_poll(dev, frame, len);
    uint32_t cycles = DWT_CYCCNT - start;

    if (ret > 0) {
        g_stats.rx_cycles += cycles;
        g_stats.rx_bytes += (uint32_t)ret;
        g_stats.rx_frames++;
    }
    else {
        g_stats.idle_cycles += cycles;
    }
    return ret;
}

static int eth_send_stats(struct wolfIP_ll_dev *dev, void *frame,
                          uint32_t len)
{
    uint32_t start = DWT_CYCCNT;
    int ret = eth_send(dev, frame, len);

    g_stats.tx_cycles += DWT_CYCCNT - start;
    if (ret > 0) {
        g_stats.tx_bytes += (uint32_t)ret;
        g_stats.tx_frames++;
    }
    return ret;
}

void nxp_mcxe_enet_stats_get(struct nxp_mcxe_enet_stats *st)
{
    if (st != NULL) {
        memcpy(st, &g_stats, sizeof(*st));
        st->core_hz = core_clock_hz();
    }
}

void nxp_mcxe_enet_stats_reset(void)
{
    memset(&g_stats, 0, sizeof(g_stats));
}
#endif

void nxp_mcxe_enet_stop(void)
{
    if (g_running) {
        enet_irq_disable();
        ENET_ECR = 0U;      /* stops the MAC and its DMA */
        g_running = 0;
    }
}

int nxp_mcxe_enet_init(struct wolfIP_ll_dev *ll, const uint8_t *mac)
{
    static const uint8_t default_mac[6] = NXP_MCXE_ENET_MAC;
    int32_t phy;
    int speed100 = 0;
    int full = 0;
    int ret;
    uint32_t start;
    uint32_t ticks;

    if (ll == NULL)
        return -1;
    if (mac == NULL)
        mac = default_mac;

    DEMCR |= DEMCR_TRCENA;
    DWT_CTRL |= DWT_CTRL_CYCCNTENA;

    nxp_mcxe_enet_stop();
    g_phy_addr = -1;
#if NXP_MCXE_ENET_T1
    g_phy_t1 = T1_NONE;
#endif
    g_mdio_failed = 0;

#if NXP_MCXE_ENET_SYSMPU
    enet_mpu_init();
#endif

    enet_pins_init();
    PCC_ENET |= PCC_CGC;

    /* Reset the MAC; it clears itself in a few clocks */
    ENET_ECR = ENET_ECR_RESET;
    ticks = us_to_cycles(ENET_RESET_TIMEOUT_US);
    start = DWT_CYCCNT;
    while ((ENET_ECR & ENET_ECR_RESET) != 0U) {
        if ((DWT_CYCCNT - start) >= ticks)
            return -4;
    }
    enet_irq_disable();

    phy = nxp_phy_detect(NXP_MCXE_ENET_PHY_ADDR);
    if (phy < 0)
        return -2;
    /* Found: its registers stay readable even if its setup fails */
    g_phy_addr = (int)phy;
#if NXP_MCXE_ENET_T1
    g_phy_t1 = phy_t1_type((uint8_t)phy);
    if (g_phy_t1 != T1_NONE)
        ret = phy_t1_start((uint8_t)phy, g_phy_t1, &speed100, &full);
    else
#endif
        ret = phy_an_start((uint8_t)phy, &speed100, &full);
    if (ret != 0)
        return ret;

    memcpy(g_mac, mac, sizeof(g_mac));
    g_speed100 = speed100;
    g_full = full;
#if NXP_MCXE_ENET_IRQ
    g_bus_error_pending = 0U;
#endif
    enet_mac_start(g_mac, g_speed100, g_full);
    g_running = 1;

    memcpy(ll->mac, mac, 6);
    memset(ll->ifname, 0, sizeof(ll->ifname));
    memcpy(ll->ifname, "eth0", 4);
    ll->mtu = LINK_MTU;
#if NXP_MCXE_ENET_STATS
    ll->poll = eth_poll_stats;
    ll->send = eth_send_stats;
#else
    ll->poll = eth_poll;
    ll->send = eth_send;
#endif
    return 0;
}

int nxp_mcxe_enet_phy_addr(void)
{
    return g_phy_addr;
}

uint16_t nxp_mcxe_enet_phy_read(uint8_t reg)
{
    uint16_t value = 0xFFFFU;

    if (g_phy_addr < 0 || mdio_read((uint8_t)g_phy_addr, reg, &value) != 0)
        return 0xFFFFU;
    return value;
}

uint32_t nxp_mcxe_enet_link_up(void)
{
    uint16_t bsr = 0;

    if (g_phy_addr < 0)
        return 0;
#if NXP_MCXE_ENET_T1
    if (g_phy_t1 != T1_NONE)
        return phy_t1_link((uint8_t)g_phy_addr) ? 1U : 0U;
#endif
    /* The link bit latches low: the first read reports a past drop */
    if (mdio_read((uint8_t)g_phy_addr, PHY_BMSR, &bsr) != 0 ||
            mdio_read((uint8_t)g_phy_addr, PHY_BMSR, &bsr) != 0) {
        return 0;
    }
    return ((bsr & BMSR_LINK) != 0U) ? 1U : 0U;
}

uint32_t nxp_mcxe_enet_bus_errors(void)
{
    return g_bus_errors;
}
