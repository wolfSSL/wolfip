/* nxp_mcxe_enet.c
 *
 * NXP MCX E247 ethernet driver for wolfIP. Standalone: it programs the ENET
 * MAC, the PHY (clause 22, over MDIO) and the eDMA directly and needs no
 * vendor SDK. Board parameters are in nxp_mcxe_enet_board.h.
 *
 * Build options (see nxp_mcxe_enet.h):
 *   NXP_MCXE_ENET_IRQ          0: polled. 1: receive interrupt. The
 *                              application routes ENET IRQs 74 (receive) and
 *                              75 (error) to nxp_mcxe_enet_irq_handler().
 *   NXP_MCXE_ENET_EDMA         copy frames between the descriptor rings and
 *                              wolfIP buffers with an eDMA channel instead
 *                              of memcpy.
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
#include "../common/nxp_phy.h"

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
#define EDMA_TIMEOUT_US         1000U
#define TX_TIMEOUT_US           5000U   /* a maximum frame at 10 Mbit/s */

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
 * alignment; the descriptors after them are 16-byte aligned. The eDMA reads
 * and writes it too. It must be in memory outside the code cache
 * (SRAM_U). */
struct enet_dma_mem {
    uint8_t rx_buf[ENET_RX_BD_NUM][ENET_BUF_SIZE];
    uint8_t tx_buf[ENET_TX_BD_NUM][ENET_BUF_SIZE];
    struct enet_bd rx_bd[ENET_RX_BD_NUM];
    struct enet_bd tx_bd[ENET_TX_BD_NUM];
} ENET_BUF_ALIGN;

static struct enet_dma_mem g_dma;

static uint32_t g_rx_idx;
static uint32_t g_tx_idx;
static uint32_t g_core_hz;
static int g_running;
static int g_phy_addr = -1;

#if NXP_MCXE_ENET_IRQ
static volatile uint32_t g_rx_pending;
#endif
static volatile uint32_t g_bus_errors;
#if NXP_MCXE_ENET_EDMA
/* A timed-out copy could not be stopped. The channel may still be reading or
 * writing the buffers of that copy, so poll() and send() stop until
 * nxp_mcxe_enet_init() sees the channel idle. */
static int g_edma_dead;
#endif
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
            src = 8000000U;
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

/* Core cycles in us microseconds. */
static uint32_t us_to_cycles(uint32_t us)
{
    return us * (g_core_hz / 1000000U);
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
        if ((DWT_CYCCNT - start) >= ticks)
            return -1;
    }
    ENET_EIR = ENET_EIR_MII;
    return 0;
}

static int mdio_read(uint8_t phy, uint8_t reg, uint16_t *value)
{
    int ret;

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
    ENET_EIR = ENET_EIR_MII;
    ENET_MMFR = ENET_MMFR_ST | ENET_MMFR_OP_WRITE | ENET_MMFR_PA(phy) |
                ENET_MMFR_RA(reg) | ENET_MMFR_TA | value;
    return mdio_wait();
}

/* MDIO accessors for nxp_phy.h. A failed read returns 0xFFFF, which reads as
 * "no PHY" and keeps a reset or auto-negotiation wait polling. */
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
#define MDIO_TIMEOUT            90000U

#define PHY_ANLPAR              0x05U
#define ANAR_100FD              0x0100U
#define ANAR_100HD              0x0080U
#define ANAR_10FD               0x0040U

#if NXP_MCXE_ENET_EDMA
static uint16_t edma_size(uintptr_t addr, uint32_t *bytes)
{
    if ((addr & 3U) == 0U) {
        *bytes = 4U;
        return DMA_SIZE_32BIT;
    }
    if ((addr & 1U) == 0U) {
        *bytes = 2U;
        return DMA_SIZE_16BIT;
    }
    *bytes = 1U;
    return DMA_SIZE_8BIT;
}

/* Stop the channel after a timeout, before its buffers change hands. A
 * channel that has not started yet is kept from starting by clearing START.
 * A running one is cancelled with CR.CX, which retires it after its current
 * read and write; only one channel runs at a time, so with ACTIVE set that is
 * this one. Returns 0 once the channel is idle, or -1 if it is still busy
 * after EDMA_TIMEOUT_US. */
static int edma_stop(uint32_t ch)
{
    uint32_t start = DWT_CYCCNT;
    uint32_t ticks = us_to_cycles(EDMA_TIMEOUT_US);
    uint16_t csr;
    int ret = -1;

    while ((DWT_CYCCNT - start) < ticks) {
        csr = DMA_TCD_CSR(ch);
        if ((csr & (DMA_CSR_START | DMA_CSR_ACTIVE)) == 0U) {
            ret = 0;
            break;
        }
        if ((csr & DMA_CSR_ACTIVE) != 0U) {
            if ((DMA_CR & DMA_CR_CX) == 0U)
                DMA_CR |= DMA_CR_CX;
        }
        else {
            DMA_TCD_CSR(ch) = 0U;
        }
    }
    return ret;
}

/* Copy with the eDMA channel and wait for it. Each side uses the widest
 * access its alignment allows. Copies the bytes past the last whole word with
 * the CPU. Returns 0; -1 on a transfer error or timeout, with the channel
 * stopped (nothing is known about the destination, which may be copied
 * again); or -2 when a timed-out channel could not be stopped and may still
 * be using both buffers. */
static int edma_copy(uint8_t *dst, const uint8_t *src, uint32_t len)
{
    const uint32_t ch = NXP_MCXE_ENET_EDMA_CH;
    uint32_t sbytes;
    uint32_t dbytes;
    uint32_t body = len & ~3U;
    uint32_t start;
    uint32_t ticks;
    uint16_t ssize = edma_size((uintptr_t)src, &sbytes);
    uint16_t dsize = edma_size((uintptr_t)dst, &dbytes);
    int ret = 0;

    if (body > 0U) {
        DMA_CDNE = (uint8_t)ch;
        DMA_TCD_SADDR(ch) = (uint32_t)(uintptr_t)src;
        DMA_TCD_SOFF(ch) = (uint16_t)sbytes;
        DMA_TCD_ATTR(ch) = (uint16_t)(DMA_ATTR_SSIZE(ssize) |
                                      DMA_ATTR_DSIZE(dsize));
        DMA_TCD_NBYTES(ch) = body;
        DMA_TCD_SLAST(ch) = 0U;
        DMA_TCD_DADDR(ch) = (uint32_t)(uintptr_t)dst;
        DMA_TCD_DOFF(ch) = (uint16_t)dbytes;
        DMA_TCD_CITER(ch) = 1U;
        DMA_TCD_DLASTSGA(ch) = 0U;
        DMA_TCD_BITER(ch) = 1U;
        __asm__ volatile ("dsb" ::: "memory");
        DMA_TCD_CSR(ch) = DMA_CSR_START;

        start = DWT_CYCCNT;
        ticks = us_to_cycles(EDMA_TIMEOUT_US);
        while ((DMA_TCD_CSR(ch) & DMA_CSR_DONE) == 0U) {
            if ((DMA_ERR & (1UL << ch)) != 0U ||
                    (DWT_CYCCNT - start) >= ticks) {
                ret = -1;
                break;
            }
        }
        if (ret != 0 && edma_stop(ch) != 0) {
            g_edma_dead = 1;
            ret = -2;
        }
        if (ret != -2) {
            if ((DMA_ERR & (1UL << ch)) != 0U) {
                DMA_CERR = (uint8_t)ch;
                ret = -1;
            }
            DMA_CDNE = (uint8_t)ch;
        }
        __asm__ volatile ("dmb" ::: "memory");
    }
    if (ret == 0 && body < len)
        memcpy(dst + body, src + body, len - body);
    return ret;
}
#endif

/* Copy a frame between a ring buffer and a wolfIP buffer. Returns 0, or -1
 * when an eDMA copy could not be stopped: the caller must then keep both
 * buffers, since the channel may still be using them. */
static int frame_copy(uint8_t *dst, const uint8_t *src, uint32_t len)
{
    int ret = 1;
#if NXP_MCXE_ENET_STATS
    uint32_t start = DWT_CYCCNT;
#endif

#if NXP_MCXE_ENET_EDMA
    if (len >= NXP_MCXE_ENET_EDMA_MIN) {
        ret = edma_copy(dst, src, len);
        if (ret == -2)
            ret = -1;
        else if (ret != 0)
            ret = 1;
    }
#endif
    if (ret == 1) {
        memcpy(dst, src, len);
        ret = 0;
    }
#if NXP_MCXE_ENET_STATS
    g_stats.copy_cycles += DWT_CYCCNT - start;
#endif
    return ret;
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
    if ((eir & ENET_EIR_EBERR) != 0U)
        g_bus_errors++;
    __asm__ volatile ("dsb" ::: "memory");
}
#endif

/* Wait for link. Returns 0 with the speed and duplex the PHY negotiated,
 * from the abilities both ends advertised, or -1 without link after 5 s. */
static int phy_wait_link(uint8_t phy, int *speed100, int *full)
{
    uint16_t bmsr;
    uint16_t common;
    uint32_t polls;

    for (polls = 0; polls < PHY_LINK_POLLS; polls++) {
        bmsr = phy_read(phy, PHY_BMSR);
        if (bmsr != 0xFFFFU && (bmsr & BMSR_LINK) != 0U &&
                (bmsr & BMSR_ANEG_COMPLETE) != 0U) {
            common = (uint16_t)(phy_read(phy, PHY_ANAR) &
                                phy_read(phy, PHY_ANLPAR));
            *speed100 = ((common & (ANAR_100FD | ANAR_100HD)) != 0U);
            if (*speed100)
                *full = ((common & ANAR_100FD) != 0U);
            else
                *full = ((common & ANAR_10FD) != 0U);
            return 0;
        }
        delay_us(PHY_LINK_POLL_US);
    }
    return -1;
}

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

static int eth_poll(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    struct enet_bd *bd;
    uint16_t control;
    uint32_t flen;
    uint32_t n;
    int ret = 0;
    (void)dev;

#if NXP_MCXE_ENET_EDMA
    if (g_edma_dead)
        return -1;
#endif
#if NXP_MCXE_ENET_IRQ
    if (g_rx_pending == 0U)
        return 0;
#else
    if ((ENET_EIR & ENET_EIR_EBERR) != 0U) {
        ENET_EIR = ENET_EIR_EBERR;
        g_bus_errors++;
    }
#endif
    /* Skip errored frames (FIFO overruns, CRC errors) and look at the next
     * descriptor. wolfIP takes 0 as "ring empty", so returning 0 for a bad
     * frame would leave the rest of a full ring for the next poll; under a
     * flood the MAC then fills each freed descriptor with another overrun
     * fragment and the ring never drains. */
    for (n = 0; n < ENET_RX_BD_NUM && ret == 0; n++) {
        bd = &g_dma.rx_bd[g_rx_idx];
        control = bd->control;
#if NXP_MCXE_ENET_IRQ
        if ((control & ENET_RXBD_EMPTY) != 0U) {
            /* Ring drained: wait for the next receive interrupt. Look
             * again after clearing, in case a frame landed in between. */
            g_rx_pending = 0U;
            __asm__ volatile ("dmb" ::: "memory");
            control = bd->control;
            if ((control & ENET_RXBD_EMPTY) == 0U)
                g_rx_pending = 1U;
        }
#endif
        if ((control & ENET_RXBD_EMPTY) != 0U)
            break;

        __asm__ volatile ("dmb" ::: "memory");
        flen = bd->length;
        if ((control & ENET_RXBD_LAST) != 0U &&
                (control & ENET_RXBD_ERRORS) == 0U &&
                flen > 0U && flen <= len && frame != NULL) {
            if (frame_copy((uint8_t *)frame,
                           (const uint8_t *)(uintptr_t)bd->buffer, flen) != 0)
                return -1;  /* keep the descriptor: the eDMA may read it */
            ret = (int)flen;
        }
        rx_release(control);
    }
    return ret;
}

/* Wait until the MAC has sent the frame in descriptor bd. This polls rather
 * than sleeping in wfi: the core cycle counter stops while the core sleeps,
 * so a transmitter that never raises its interrupt would never time out. */
static int tx_wait(const struct enet_bd *bd)
{
    uint32_t start = DWT_CYCCNT;
    uint32_t ticks = us_to_cycles(TX_TIMEOUT_US);

    while ((bd->control & ENET_TXBD_READY) != 0U) {
        if ((DWT_CYCCNT - start) >= ticks)
            return -1;
    }
    return 0;
}

static int eth_send(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    uint32_t idx = g_tx_idx;
    struct enet_bd *bd = &g_dma.tx_bd[idx];
    const uint8_t *data = (const uint8_t *)frame;
    uint32_t tx_len = len;
    (void)dev;

    if (frame == NULL || len == 0U || len > ENET_MAX_TX_LEN)
        return -1;
#if NXP_MCXE_ENET_EDMA
    if (g_edma_dead)
        return -1;
#endif
    /* Ring full: wait for the oldest frame rather than fail, since wolfIP
     * does not retry a dropped ACK */
    if ((bd->control & ENET_TXBD_READY) != 0U) {
#if NXP_MCXE_ENET_STATS
        uint32_t start = DWT_CYCCNT;
        int rc = tx_wait(bd);

        g_stats.tx_wait_cycles += DWT_CYCCNT - start;
        g_stats.tx_ring_full++;
        if (rc != 0)
            return -WOLFIP_EAGAIN;
#else
        if (tx_wait(bd) != 0)
            return -WOLFIP_EAGAIN;
#endif
    }

    /* wolfIP reuses its buffer when send() returns, so the frame is copied
     * into the ring and sent in the background */
    if (frame_copy(g_dma.tx_buf[idx], data, len) != 0)
        return -1;  /* not handed to the MAC: the eDMA may still write it */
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
        st->core_hz = g_core_hz;
    }
}

void nxp_mcxe_enet_stats_reset(void)
{
    memset(&g_stats, 0, sizeof(g_stats));
}
#endif

int nxp_mcxe_enet_init(struct wolfIP_ll_dev *ll, const uint8_t *mac)
{
    static const uint8_t default_mac[6] = NXP_MCXE_ENET_MAC;
    int32_t phy;
    int speed100 = 0;
    int full = 0;
    int ret;
    uint32_t start;
    uint32_t mii_speed;
    uint32_t hold;

    if (ll == NULL)
        return -1;
    if (mac == NULL)
        mac = default_mac;

    g_core_hz = core_clock_hz();
    DEMCR |= DEMCR_TRCENA;
    DWT_CTRL |= DWT_CTRL_CYCCNTENA;

    if (g_running) {
        enet_irq_disable();
        ENET_ECR = 0U;
        g_running = 0;
    }
    g_phy_addr = -1;

#if NXP_MCXE_ENET_EDMA
    SIM_PLATCGC |= SIM_PLATCGC_CGCDMA;
    if (g_edma_dead) {
        if (edma_stop(NXP_MCXE_ENET_EDMA_CH) != 0)
            return -5;
        DMA_CERR = (uint8_t)NXP_MCXE_ENET_EDMA_CH;
        DMA_CDNE = (uint8_t)NXP_MCXE_ENET_EDMA_CH;
        g_edma_dead = 0;
    }
#endif
#if NXP_MCXE_ENET_SYSMPU
    enet_mpu_init();
#endif

    enet_pins_init();
    PCC_ENET |= PCC_CGC;

    /* Reset the MAC; it clears itself in a few clocks */
    ENET_ECR = ENET_ECR_RESET;
    start = DWT_CYCCNT;
    while ((ENET_ECR & ENET_ECR_RESET) != 0U) {
        if ((DWT_CYCCNT - start) >= us_to_cycles(ENET_RESET_TIMEOUT_US))
            return -4;
    }
    enet_irq_disable();

    /* MDC = core clock / (2 * (MII_SPEED + 1)) <= 2.5 MHz, MDIO hold
     * time >= 10 ns */
    mii_speed = (g_core_hz + 2U * ENET_MDC_HZ - 1U) / (2U * ENET_MDC_HZ) - 1U;
    hold = (10U + 1000000000U / g_core_hz - 1U) / (1000000000U / g_core_hz);
    ENET_MSCR = ENET_MSCR_MII_SPEED(mii_speed) |
                ENET_MSCR_HOLDTIME(hold > 0U ? hold - 1U : 0U);

    phy = nxp_phy_detect(NXP_MCXE_ENET_PHY_ADDR);
    if (phy < 0)
        return -2;
    ret = nxp_phy_init((uint32_t)phy);
    if (ret < 0)
        return -2;
    g_phy_addr = (int)phy;
    /* nxp_phy_init() returns 1 when auto-negotiation did not finish, which
     * without a cable it never does */
    if (ret != 0 || phy_wait_link((uint8_t)phy, &speed100, &full) != 0)
        return -3;

    enet_mac_start(mac, speed100, full);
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
