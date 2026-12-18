/* nxp_mcxe_emac.c
 *
 * wolfIP ethernet port for the EMAC (Synopsys Ethernet QoS) of NXP MCX E
 * parts, written and tested on the MCX E31B. It sets up the EMAC clocks and
 * pins and the LAN8741 PHY, and runs the EMAC with the shared DWC EQoS
 * driver core (../dwc_eqos/dwc_eqos.c), whose settings for this part are in
 * dwc_eqos_port.h. Needs no vendor SDK.
 *
 * Build options (see nxp_mcxe_emac.h):
 *   NXP_MCXE_EMAC_IRQ          0: polled. 1: receive interrupt. The
 *                              application routes EMAC IRQ 105 to
 *                              nxp_mcxe_emac_irq_handler().
 *   NXP_MCXE_EMAC_STATS        count frames and core cycles spent in the
 *                              driver, read with dwc_eqos_stats_get().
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
#include "nxp_mcxe_emac.h"
#include "nxp_mcxe_emac_regs.h"
#include "nxp_mcxe_emac_board.h"
#include "../dwc_eqos/dwc_eqos.h"

/* MAC transmit/receive/timestamp clocks: the 50 MHz RMII reference clock
 * divided by 2, as the vendor SDK sets them */
#define EMAC_RMII_DIV           2U

#define FIRC_HZ                 48000000U

/* Board pin table entry, in the order of NXP_MCXE_EMAC_PINS
 * (nxp_mcxe_emac_board.h) */
struct emac_pin {
    uint16_t pad;
    uint8_t sss;
    uint8_t flags;
    uint16_t imcr;
    uint8_t imcr_sss;
};
#define PHY_LINK_POLL_US        10000U
#define PHY_LINK_POLLS          500U    /* 5 seconds */
#define PHY_ID_POLLS            100U

/* LAN8741 identifier and special control/status register (the clause-22
 * registers are in ../common/nxp_phy.h) */
#define PHY_SCSR                0x1FU
#define PHY_SCSR_ANDONE         0x1000U
#define PHY_SCSR_FULL           0x0010U
#define PHY_SCSR_100M           0x0008U
#define PHY_LAN8741_ID          0x0007C120UL
#define PHY_ID_REV_MASK         0xFFFFFFF0UL

#define CLOCK_TIMEOUT_US        1000U

static int g_phy_addr = -1;
/* Set by a successful init, cleared by stop: the MAC should be running */
static int g_started;

/* MC_CGM mux 0 source, the only two it can select: FIRC (48 MHz, or
 * divided by FIRC_DIV_SEL) or PLL_PHI0 */
static uint32_t mux0_src_hz(void)
{
    uint32_t dv;
    uint32_t fd;
    uint32_t rdiv;
    uint32_t odiv2;
    uint32_t sel;
    uint64_t vco;

    if (MC_CGM_CSS_SELSTAT(MC_CGM_MUX_CSS(0)) != MC_CGM_SEL_PLL_PHI0) {
        sel = HSE_FIRC_DIV_SEL(HSE_CONFIG_REG_GPR);
        if (sel == HSE_FIRC_DIV_1)
            return FIRC_HZ;
        if (sel == HSE_FIRC_DIV_16)
            return FIRC_HZ / 16U;
        return FIRC_HZ / 2U;
    }
    dv = PLL_PLLDV;
    fd = PLL_PLLFD;
    rdiv = PLL_PLLDV_RDIV(dv);
    odiv2 = PLL_PLLDV_ODIV2(dv);
    if (rdiv == 0U)
        rdiv = 1U;
    if (odiv2 == 0U)
        odiv2 = 1U;
    /* fVCO = FXOSC / RDIV * (MFI + MFN / 18432), MFN only in fractional
     * mode */
    vco = (uint64_t)PLL_PLLDV_MFI(dv) * PLL_MFN_DEN;
    if ((fd & PLL_PLLFD_SDMEN) != 0U)
        vco += PLL_PLLFD_MFN(fd);
    vco = (vco * NXP_MCXE_EMAC_FXOSC_HZ) / ((uint64_t)rdiv * PLL_MFN_DEN);
    return (uint32_t)(vco / odiv2 /
                      (PLL_PLLODIV_DIV(PLL_PLLODIV(0)) + 1U));
}

/* Frequency of mux 0 divider div (core clock, AIPS_PLAT_CLK) */
static uint32_t mux0_clock_hz(uint32_t div)
{
    return mux0_src_hz() /
           (MC_CGM_DC_GET_DIV(MC_CGM_MUX_DC(0, div)) + 1U);
}

/* Core cycles in us microseconds (up to about 26 s at 160 MHz), at the
 * clock the core runs now: the application may change it after init.
 * Whole milliseconds and the rest are scaled apart, so the product stays
 * within 32 bits. */
static uint32_t us_to_cycles(uint32_t us)
{
    uint32_t khz = mux0_clock_hz(MC_CGM_DIV_CORE) / 1000U;

    return (us / 1000U) * khz + ((us % 1000U) * khz) / 1000U;
}

static void delay_us(uint32_t us)
{
    uint32_t start = DWT_CYCCNT;
    uint32_t ticks = us_to_cycles(us);

    while ((DWT_CYCCNT - start) < ticks) {
    }
}

/* Wait until (reg & mask) == value, for at most us microseconds. */
static int wait_reg(volatile uint32_t *reg, uint32_t mask, uint32_t value,
                    uint32_t us)
{
    uint32_t start = DWT_CYCCNT;
    uint32_t ticks = us_to_cycles(us);

    while ((*reg & mask) != value) {
        if ((DWT_CYCCNT - start) >= ticks)
            return -1;
    }
    return 0;
}

/* The DWC EQoS core's waits, timed with the DWT cycle counter */
int dwc_eqos_port_wait(volatile uint32_t *reg, uint32_t mask, uint32_t value,
                       uint32_t us)
{
    return wait_reg(reg, mask, value, us);
}

/* MDIO clock range for the CSR clock (AIPS_PLAT_CLK) the core runs at
 * now: the application may change the clock after init */
uint32_t nxp_mcxe_emac_mdio_cr(void)
{
    return dwc_eqos_mdio_cr(mux0_clock_hz(MC_CGM_DIV_AIPS_PLAT));
}

uint32_t nxp_mcxe_emac_core_hz(void)
{
    return mux0_clock_hz(MC_CGM_DIV_CORE);
}

/* MDIO accessors for nxp_phy.h. A failed read returns 0xFFFF: "still
 * resetting" to the reset wait, but "complete" to the auto-negotiation
 * wait, so phy_wait_link() checks the link itself. */
static uint16_t phy_read(uint32_t phy, uint32_t reg)
{
    uint16_t value = 0xFFFFU;

    if (dwc_eqos_mdio_read(phy, reg, &value) != 0)
        value = 0xFFFFU;
    return value;
}

static int phy_write(uint32_t phy, uint32_t reg, uint16_t value)
{
    return dwc_eqos_mdio_write(phy, reg, value);
}

/* Shared clause-22 PHY reset and auto-negotiation start (nxp_phy_init). An
 * MDIO read takes about 36 us with the 80 MHz CSR clock (MDC / 42), so
 * 28000 polls bound its reset and auto-negotiation waits to about 1 s
 * each; phy_wait_link() then waits for the link. */
#define NXP_PHY_HELPERS
#define NXP_MDIO_READ           phy_read
#define NXP_MDIO_WRITE          phy_write
#ifndef MDIO_TIMEOUT
#define MDIO_TIMEOUT            28000U
#endif
#include "../common/nxp_phy.h"

static int emac_clock_enable(void)
{
    int ret = 0;

    if ((MC_ME_PRTN2_COFB1_STAT & MC_ME_EMAC_BIT) == 0U) {
        MC_ME_PRTN2_COFB1_CLKEN |= MC_ME_EMAC_BIT;
        MC_ME_PRTN2_PCONF |= MC_ME_PCONF_PCE;
        MC_ME_PRTN2_PUPD = MC_ME_PUPD_PCUD;
        MC_ME_CTL_KEY = MC_ME_KEY;
        MC_ME_CTL_KEY = MC_ME_INVKEY;
        ret = wait_reg(&MC_ME_PRTN2_PUPD, MC_ME_PUPD_PCUD, 0U,
                       CLOCK_TIMEOUT_US);
        if (ret == 0) {
            ret = wait_reg(&MC_ME_PRTN2_COFB1_STAT, MC_ME_EMAC_BIT,
                           MC_ME_EMAC_BIT, CLOCK_TIMEOUT_US);
        }
    }
    return ret;
}

/* Select the RMII reference clock pin for EMAC clock mux n. The mux only
 * switches while the new source runs. */
static int emac_mux_select(uint32_t n)
{
    int ret = 0;

    if (MC_CGM_CSS_SELSTAT(MC_CGM_MUX_CSS(n)) !=
            MC_CGM_SEL_EMAC_RMII_TX_CLK) {
        ret = wait_reg(&MC_CGM_MUX_CSS(n), MC_CGM_CSS_SWIP, 0U,
                       CLOCK_TIMEOUT_US);
        if (ret == 0) {
            MC_CGM_MUX_CSC(n) =
                MC_CGM_CSC_SELCTL(MC_CGM_SEL_EMAC_RMII_TX_CLK) |
                MC_CGM_CSC_CLK_SW;
            ret = wait_reg(&MC_CGM_MUX_CSS(n), MC_CGM_CSS_CLK_SW,
                           MC_CGM_CSS_CLK_SW, CLOCK_TIMEOUT_US);
        }
        if (ret == 0) {
            ret = wait_reg(&MC_CGM_MUX_CSS(n), MC_CGM_CSS_SWIP, 0U,
                           CLOCK_TIMEOUT_US);
        }
        if (ret == 0 && MC_CGM_CSS_SELSTAT(MC_CGM_MUX_CSS(n)) !=
                MC_CGM_SEL_EMAC_RMII_TX_CLK) {
            ret = -1;
        }
    }
    return ret;
}

static int emac_mux_div(uint32_t n, uint32_t div)
{
    MC_CGM_MUX_DC(n, 0) = MC_CGM_DC_DE | MC_CGM_DC_DIV(div - 1U);
    return wait_reg(&MC_CGM_MUX_DIV_UPD_STAT(n), MC_CGM_DIV_UPD_STAT_BUSY,
                    0U, CLOCK_TIMEOUT_US);
}

static int emac_clocks_init(void)
{
    int ret = emac_mux_select(MC_CGM_MUX_EMAC_RX);

    if (ret == 0)
        ret = emac_mux_select(MC_CGM_MUX_EMAC_TX);
    if (ret == 0)
        ret = emac_mux_select(MC_CGM_MUX_EMAC_TS);
    if (ret == 0)
        ret = emac_mux_div(MC_CGM_MUX_EMAC_RX, EMAC_RMII_DIV);
    if (ret == 0)
        ret = emac_mux_div(MC_CGM_MUX_EMAC_TX, EMAC_RMII_DIV);
    if (ret == 0)
        ret = emac_mux_div(MC_CGM_MUX_EMAC_TS, EMAC_RMII_DIV);
    return ret;
}

/* Mux the board's EMAC pins (nxp_mcxe_emac_board.h) and pulse the PHY
 * reset */
static void emac_pins_init(void)
{
    static const struct emac_pin pins[] = { NXP_MCXE_EMAC_PINS };
    uint32_t mscr;
    uint32_t i;

    for (i = 0; i < sizeof(pins) / sizeof(pins[0]); i++) {
        mscr = SIUL2_MSCR_SSS(pins[i].sss);
        if ((pins[i].flags & NXP_MCXE_EMAC_PIN_IN) != 0U)
            mscr |= SIUL2_MSCR_IBE;
        if ((pins[i].flags & NXP_MCXE_EMAC_PIN_OUT) != 0U)
            mscr |= SIUL2_MSCR_OBE;
        if ((pins[i].flags & NXP_MCXE_EMAC_PIN_SLOW) != 0U)
            mscr |= SIUL2_MSCR_SRC;
        SIUL2_MSCR(pins[i].pad) = mscr;
        if (pins[i].imcr != NXP_MCXE_EMAC_NO_IMCR)
            SIUL2_IMCR(pins[i].imcr) = pins[i].imcr_sss;
    }

#if NXP_MCXE_EMAC_PHY_RESET
    SIUL2_GPDO(NXP_MCXE_EMAC_PHY_RESET_PAD) = 0U;
    SIUL2_MSCR(NXP_MCXE_EMAC_PHY_RESET_PAD) = SIUL2_MSCR_SSS(0) |
        SIUL2_MSCR_OBE | SIUL2_MSCR_SRC | SIUL2_MSCR_IBE;
    delay_us(NXP_MCXE_EMAC_PHY_RESET_US);
    SIUL2_GPDO(NXP_MCXE_EMAC_PHY_RESET_PAD) = 1U;
    delay_us(NXP_MCXE_EMAC_PHY_RESET_US);
#endif
}

/* Identify the LAN8741, then reset it and start auto-negotiation */
static int phy_init(uint8_t phy)
{
    uint16_t id1 = 0;
    uint16_t id2 = 0;
    uint32_t i;
    int ret = -1;

    for (i = 0; i < PHY_ID_POLLS && ret != 0; i++) {
        if (dwc_eqos_mdio_read(phy, PHY_ID1, &id1) == 0 &&
                dwc_eqos_mdio_read(phy, PHY_ID2, &id2) == 0 &&
                ((((uint32_t)id1 << 16) | id2) & PHY_ID_REV_MASK) ==
                PHY_LAN8741_ID) {
            ret = 0;
            /* Found: its registers stay readable even if its setup fails */
            g_phy_addr = (int)phy;
        }
        else {
            delay_us(1000U);
        }
    }
    /* 1: auto-negotiation still running, phy_wait_link() waits for it */
    if (ret == 0 && nxp_phy_init(phy) < 0)
        ret = -1;
    return ret;
}

/* Wait for link and auto-negotiation. Returns 0 with the special
 * control/status register in scsr, or -1 without link. */
static int phy_wait_link(uint8_t phy, uint16_t *scsr)
{
    uint16_t bsr = 0;
    uint32_t polls;

    for (polls = 0; polls < PHY_LINK_POLLS; polls++) {
        if (dwc_eqos_mdio_read(phy, PHY_BMSR, &bsr) == 0 &&
                (bsr & BMSR_LINK) != 0U &&
                dwc_eqos_mdio_read(phy, PHY_SCSR, scsr) == 0 &&
                (*scsr & PHY_SCSR_ANDONE) != 0U) {
            return 0;
        }
        delay_us(PHY_LINK_POLL_US);
    }
    return -1;
}

/* Core link mode for the PHY status: the MAC runs at 100 Mbit/s only, as
 * RMII 10 Mbit/s receives no frames on this MAC (as ERR050539 on the same
 * ENET_QOS in i.MX RT1170) */
static uint32_t scsr_mode(uint16_t scsr)
{
    uint32_t mode = DWC_EQOS_MODE_100M;

    if ((scsr & PHY_SCSR_FULL) != 0U)
        mode |= DWC_EQOS_MODE_FULL;
    return mode;
}

void nxp_mcxe_emac_stop(void)
{
    g_started = 0;
    if (dwc_eqos_running())
        dwc_eqos_stop();
}

int nxp_mcxe_emac_init(struct wolfIP_ll_dev *ll, const uint8_t *mac)
{
    static const uint8_t default_mac[6] = NXP_MCXE_EMAC_MAC;
    const uint8_t phy = (uint8_t)NXP_MCXE_EMAC_PHY_ADDR;
    uint16_t scsr = 0;
    uint32_t mode;

    /* Stop first, so a failed call leaves the interface stopped */
    nxp_mcxe_emac_stop();
    if (ll == NULL)
        return -1;
    if (mac == NULL)
        mac = default_mac;
    if (!dwc_eqos_dma_mem_ok())
        return -5;

    /* The DWT ignores writes, the unlock too, until TRCENA is set */
    DEMCR |= DEMCR_TRCENA;
    DWT_LAR = DWT_LAR_KEY;
    DWT_CTRL |= DWT_CTRL_CYCCNTENA;

    g_phy_addr = -1;

    emac_pins_init();
    /* Switch the EMAC clocks to the RMII reference clock before the EMAC
     * clock is enabled, as the vendor SDK does */
    if (emac_clocks_init() != 0 || emac_clock_enable() != 0)
        return -4;
    /* RMII, sampled by the EMAC reset below */
    DCM_GPR_DCMRWF1 = (DCM_GPR_DCMRWF1 & ~DCM_GPR_DCMRWF1_MAC_CONF_SEL_MASK) |
                      DCM_GPR_DCMRWF1_MAC_CONF_SEL_RMII;

    /* MDIO needs the EMAC out of reset; the duplex is not known yet */
    if (dwc_eqos_reset(DWC_EQOS_MODE_100M | DWC_EQOS_MODE_FULL) != 0)
        return -4;

    if (phy_init(phy) != 0)
        return -2;
    if (phy_wait_link(phy, &scsr) != 0)
        return -3;
    /* A 10 Mbit/s link is reported down until it comes back at 100 */
    mode = scsr_mode(scsr);
    if ((mode & DWC_EQOS_MODE_FULL) == 0U &&
            dwc_eqos_reset(mode) != 0) {
        return -4;
    }
    if (dwc_eqos_start(ll, mac, mode) != 0)
        return -1;
    g_started = 1;
    return 0;
}

int nxp_mcxe_emac_phy_addr(void)
{
    return g_phy_addr;
}

uint16_t nxp_mcxe_emac_phy_read(uint8_t reg)
{
    uint16_t value = 0xFFFFU;

    if (g_phy_addr < 0 ||
            dwc_eqos_mdio_read((uint32_t)g_phy_addr, reg, &value) != 0) {
        return 0xFFFFU;
    }
    return value;
}

uint32_t nxp_mcxe_emac_link_up(void)
{
    uint16_t bsr = 0;
    uint16_t scsr = 0;
    uint32_t mode;
    const uint32_t phy = (uint32_t)g_phy_addr;

    if (g_phy_addr < 0)
        return 0;
    /* The link bit latches low: the first read reports a past drop */
    if (dwc_eqos_mdio_read(phy, PHY_BMSR, &bsr) != 0 ||
            dwc_eqos_mdio_read(phy, PHY_BMSR, &bsr) != 0) {
        return 0;
    }
    if ((bsr & BMSR_LINK) == 0U)
        return 0;
    if (dwc_eqos_mdio_read(phy, PHY_SCSR, &scsr) != 0)
        return 0;
    /* RMII 10 Mbit/s carries no frames on this MAC: such a link is down */
    if ((scsr & PHY_SCSR_ANDONE) != 0U && (scsr & PHY_SCSR_100M) == 0U)
        return 0;
    /* A failed restart (duplex change or bus error) leaves the interface
     * stopped: the link is down until init succeeds again */
    if (g_started && !dwc_eqos_running())
        return 0;
    /* Match the MAC to a link that came back with another duplex */
    mode = scsr_mode(scsr);
    if (dwc_eqos_running() && (scsr & PHY_SCSR_ANDONE) != 0U &&
            mode != dwc_eqos_mode() && dwc_eqos_set_mode(mode) != 0) {
        return 0;
    }
    return 1U;
}

uint32_t nxp_mcxe_emac_bus_errors(void)
{
    return dwc_eqos_bus_errors();
}
