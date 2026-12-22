/* nxp_mcxn_enet.c
 *
 * wolfIP ethernet port for the ENET (Synopsys Ethernet QoS) of the NXP
 * MCXN947 and MCXN947T. It sets up the ENET clock, reset and RMII selection
 * and the LAN8741 PHY, and runs the MAC with the shared DWC EQoS driver core
 * (../dwc_eqos/dwc_eqos.c), whose settings for this part are in
 * dwc_eqos_port.h. The pins are set up by the application. Needs no vendor
 * SDK.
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

#include "config.h"
#include "wolfip.h"
#include "nxp_mcxn_enet.h"
#include "../dwc_eqos/dwc_eqos.h"

#if NXP_MCXN_ENET_SECURE
#define SYSCON_BASE             0x50000000UL
#else
#define SYSCON_BASE             0x40000000UL
#endif
#define SYSCON_REG(off)         (*(volatile uint32_t *)(SYSCON_BASE + (off)))
#define SYSCON_PRESETCTRLSET2   SYSCON_REG(0x128UL)
#define SYSCON_PRESETCTRLCLR2   SYSCON_REG(0x148UL)
#define SYSCON_AHBCLKCTRLSET2   SYSCON_REG(0x228UL)
#define SYSCON_ENETRMIICLKSEL   SYSCON_REG(0x5B0UL)
#define SYSCON_ENET_PHY_INTF_SEL SYSCON_REG(0x5C0UL)
#define SYSCON_ENET_BIT         (1UL << 2)  /* in the clock and reset sets */
#define ENETRMIICLKSEL_NONE     0UL         /* reference clock from the pin */
#define ENET_PHY_INTF_SEL_RMII  (1UL << 2)

#define DEMCR                   (*(volatile uint32_t *)0xE000EDFCUL)
#define DEMCR_TRCENA            (1UL << 24)
#define DWT_CTRL                (*(volatile uint32_t *)0xE0001000UL)
#define DWT_CTRL_CYCCNTENA      (1UL << 0)
#define DWT_CYCCNT              (*(volatile uint32_t *)0xE0001004UL)

#define PHY_ID_POLLS            100U
#define PHY_LINK_POLLS          500U        /* 5 seconds */
#define PHY_LINK_POLL_US        10000U

/* LAN8741 identifier and special control/status register */
#define PHY_LAN8741_ID          0x0007C120UL
#define PHY_ID_REV_MASK         0xFFFFFFF0UL
#define PHY_SCSR                0x1FU
#define PHY_SCSR_ANDONE         0x1000U
#define PHY_SCSR_FULL           0x0010U
#define PHY_SCSR_100M           0x0008U

static int g_phy_addr = -1;
/* Set by a successful init, cleared by stop: the MAC should be running */
static int g_started;

/* Whole milliseconds and the rest are scaled apart, so the product stays
 * within 32 bits */
static uint32_t us_to_cycles(uint32_t us)
{
    uint32_t khz = SystemCoreClock / 1000U;

    return (us / 1000U) * khz + ((us % 1000U) * khz) / 1000U;
}

static void delay_us(uint32_t us)
{
    uint32_t start = DWT_CYCCNT;
    uint32_t ticks = us_to_cycles(us);

    while ((DWT_CYCCNT - start) < ticks) {
    }
}

int dwc_eqos_port_wait(volatile uint32_t *reg, uint32_t mask, uint32_t value,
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

/* An MDIO read takes about 44 us at 150 MHz (64 bits at MDC / 102), so 23000
 * polls bound the reset and auto-negotiation waits to about 1 s each */
#define NXP_PHY_HELPERS
#define NXP_MDIO_READ           phy_read
#define NXP_MDIO_WRITE          phy_write
#ifndef MDIO_TIMEOUT
#define MDIO_TIMEOUT            23000U
#endif
#include "../common/nxp_phy.h"

/* Identify the LAN8741, then reset it and start auto-negotiation */
static int phy_init(uint32_t phy)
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

static int phy_wait_link(uint32_t phy, uint16_t *scsr)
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

static uint32_t scsr_mode(uint16_t scsr)
{
    uint32_t mode = 0U;

    if ((scsr & PHY_SCSR_100M) != 0U)
        mode |= DWC_EQOS_MODE_100M;
    if ((scsr & PHY_SCSR_FULL) != 0U)
        mode |= DWC_EQOS_MODE_FULL;
    return mode;
}

/* Clock the ENET, then select RMII while it is held in reset. The 50 MHz
 * reference clock comes in on ENET0_TX_CLK. */
static void enet_clock_init(void)
{
    SYSCON_ENETRMIICLKSEL = ENETRMIICLKSEL_NONE;
    SYSCON_AHBCLKCTRLSET2 = SYSCON_ENET_BIT;
    SYSCON_PRESETCTRLSET2 = SYSCON_ENET_BIT;
    SYSCON_ENET_PHY_INTF_SEL = ENET_PHY_INTF_SEL_RMII;
    SYSCON_PRESETCTRLCLR2 = SYSCON_ENET_BIT;
}

void nxp_mcxn_enet_stop(void)
{
    g_started = 0;
    if (dwc_eqos_running())
        dwc_eqos_stop();
}

int nxp_mcxn_enet_init(struct wolfIP_ll_dev *ll, const uint8_t *mac)
{
    static const uint8_t default_mac[6] = NXP_MCXN_ENET_MAC;
    const uint32_t phy = NXP_MCXN_ENET_PHY_ADDR;
    uint16_t scsr = 0;

    nxp_mcxn_enet_stop();
    if (ll == NULL)
        return -1;
    if (mac == NULL)
        mac = default_mac;
    if (!dwc_eqos_dma_mem_ok())
        return -5;

    DEMCR |= DEMCR_TRCENA;
    DWT_CTRL |= DWT_CTRL_CYCCNTENA;

    g_phy_addr = -1;
    enet_clock_init();
    if (dwc_eqos_reset(DWC_EQOS_MODE_100M | DWC_EQOS_MODE_FULL) != 0)
        return -4;
    if (phy_init(phy) != 0)
        return -2;
    if (phy_wait_link(phy, &scsr) != 0)
        return -3;
    if (dwc_eqos_start(ll, mac, scsr_mode(scsr)) != 0)
        return -1;
    g_started = 1;
    return 0;
}

int nxp_mcxn_enet_phy_addr(void)
{
    return g_phy_addr;
}

uint16_t nxp_mcxn_enet_phy_read(uint8_t reg)
{
    if (g_phy_addr < 0)
        return 0xFFFFU;
    return phy_read((uint32_t)g_phy_addr, reg);
}

uint32_t nxp_mcxn_enet_link_up(void)
{
    const uint32_t phy = (uint32_t)g_phy_addr;
    uint16_t bsr = 0;
    uint16_t scsr = 0;
    uint32_t mode;

    if (g_phy_addr < 0)
        return 0;
    /* The link bit latches low: the first read reports a past drop */
    if (dwc_eqos_mdio_read(phy, PHY_BMSR, &bsr) != 0 ||
            dwc_eqos_mdio_read(phy, PHY_BMSR, &bsr) != 0 ||
            (bsr & BMSR_LINK) == 0U ||
            dwc_eqos_mdio_read(phy, PHY_SCSR, &scsr) != 0) {
        return 0;
    }
    /* A failed restart leaves the interface stopped until the next init */
    if (g_started && !dwc_eqos_running())
        return 0;
    mode = scsr_mode(scsr);
    if (dwc_eqos_running() && (scsr & PHY_SCSR_ANDONE) != 0U &&
            mode != dwc_eqos_mode() && dwc_eqos_set_mode(mode) != 0) {
        return 0;
    }
    return 1U;
}
