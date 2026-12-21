/* stm32_eth.c
 *
 * Ethernet port for the STM32C5, STM32H5, STM32H7 and STM32N6: PHY setup,
 * MAC address and the N6 second DMA channel. The MAC, MTL and DMA run on
 * the shared DWC EQoS driver core (../dwc_eqos/dwc_eqos.c), with the chip
 * settings in dwc_eqos_port.h.
 *
 * Copyright (C) 2024-2026 wolfSSL Inc.
 *
 * This file is part of wolfIP TCP/IP stack.
 */
#include <stdint.h>
#include <string.h>
#include "config.h"
#include "stm32_eth.h"
#include "../dwc_eqos/dwc_eqos.h"
#include "../dwc_eqos/dwc_eqos_regs.h"

#if defined(STM32H7) || defined(STM32N6)
#define STM32_ETH_NEEDS_MDIO_DELAY 1    /* M55 at 600MHz needs stabilization */
#else
#define STM32_ETH_NEEDS_MDIO_DELAY 0
#endif

/* PHY registers */
#define PHY_REG_BCR      0x00U
#define PHY_REG_BSR      0x01U
#define PHY_REG_ID1      0x02U
#define PHY_REG_ANAR     0x04U
#define PHY_REG_ANLPAR   0x05U

/* PHY BCR bits */
#define PHY_BCR_RESET            (1U << 15)
#define PHY_BCR_SPEED_100        (1U << 13)
#define PHY_BCR_AUTONEG_ENABLE   (1U << 12)
#define PHY_BCR_POWER_DOWN       (1U << 11)
#define PHY_BCR_ISOLATE          (1U << 10)
#define PHY_BCR_RESTART_AUTONEG  (1U << 9)
#define PHY_BCR_FULL_DUPLEX      (1U << 8)

/* PHY BSR bits */
#define PHY_BSR_LINK_STATUS      (1U << 2)
#define PHY_BSR_AUTONEG_COMPLETE (1U << 5)

/* ANAR and ANLPAR technology bits */
#define PHY_AN_10_HALF           (1U << 5)
#define PHY_AN_10_FULL           (1U << 6)
#define PHY_AN_100_HALF          (1U << 7)
#define PHY_AN_100_FULL          (1U << 8)

#define PHY_ANAR_DEFAULT 0x01E1U

/* MMC good-frame and CRC error counters (debug) */
#define ETH_MMC_TX_PACKET_GOOD  EQOS_REG(0x0768U)
#define ETH_MMC_RX_PACKET_GOOD  EQOS_REG(0x0794U)
#define ETH_MMC_RX_CRC_ERR      EQOS_REG(0x07A4U)

#if defined(STM32N6)
/* DMA channel 1 (0x80 above channel 0) and MTL TX queue 1 */
#define ETH_DMAC1CR         EQOS_REG(0x1180U)
#define ETH_DMAC1TXCR       EQOS_REG(0x1184U)
#define ETH_DMAC1RXCR       EQOS_REG(0x1188U)
#define ETH_DMAC1TXDLAR     EQOS_REG(0x1194U)
#define ETH_DMAC1RXDLAR     EQOS_REG(0x119CU)
#define ETH_DMAC1TXDTPR     EQOS_REG(0x11A0U)
#define ETH_DMAC1RXDTPR     EQOS_REG(0x11A8U)
#define ETH_DMAC1TXRLR      EQOS_REG(0x11ACU)
#define ETH_DMAC1RXRLR      EQOS_REG(0x11B0U)
#define ETH_DMAC1IER        EQOS_REG(0x11B4U)
#define ETH_DMAC1SR         EQOS_REG(0x11E0U)
#define ETH_MTLTXQ1OMR      EQOS_REG(0x0D40U)

/* DMA channel 1 descriptor rings and buffers: the N6 needs both channels
 * running for the MAC to receive. Nothing is sent on it, and frames it
 * receives are not read. */
static struct dwc_eqos_desc rx_ring1[DWC_EQOS_RX_DESC]
    __attribute__((aligned(32))) DWC_EQOS_SECTION;
static struct dwc_eqos_desc tx_ring1[DWC_EQOS_TX_DESC]
    __attribute__((aligned(32))) DWC_EQOS_SECTION;
static uint8_t rx_buffers1[DWC_EQOS_RX_DESC][DWC_EQOS_BUF_SIZE]
    __attribute__((aligned(32))) DWC_EQOS_SECTION;
#endif

static int32_t phy_addr = -1;

int dwc_eqos_port_wait(volatile uint32_t *reg, uint32_t mask, uint32_t value,
                       uint32_t us)
{
    uint32_t loops = us * STM32_ETH_LOOPS_PER_US;

    while ((*reg & mask) != value) {
        if (loops == 0U)
            return -1;
        loops--;
    }
    return 0;
}

void stm32_eth_port_config(void)
{
#if defined(STM32N6)
    uint32_t i;
#endif

    /* Strict priority arbitration (CubeN6) */
    EQOS_MTL_OP_MODE = 0x00000060U;
    /* Giant packet size limit 1560 bytes (HAL default) */
    EQOS_MAC_EXT_CONFIG = 0x618U;
    EQOS_MAC_WDOG_TIMEOUT = 0x0U;
    /* Flow control off; zero-quanta pause disabled */
    EQOS_MAC_Q0_TX_FLOW = (1U << 7);
    EQOS_MAC_RX_FLOW = 0x0U;
#if defined(STM32N6)
    /* 1 us tick for the MAC: HCLK in MHz less 1 (HCLK ~200 MHz) */
    EQOS_MAC_1US_TIC = 199U;

    ETH_DMAC1CR = DWC_EQOS_CH_CTRL;
    ETH_DMAC1RXCR = EQOS_DMA_RX_CTRL_RBSZ(DWC_EQOS_BUF_SIZE) |
                    EQOS_DMA_RX_CTRL_RXPBL(DWC_EQOS_PBL);
    ETH_DMAC1TXCR = EQOS_DMA_TX_CTRL_TXPBL(DWC_EQOS_PBL);
    ETH_MTLTXQ1OMR = EQOS_MTL_TXQ_OP_TSF | EQOS_MTL_TXQ_OP_TXQEN |
                     EQOS_MTL_TXQ_OP_TQS(DWC_EQOS_MTL_TXQ_SIZE / 256U - 1U);
    /* RX queue 0 to DMA channel 0, queue 1 to channel 1 */
    EQOS_MTL_RXQ_DMA_MAP0 = (1U << 8);

    for (i = 0; i < DWC_EQOS_TX_DESC; i++) {
        tx_ring1[i].des0 = 0; tx_ring1[i].des1 = 0;
        tx_ring1[i].des2 = 0; tx_ring1[i].des3 = 0;
    }
    for (i = 0; i < DWC_EQOS_RX_DESC; i++) {
        rx_ring1[i].des0 = 0; rx_ring1[i].des1 = 0;
        rx_ring1[i].des2 = 0; rx_ring1[i].des3 = 0;
    }
    __asm volatile ("dsb sy" ::: "memory");
    ETH_DMAC1TXDLAR = DWC_EQOS_DMA_ADDR(&tx_ring1[0]);
    ETH_DMAC1RXDLAR = DWC_EQOS_DMA_ADDR(&rx_ring1[0]);
    ETH_DMAC1TXRLR = DWC_EQOS_TX_DESC - 1U;
    ETH_DMAC1RXRLR = DWC_EQOS_RX_DESC - 1U;
    ETH_DMAC1TXDTPR = DWC_EQOS_DMA_ADDR(&tx_ring1[0]);
    ETH_DMAC1RXDTPR = DWC_EQOS_DMA_ADDR(&rx_ring1[DWC_EQOS_RX_DESC - 1U]);
#endif
}

void stm32_eth_port_start(void)
{
#if defined(STM32N6)
    uint32_t j;

    ETH_MTLTXQ1OMR |= EQOS_MTL_TXQ_OP_FTQ;
    ETH_DMAC1TXCR |= EQOS_DMA_TX_CTRL_ST;
    ETH_DMAC1RXCR |= EQOS_DMA_RX_CTRL_SR;
    ETH_DMAC1SR = 0xFFFF; /* Clear all status */
    ETH_DMAC1IER = DWC_EQOS_DMA_INT_POLLED;
    __asm volatile ("dsb sy" ::: "memory");
    for (j = 0; j < DWC_EQOS_RX_DESC; j++) {
        rx_ring1[j].des0 = DWC_EQOS_DMA_ADDR(rx_buffers1[j]);
        rx_ring1[j].des1 = 0; rx_ring1[j].des2 = 0;
        __asm volatile ("dsb sy" ::: "memory");
        rx_ring1[j].des3 = EQOS_DES3_OWN | EQOS_RDES3_IOC | EQOS_RDES3_BUF1V;
    }
    __asm volatile ("dmb sy" ::: "memory");
    ETH_DMAC1RXDTPR = DWC_EQOS_DMA_ADDR(&rx_ring1[DWC_EQOS_RX_DESC - 1U]);
#endif
}

/* N6: stop DMA channel 1 and its interrupts with channel 0. It sends
 * nothing and its received frames are not read, so nothing is drained. */
void stm32_eth_port_stop(void)
{
#if defined(STM32N6)
    ETH_DMAC1IER = 0U;
    ETH_DMAC1TXCR &= ~EQOS_DMA_TX_CTRL_ST;
    ETH_DMAC1RXCR &= ~EQOS_DMA_RX_CTRL_SR;
#endif
}

#if STM32_ETH_NEEDS_MDIO_DELAY
static void eth_delay(uint32_t count)
{
    volatile uint32_t i;
    for (i = 0; i < count; i++) { }
}
#endif

/* PHY register value, 0xFFFF when the MDIO transfer fails */
static uint16_t eth_mdio_read(uint32_t phy, uint32_t reg)
{
    uint16_t value = 0xFFFFU;

    if (dwc_eqos_mdio_read(phy, reg, &value) != 0)
        value = 0xFFFFU;
    return value;
}

static int32_t eth_detect_phy(void)
{
    uint32_t addr;
    for (addr = 0U; addr < 32U; addr++) {
        uint16_t id1 = eth_mdio_read(addr, PHY_REG_ID1);
        if (id1 != 0xFFFFU && id1 != 0x0000U) {
            return (int32_t)addr;
        }
    }
    return -1;
}

static void eth_phy_init(void)
{
    uint32_t timeout;
    uint16_t ctrl;
    uint16_t bsr;

    if (phy_addr < 0) {
        phy_addr = eth_detect_phy();
        if (phy_addr < 0) {
            phy_addr = 0;
            return; /* No PHY found: skip init to avoid long timeouts */
        }
    }

    /* Reset PHY. PHY reset typically completes in <1 ms; allow ~1 s
     * worst case at the H5's 32 MHz HSI / CR=4 MDC speed. */
    if (dwc_eqos_mdio_write((uint32_t)phy_addr, PHY_REG_BCR,
                            PHY_BCR_RESET) != 0) {
        return;
    }
    timeout = 5000U;
    do {
        ctrl = eth_mdio_read((uint32_t)phy_addr, PHY_REG_BCR);
    } while ((ctrl & PHY_BCR_RESET) != 0U && --timeout != 0U);

    /* Configure PHY for auto-negotiation. */
    ctrl &= ~(PHY_BCR_POWER_DOWN | PHY_BCR_ISOLATE | PHY_BCR_SPEED_100 |
              PHY_BCR_FULL_DUPLEX);
    ctrl |= PHY_BCR_AUTONEG_ENABLE | PHY_BCR_RESTART_AUTONEG;
    if (dwc_eqos_mdio_write((uint32_t)phy_addr, PHY_REG_ANAR,
                            PHY_ANAR_DEFAULT) != 0 ||
            dwc_eqos_mdio_write((uint32_t)phy_addr, PHY_REG_BCR,
                                ctrl) != 0) {
        return;
    }

    /* Wait for auto-negotiation complete. With a cable plugged in
     * aneg takes ~3 s; without a cable it never completes. Cap the
     * wait so boot proceeds (with link DOWN) in ~5 s instead of ~40 s. */
    timeout = 20000U;
    do {
        bsr = eth_mdio_read((uint32_t)phy_addr, PHY_REG_BSR);
        bsr |= eth_mdio_read((uint32_t)phy_addr, PHY_REG_BSR);
    } while ((bsr & PHY_BSR_AUTONEG_COMPLETE) == 0U && --timeout != 0U);

    /* Wait for link up. Link comes up promptly once aneg finishes; a short
     * timeout is enough, as without a cable the previous loop has already
     * burned its budget. */
    timeout = 5000U;
    do {
        bsr = eth_mdio_read((uint32_t)phy_addr, PHY_REG_BSR);
        bsr |= eth_mdio_read((uint32_t)phy_addr, PHY_REG_BSR);
    } while ((bsr & PHY_BSR_LINK_STATUS) == 0U && --timeout != 0U);
}

/* MAC speed and duplex resolved from the abilities both ends advertise
 * (IEEE 802.3 Annex 28B.3 priority). 100 Mbit/s full duplex without a PHY
 * or a completed autonegotiation with a common mode. */
static uint32_t eth_phy_mode(void)
{
    uint32_t mode = DWC_EQOS_MODE_100M | DWC_EQOS_MODE_FULL;
    uint16_t bsr;
    uint16_t common;

    if (phy_addr >= 0) {
        /* Read BSR twice (latched low). */
        bsr = eth_mdio_read((uint32_t)phy_addr, PHY_REG_BSR);
        bsr |= eth_mdio_read((uint32_t)phy_addr, PHY_REG_BSR);

        if ((bsr & PHY_BSR_AUTONEG_COMPLETE) != 0U) {
            common = (uint16_t)(eth_mdio_read((uint32_t)phy_addr,
                                              PHY_REG_ANAR) &
                                eth_mdio_read((uint32_t)phy_addr,
                                              PHY_REG_ANLPAR));
            if ((common & PHY_AN_100_FULL) != 0U)
                mode = DWC_EQOS_MODE_100M | DWC_EQOS_MODE_FULL;
            else if ((common & PHY_AN_100_HALF) != 0U)
                mode = DWC_EQOS_MODE_100M;
            else if ((common & PHY_AN_10_FULL) != 0U)
                mode = DWC_EQOS_MODE_FULL;
            else if ((common & PHY_AN_10_HALF) != 0U)
                mode = 0U;
        }
    }
    return mode;
}

/* 96-bit unique device ID, hashed into the default MAC. The N6 holds its
 * unique ID in BSEC, so it keeps a fixed MAC. */
#if defined(STM32H7)
#define STM32_ETH_UID_BASE  0x1FF1E800UL
#elif defined(STM32H5)
#define STM32_ETH_UID_BASE  0x08FFF800UL
/* The unique ID cannot be read through the instruction cache: with ICACHE
 * enabled the load takes a bus fault, so the cache is turned off for it. */
#define STM32_ETH_ICACHE_CR (*(volatile uint32_t *)0x40030400UL)
#define STM32_ETH_ICACHE_SR (*(volatile uint32_t *)0x40030404UL)
#define STM32_ETH_ICACHE_CR_EN    (1U << 0)
#define STM32_ETH_ICACHE_SR_BUSYF (1U << 0)
#endif
#define FNV1A_OFFSET_BASIS  2166136261U
#define FNV1A_PRIME         16777619U

static void stm32_eth_generate_mac(uint8_t mac[6])
{
#ifdef STM32_ETH_UID_BASE
    const volatile uint32_t *uid = (const volatile uint32_t *)STM32_ETH_UID_BASE;
    uint32_t h = FNV1A_OFFSET_BASIS;
    uint32_t i;
    uint32_t id[3];
#ifdef STM32_ETH_ICACHE_CR
    uint32_t icache_en = STM32_ETH_ICACHE_CR & STM32_ETH_ICACHE_CR_EN;
#endif
#endif

    /* Generate a locally-administered MAC address. */
    mac[0] = 0x02;
    mac[1] = 0x11;
#ifdef STM32_ETH_UID_BASE
    /* FNV-1a of the unique ID: two boards on one LAN are very unlikely to
     * share a MAC */
#ifdef STM32_ETH_ICACHE_CR
    if (icache_en) {
        while ((STM32_ETH_ICACHE_SR & STM32_ETH_ICACHE_SR_BUSYF) != 0U) {
        }
        STM32_ETH_ICACHE_CR &= ~STM32_ETH_ICACHE_CR_EN;
        __asm volatile ("dsb sy" ::: "memory");
        __asm volatile ("isb sy" ::: "memory");
    }
#endif
    for (i = 0; i < 3U; i++) {
        id[i] = uid[i];
    }
#ifdef STM32_ETH_ICACHE_CR
    if (icache_en) {
        STM32_ETH_ICACHE_CR |= STM32_ETH_ICACHE_CR_EN;
        __asm volatile ("dsb sy" ::: "memory");
        __asm volatile ("isb sy" ::: "memory");
    }
#endif
    for (i = 0; i < 12U; i++) {
        h = (h ^ ((id[i / 4U] >> ((i % 4U) * 8U)) & 0xFFU)) * FNV1A_PRIME;
    }
    for (i = 2; i < 6U; i++) {
        h = (h ^ i) * FNV1A_PRIME;
        mac[i] = (uint8_t)(h >> 24);
    }
#else
    mac[2] = 0xCC;
    mac[3] = 0xDD;
    mac[4] = 0x55;
    mac[5] = 0x66;
#endif
}

void stm32_eth_get_stats(uint32_t *polls, uint32_t *pkts)
{
    struct dwc_eqos_stats st;

    dwc_eqos_stats_get(&st);
    if (polls) *polls = st.polls;
    if (pkts) *pkts = st.rx_frames;
}

uint32_t stm32_eth_get_rx_des3(void)
{
    return dwc_eqos_rx_des3(0);
}

uint32_t stm32_eth_get_dmacsr(void)
{
    uint32_t val = EQOS_DMA_CH0_STAT;
    if (val & EQOS_DMA_INT_RBU) {
        EQOS_DMA_CH0_STAT = EQOS_DMA_INT_RBU; /* W1C */
    }
    return val;
}

#ifdef DEBUG_H5_ETH
uint32_t stm32_eth_get_tx_count(void)
{
    struct dwc_eqos_stats st;

    dwc_eqos_stats_get(&st);
    return st.tx_frames;
}

uint32_t stm32_eth_get_tx_des3(uint32_t i)
{
    return dwc_eqos_tx_des3(i);
}

uint32_t stm32_eth_get_mac_rx_frames(void)
{
    return ETH_MMC_RX_PACKET_GOOD;
}

uint32_t stm32_eth_get_mac_tx_frames(void)
{
    return ETH_MMC_TX_PACKET_GOOD;
}

uint32_t stm32_eth_get_mac_rx_errors(void)
{
    return ETH_MMC_RX_CRC_ERR;
}
#endif

int stm32_eth_init(struct wolfIP_ll_dev *ll, const uint8_t *mac)
{
    uint8_t local_mac[6];
    uint16_t phy_id1, phy_bsr;

    if (ll == NULL) return -1;

    if (mac == NULL) {
        stm32_eth_generate_mac(local_mac);
        mac = local_mac;
    }

    dwc_eqos_stop();
    if (dwc_eqos_reset(DWC_EQOS_MODE_100M | DWC_EQOS_MODE_FULL) != 0) {
        return -2;
    }
#if STM32_ETH_NEEDS_MDIO_DELAY
    /* Wait for MAC internal state to stabilize after reset. */
    eth_delay(400000); /* ~1ms at 400MHz SYSCLK */
#endif
    eth_phy_init();
    if (dwc_eqos_start(ll, mac, eth_phy_mode()) != 0) {
        return -1;
    }

    /* An earlier MDIO timeout stays latched until the next reset, so these
     * reads also fail after any failed PHY access during init */
    if (dwc_eqos_mdio_read((uint32_t)phy_addr, PHY_REG_ID1, &phy_id1) != 0 ||
            dwc_eqos_mdio_read((uint32_t)phy_addr, PHY_REG_BSR,
                               &phy_bsr) != 0) {
        dwc_eqos_stop();
        return -3;
    }

    return ((phy_id1 & 0xFF00u) << 8) | ((phy_bsr & 0x04u) ? 0x100 : 0) |
           (phy_addr & 0xFF);
}
