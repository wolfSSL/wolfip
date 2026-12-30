/* dwc_eqos.c
 *
 * wolfIP driver core for the Synopsys DesignWare Ethernet QoS controller:
 * MAC, MTL and DMA setup, the descriptor rings, poll() and send(). The port
 * supplies the chip settings in dwc_eqos_port.h and sets up clocks, pins and
 * the PHY (see README.md).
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
/* Lets the port header define the inline helpers the core uses */
#define DWC_EQOS_CORE
#include "dwc_eqos.h"
#include "dwc_eqos_regs.h"

#define RX_DESC_NUM     DWC_EQOS_RX_DESC
#define TX_DESC_NUM     DWC_EQOS_TX_DESC

/* The ring length registers take 1 to 1024 descriptors; a ring needs two,
 * as a full transmit ring keeps one free */
#if (DWC_EQOS_RX_DESC < 2) || (DWC_EQOS_RX_DESC > 1024)
#error "DWC_EQOS_RX_DESC must be 2 to 1024"
#endif
#if (DWC_EQOS_TX_DESC < 2) || (DWC_EQOS_TX_DESC > 1024)
#error "DWC_EQOS_TX_DESC must be 2 to 1024"
#endif
#if (DWC_EQOS_PBL != 1) && (DWC_EQOS_PBL != 2) && (DWC_EQOS_PBL != 4) && \
    (DWC_EQOS_PBL != 8) && (DWC_EQOS_PBL != 16) && (DWC_EQOS_PBL != 32)
#error "DWC_EQOS_PBL must be 1, 2, 4, 8, 16 or 32"
#endif
#if (DWC_EQOS_DESC_SKIP_WORDS % 2) != 0
#error "DWC_EQOS_DESC_SKIP_WORDS must be even (64-bit bus)"
#endif

#define EQOS_ALIGNED    __attribute__((aligned(DWC_EQOS_ALIGN)))

/* Keeps every buffer of the arrays below aligned */
typedef char eqos_buf_size_check[
    ((DWC_EQOS_BUF_SIZE % DWC_EQOS_ALIGN) == 0U) ? 1 : -1];
/* A frame send() takes fits its buffer */
typedef char eqos_max_frame_check[
    (DWC_EQOS_MAX_FRAME_LEN <= DWC_EQOS_BUF_SIZE) ? 1 : -1];
/* send() takes every frame wolfIP queues: a frame it refuses would be
 * retried forever */
typedef char eqos_link_mtu_check[
    (LINK_MTU <= DWC_EQOS_MAX_FRAME_LEN) ? 1 : -1];
/* The DMA skips as many descriptor words (DSL) as the struct has */
#if (DWC_EQOS_DESC_SKIP_WORDS) != \
    ((((DWC_EQOS_CH_CTRL) >> 18) & 0x7U) * (DWC_EQOS_DSL_WORDS))
#error "DWC_EQOS_CH_CTRL DSL must match DWC_EQOS_DESC_SKIP_WORDS"
#endif

#define DSB()   __asm__ volatile ("dsb" ::: "memory")
#define DMB()   __asm__ volatile ("dmb" ::: "memory")

static struct dwc_eqos_desc g_rx_desc[RX_DESC_NUM] EQOS_ALIGNED
    DWC_EQOS_SECTION;
static struct dwc_eqos_desc g_tx_desc[TX_DESC_NUM] EQOS_ALIGNED
    DWC_EQOS_SECTION;
static uint8_t g_rx_buf[RX_DESC_NUM][DWC_EQOS_BUF_SIZE] EQOS_ALIGNED
    DWC_EQOS_SECTION;
static uint8_t g_tx_buf[TX_DESC_NUM][DWC_EQOS_BUF_SIZE] EQOS_ALIGNED
    DWC_EQOS_SECTION;

static uint32_t g_rx_idx;
static uint32_t g_tx_idx;
static int g_running;
/* Set when an MDIO transfer times out: later ones fail at once, so the PHY
 * waits cannot each wait for the timeout. Cleared by dwc_eqos_reset(). */
static int g_mdio_failed;
/* MAC address and mode of the running MAC, to restart it */
static uint8_t g_mac[6];
static uint32_t g_mode;

#if DWC_EQOS_IRQ
static volatile uint32_t g_rx_pending;
static volatile uint32_t g_bus_error_pending;
#endif
static volatile uint32_t g_bus_errors;
#if DWC_EQOS_STATS
static struct dwc_eqos_stats g_stats;
#endif

/* DMA address of ring[idx], idx up to the ring size (the end of the ring).
 * Translated from the ring base: the end of a ring at the top of a memory
 * may be outside the range DWC_EQOS_DMA_ADDR() translates. */
static uint32_t desc_addr(const struct dwc_eqos_desc *ring, uint32_t idx)
{
    return DWC_EQOS_DMA_ADDR(ring) +
           idx * (uint32_t)sizeof(struct dwc_eqos_desc);
}

uint32_t dwc_eqos_mdio_cr(uint32_t csr_hz)
{
    uint32_t mhz = csr_hz / 1000000U;

    /* MDC = CSR clock / divider, at most 2.5 MHz */
    if (mhz < 35U)
        return 2U;      /* / 16 */
    if (mhz < 60U)
        return 3U;      /* / 26 */
    if (mhz < 100U)
        return 0U;      /* / 42 */
    if (mhz < 150U)
        return 1U;      /* / 62 */
    if (mhz < 250U)
        return 4U;      /* / 102 */
    if (mhz < 300U)
        return 5U;      /* / 124 */
    if (mhz < 500U)
        return 6U;      /* / 204 */
    return 7U;          /* / 324, up to 800 MHz */
}

static int mdio_wait(void)
{
    int ret = dwc_eqos_port_wait(&EQOS_MAC_MDIO_ADDR, EQOS_MDIO_ADDR_GB, 0U,
                                 DWC_EQOS_MDIO_TIMEOUT_US);

    if (ret != 0)
        g_mdio_failed = 1;
    return ret;
}

/* Wait until the MDIO interface is idle; fails at once after an earlier
 * timeout */
static int mdio_start(void)
{
    if (g_mdio_failed)
        return -1;
    return mdio_wait();
}

int dwc_eqos_mdio_read(uint32_t phy, uint32_t reg, uint16_t *value)
{
    uint32_t cr = EQOS_MDIO_ADDR_CR(DWC_EQOS_MDIO_CR);
    int ret = -1;

    if (value != NULL)
        ret = mdio_start();
    if (ret == 0) {
        EQOS_MAC_MDIO_ADDR = cr | EQOS_MDIO_ADDR_GOC_READ |
                             EQOS_MDIO_ADDR_PA(phy) |
                             EQOS_MDIO_ADDR_RDA(reg) | EQOS_MDIO_ADDR_GB;
        ret = mdio_wait();
    }
    if (ret == 0)
        *value = (uint16_t)(EQOS_MAC_MDIO_DATA & EQOS_MDIO_DATA_GD_MASK);
    return ret;
}

int dwc_eqos_mdio_write(uint32_t phy, uint32_t reg, uint16_t value)
{
    uint32_t cr = EQOS_MDIO_ADDR_CR(DWC_EQOS_MDIO_CR);
    int ret = mdio_start();

    if (ret == 0) {
        EQOS_MAC_MDIO_DATA = value;
        EQOS_MAC_MDIO_ADDR = cr | EQOS_MDIO_ADDR_GOC_WRITE |
                             EQOS_MDIO_ADDR_PA(phy) |
                             EQOS_MDIO_ADDR_RDA(reg) | EQOS_MDIO_ADDR_GB;
        ret = mdio_wait();
    }
    return ret;
}

static void frame_copy(uint8_t *dst, const uint8_t *src, uint32_t len)
{
#if DWC_EQOS_STATS
    uint32_t start = DWC_EQOS_CYCLES();
#endif

    memcpy(dst, src, len);
#if DWC_EQOS_STATS
    g_stats.copy_cycles += DWC_EQOS_CYCLES() - start;
#endif
}

static void irq_disable(void)
{
    EQOS_DMA_CH0_INT_EN = 0U;
    DWC_EQOS_IRQ_DISABLE();
}

#if DWC_EQOS_IRQ
static void irq_enable(void)
{
    g_rx_pending = 1U;  /* look at the ring once, frames may be waiting */
    EQOS_DMA_CH0_STAT = EQOS_DMA_INT_RI | EQOS_DMA_INT_FBE |
                        EQOS_DMA_INT_NI | EQOS_DMA_INT_AI;
    EQOS_DMA_CH0_INT_EN = EQOS_DMA_INT_RI | EQOS_DMA_INT_NI |
                          EQOS_DMA_INT_FBE | EQOS_DMA_INT_AI;
    DWC_EQOS_IRQ_ENABLE();
}

void DWC_EQOS_IRQ_HANDLER(void)
{
    uint32_t stat = EQOS_DMA_CH0_STAT & (EQOS_DMA_INT_RI | EQOS_DMA_INT_FBE |
                                         EQOS_DMA_INT_NI | EQOS_DMA_INT_AI);

    EQOS_DMA_CH0_STAT = stat;
    if ((stat & EQOS_DMA_INT_RI) != 0U)
        g_rx_pending = 1U;
    if ((stat & EQOS_DMA_INT_FBE) != 0U) {
        g_bus_errors++;
        g_bus_error_pending = 1U;
    }
    DSB();
}
#endif

int dwc_eqos_reset(uint32_t mode)
{
    uint32_t cfg = DWC_EQOS_MAC_CONFIG & EQOS_MAC_CONFIG_PS;

    g_running = 0;
    g_mdio_failed = 0;
    if ((mode & DWC_EQOS_MODE_100M) != 0U)
        cfg |= EQOS_MAC_CONFIG_FES;
    if ((mode & DWC_EQOS_MODE_FULL) != 0U)
        cfg |= EQOS_MAC_CONFIG_DM;
    EQOS_DMA_MODE |= EQOS_DMA_MODE_SWR;
#if DWC_EQOS_RESET_SETS_MODE
    /* RMII: select the speed and duplex while the reset runs, as the NXP
     * SDK does. Keep this write between setting SWR and waiting for it to
     * clear. */
    EQOS_MAC_CONFIG = cfg;
#else
    (void)cfg;
#endif
    if (dwc_eqos_port_wait(&EQOS_DMA_MODE, EQOS_DMA_MODE_SWR, 0U,
                           DWC_EQOS_RESET_TIMEOUT_US) != 0) {
        return -1;
    }
    irq_disable();
    EQOS_MAC_MDIO_ADDR = EQOS_MDIO_ADDR_CR(DWC_EQOS_MDIO_CR);
    return 0;
}

void dwc_eqos_stop(void)
{
    irq_disable();
    /* The reverse of the start: the transmit DMA never runs with TE at 0
     * (ERR051222). Let the frame in flight leave the DMA and the MTL queue
     * before TE clears; a timeout (no link) only cuts it short. */
    EQOS_DMA_CH0_TX_CTRL &= ~EQOS_DMA_TX_CTRL_ST;
    if (dwc_eqos_port_wait(&EQOS_DMA_DEBUG_STATUS0, EQOS_DMA_DEBUG_TPS0_MASK,
                           0U, DWC_EQOS_STOP_TIMEOUT_US) == 0) {
        (void)dwc_eqos_port_wait(&EQOS_MTL_TXQ0_DEBUG,
                                 EQOS_MTL_TXQ_DEBUG_TXQSTS |
                                 EQOS_MTL_TXQ_DEBUG_TRCSTS, 0U,
                                 DWC_EQOS_STOP_TIMEOUT_US);
    }
    DWC_EQOS_PORT_STOP();
    EQOS_MAC_CONFIG &= ~(EQOS_MAC_CONFIG_RE | EQOS_MAC_CONFIG_TE);
    EQOS_DMA_CH0_RX_CTRL &= ~EQOS_DMA_RX_CTRL_SR;
    g_running = 0;
}

/* Hand receive descriptor idx (back) to the DMA. The write-back overwrote
 * the buffer address, so the whole read format is rewritten. */
static void rx_desc_arm(uint32_t idx)
{
    struct dwc_eqos_desc *d = &g_rx_desc[idx];

    d->des0 = DWC_EQOS_DMA_ADDR(g_rx_buf[idx]);
    d->des1 = 0U;
    d->des2 = 0U;
    DMB();
    d->des3 = EQOS_DES3_OWN | EQOS_RDES3_BUF1V | EQOS_RDES3_IOC;
}

static void rings_init(void)
{
    uint32_t i;

    for (i = 0; i < RX_DESC_NUM; i++)
        rx_desc_arm(i);
    for (i = 0; i < TX_DESC_NUM; i++) {
        g_tx_desc[i].des0 = 0U;
        g_tx_desc[i].des1 = 0U;
        g_tx_desc[i].des2 = 0U;
        g_tx_desc[i].des3 = 0U;
    }
    g_rx_idx = 0U;
    g_tx_idx = 0U;
    DSB();
}

/* MTL queue size field for size bytes of a FIFO of 128 << fifo bytes */
static uint32_t mtl_queue_size(uint32_t size, uint32_t fifo)
{
    if (size == 0U)
        size = 128UL << fifo;
    return (size / 256U) - 1U;
}

static void hw_start(void)
{
    uint32_t hw = EQOS_MAC_HW_FEATURE1;
    uint32_t cfg = DWC_EQOS_MAC_CONFIG;

    if ((g_mode & DWC_EQOS_MODE_100M) != 0U)
        cfg |= EQOS_MAC_CONFIG_FES;
    if ((g_mode & DWC_EQOS_MODE_FULL) != 0U)
        cfg |= EQOS_MAC_CONFIG_DM;

    /* DMA channel 0: descriptors in a ring, one buffer each. The receive
     * tail points at the last descriptor handed back, which the DMA does
     * not use until the next one is handed back. */
    rings_init();
    EQOS_DMA_CH0_CTRL = DWC_EQOS_CH_CTRL;
    EQOS_DMA_CH0_TXDESC_RLEN = TX_DESC_NUM - 1U;
    EQOS_DMA_CH0_RXDESC_RLEN = RX_DESC_NUM - 1U;
    EQOS_DMA_CH0_TXDESC_LIST = desc_addr(g_tx_desc, 0U);
    EQOS_DMA_CH0_RXDESC_LIST = desc_addr(g_rx_desc, 0U);
    EQOS_DMA_CH0_TXDESC_TAIL = desc_addr(g_tx_desc, 0U);
    EQOS_DMA_CH0_RXDESC_TAIL = desc_addr(g_rx_desc, RX_DESC_NUM - 1U);
    EQOS_DMA_SYSBUS_MODE = DWC_EQOS_SYSBUS;
    EQOS_DMA_CH0_TX_CTRL = EQOS_DMA_TX_CTRL_TXPBL(DWC_EQOS_PBL)
#if DWC_EQOS_TX_OSF
                           | EQOS_DMA_TX_CTRL_OSF
#endif
                           ;
    EQOS_DMA_CH0_RX_CTRL = EQOS_DMA_RX_CTRL_RXPBL(DWC_EQOS_PBL) |
                           EQOS_DMA_RX_CTRL_RBSZ(DWC_EQOS_BUF_SIZE);

    /* MTL queue 0, store and forward */
    EQOS_MTL_TXQ0_OP_MODE = EQOS_MTL_TXQ_OP_TSF | EQOS_MTL_TXQ_OP_TXQEN |
        EQOS_MTL_TXQ_OP_TQS(mtl_queue_size(DWC_EQOS_MTL_TXQ_SIZE,
                                           EQOS_HW_FEATURE1_TXFIFOSIZE(hw)));
    EQOS_MTL_RXQ0_OP_MODE = EQOS_MTL_RXQ_OP_RSF |
        EQOS_MTL_RXQ_OP_RQS(mtl_queue_size(DWC_EQOS_MTL_RXQ_SIZE,
                                           EQOS_HW_FEATURE1_RXFIFOSIZE(hw)));

    /* MAC. The address registers latch on the write of the low word. */
    EQOS_MAC_ADDR0_HIGH = EQOS_MAC_ADDR_HIGH_AE |
                          ((uint32_t)g_mac[5] << 8) | (uint32_t)g_mac[4];
    EQOS_MAC_ADDR0_LOW = ((uint32_t)g_mac[3] << 24) |
                         ((uint32_t)g_mac[2] << 16) |
                         ((uint32_t)g_mac[1] << 8) | (uint32_t)g_mac[0];
    EQOS_MAC_PKT_FILTER = DWC_EQOS_PKT_FILTER;
#ifdef DWC_EQOS_RXQ_CTRL0
    EQOS_MAC_RXQ_CTRL0 = DWC_EQOS_RXQ_CTRL0;
#endif
    EQOS_MAC_INT_ENABLE = 0U;
    EQOS_MMC_RX_INT_MASK = 0xFFFFFFFFUL;
    EQOS_MMC_TX_INT_MASK = 0xFFFFFFFFUL;
    EQOS_MAC_CONFIG = cfg;
    DWC_EQOS_PORT_CONFIG();

    EQOS_DMA_CH0_STAT = 0xFFFFFFFFUL;
#if DWC_EQOS_IRQ
    irq_enable();
#else
    EQOS_DMA_CH0_INT_EN = DWC_EQOS_DMA_INT_POLLED;
#endif
    /* The MAC transmitter before the transmit DMA: with the DMA running and
     * TE at 0, a false FSM timeout safety interrupt fires (ERR051222). The
     * receive DMA before the MAC receiver, so that frames do not fill the
     * receive FIFO first. */
    EQOS_MAC_CONFIG = cfg | EQOS_MAC_CONFIG_TE;
    EQOS_DMA_CH0_TX_CTRL |= EQOS_DMA_TX_CTRL_ST;
    EQOS_DMA_CH0_RX_CTRL |= EQOS_DMA_RX_CTRL_SR;
    EQOS_MAC_CONFIG = cfg | EQOS_MAC_CONFIG_TE | EQOS_MAC_CONFIG_RE;
    DWC_EQOS_PORT_START();
    g_running = 1;
}

/* Give the current receive descriptor back to the DMA and move the tail to
 * it. The DMA owns the descriptors before the tail, and it leaves a suspend
 * on a full ring only when the tail value changes: rewriting one fixed value
 * left the STM32H7 stalled after each burst. */
static void rx_release(void)
{
    rx_desc_arm(g_rx_idx);
    DSB();
    EQOS_DMA_CH0_RXDESC_TAIL = desc_addr(g_rx_desc, g_rx_idx);
    g_rx_idx = (g_rx_idx + 1U) % RX_DESC_NUM;
}

int dwc_eqos_set_mode(uint32_t mode)
{
    int ret;

    if (!g_running)
        return -1;
    dwc_eqos_stop();
    g_mode = mode;
    ret = dwc_eqos_reset(mode);
    if (ret == 0)
        hw_start();
    return ret;
}

/* Reset and restart the MAC and DMA with fresh rings. Rare, and kept out
 * of line so that poll() and send() stay small. */
static int __attribute__((noinline)) restart(void)
{
    return dwc_eqos_set_mode(g_mode);
}

/* A fatal bus error stops the DMA. Restart it, dropping the frames in the
 * rings, so the interface does not stay dead. Returns -1 when the reset
 * fails: the interface stays stopped until the port initializes it again. */
static int bus_error_check(void)
{
    uint32_t err;
    int ret = 0;

#if DWC_EQOS_IRQ
    /* Clear only a flag that was set: one the handler sets between the read
     * and the clear would be lost, and the stopped DMA raises no more
     * interrupts. One set after the read leads to the restart below
     * anyway. */
    err = g_bus_error_pending;
    if (err != 0U)
        g_bus_error_pending = 0U;
#else
    err = EQOS_DMA_CH0_STAT & EQOS_DMA_INT_FBE;
    if (err != 0U) {
        EQOS_DMA_CH0_STAT = EQOS_DMA_INT_FBE | EQOS_DMA_INT_AI;
        g_bus_errors++;
    }
#endif
    if (err != 0U)
        ret = restart();
    return ret;
}

static int eth_poll(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    struct dwc_eqos_desc *d;
    uint32_t des3;
    uint32_t flen;
    uint32_t n;
    int bad;
    int ret = 0;
    (void)dev;

    /* Stopped by a failed restart */
    if (!g_running || bus_error_check() != 0)
        return 0;
#if DWC_EQOS_IRQ
    if (g_rx_pending == 0U)
        return 0;
#endif
    /* Skip errored frames (FIFO overruns, CRC errors) and look at the next
     * descriptor. wolfIP takes 0 as "ring empty", so returning 0 for a bad
     * frame would leave the rest of a full ring for the next poll. A
     * dribble nibble alone is kept: the STM32N6 RMII receive path flags
     * good frames with it after some resets (see README). The error bits
     * count only with the ES summary bit, as the m33mu emulator leaves
     * BUF1V (bit 24, CE in the write-back) set in good frames. */
    for (n = 0; n < RX_DESC_NUM && ret == 0; n++) {
        d = &g_rx_desc[g_rx_idx];
        des3 = d->des3;
#if DWC_EQOS_IRQ
        if ((des3 & EQOS_DES3_OWN) != 0U) {
            /* Ring drained: wait for the next receive interrupt. Look
             * again after clearing, in case a frame landed in between. */
            g_rx_pending = 0U;
            DMB();
            des3 = d->des3;
            if ((des3 & EQOS_DES3_OWN) == 0U)
                g_rx_pending = 1U;
        }
#endif
        if ((des3 & EQOS_DES3_OWN) != 0U)
            break;

        DMB();
        flen = des3 & EQOS_RDES3_PL_MASK;
        bad = (des3 & EQOS_RDES3_ES) != 0U &&
              (des3 & EQOS_RDES3_ERRORS) != 0U;
        if (!bad && (des3 & (EQOS_RDES3_FD | EQOS_RDES3_LD |
                             EQOS_RDES3_CTXT)) ==
                    (EQOS_RDES3_FD | EQOS_RDES3_LD) &&
                flen > 0U && flen <= len && flen <= DWC_EQOS_BUF_SIZE &&
                frame != NULL) {
            frame_copy((uint8_t *)frame, g_rx_buf[g_rx_idx], flen);
            ret = (int)flen;
        }
#if DWC_EQOS_STATS
        else {
            g_stats.rx_errors++;
        }
#endif
        rx_release();
    }
    return ret;
}

static int eth_send(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    uint32_t idx;
    uint32_t next;
    struct dwc_eqos_desc *d;
    (void)dev;

    if (frame == NULL || len == 0U || len > DWC_EQOS_MAX_FRAME_LEN)
        return -1;
    /* Stopped by a failed restart: drop at once */
    if (!g_running || bus_error_check() != 0)
        return -1;
    idx = g_tx_idx;
    next = (idx + 1U) % TX_DESC_NUM;
    d = &g_tx_desc[idx];
    /* Ring full: wolfIP polls again soon and retries the frame (TCP data
     * and ACKs) rather than wait here inside wolfIP_poll(). One descriptor
     * stays free: the owned descriptors run up to just before idx, so with
     * next owned, filling idx would move the tail onto the oldest pending
     * descriptor, which the DMA reads as an empty ring. */
    if ((d->des3 & EQOS_DES3_OWN) != 0U ||
            (g_tx_desc[next].des3 & EQOS_DES3_OWN) != 0U) {
#if DWC_EQOS_STATS
        g_stats.tx_ring_full++;
#endif
        return -WOLFIP_EAGAIN;
    }

    /* wolfIP reuses its buffer when send() returns, so the frame is copied
     * into the ring and sent in the background. The MAC pads short frames
     * and appends the FCS. */
    frame_copy(g_tx_buf[idx], (const uint8_t *)frame, len);
    d->des0 = DWC_EQOS_DMA_ADDR(g_tx_buf[idx]);
    d->des1 = 0U;
    d->des2 = EQOS_TDES2_B1L(len);
    DMB();
    d->des3 = EQOS_DES3_OWN | EQOS_TDES3_FD | EQOS_TDES3_LD |
              EQOS_TDES3_FL(len);
    DSB();
    g_tx_idx = next;
    /* The tail points past the last descriptor handed over: the end of
     * the ring after the last one */
    EQOS_DMA_CH0_TXDESC_TAIL = desc_addr(g_tx_desc,
        (next == 0U) ? TX_DESC_NUM : next);
    return (int)len;
}

#if DWC_EQOS_STATS
static int eth_poll_stats(struct wolfIP_ll_dev *dev, void *frame,
                          uint32_t len)
{
    uint32_t start = DWC_EQOS_CYCLES();
    int ret = eth_poll(dev, frame, len);
    uint32_t cycles = DWC_EQOS_CYCLES() - start;

    g_stats.polls++;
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
    uint32_t start = DWC_EQOS_CYCLES();
    int ret = eth_send(dev, frame, len);

    g_stats.tx_cycles += DWC_EQOS_CYCLES() - start;
    if (ret > 0) {
        g_stats.tx_bytes += (uint32_t)ret;
        g_stats.tx_frames++;
    }
    return ret;
}

void dwc_eqos_stats_get(struct dwc_eqos_stats *st)
{
    if (st != NULL) {
        memcpy(st, &g_stats, sizeof(*st));
        st->core_hz = DWC_EQOS_CORE_HZ();
    }
}

void dwc_eqos_stats_reset(void)
{
    memset(&g_stats, 0, sizeof(g_stats));
}
#endif

int dwc_eqos_start(struct wolfIP_ll_dev *ll, const uint8_t *mac,
                   uint32_t mode)
{
    if (ll == NULL || mac == NULL)
        return -1;
    memcpy(g_mac, mac, sizeof(g_mac));
    g_mode = mode;
#if DWC_EQOS_IRQ
    g_bus_error_pending = 0U;
#endif
    hw_start();

    memcpy(ll->mac, mac, sizeof(ll->mac));
    memset(ll->ifname, 0, sizeof(ll->ifname));
    memcpy(ll->ifname, "eth0", 4);
    ll->mtu = LINK_MTU;
#if DWC_EQOS_STATS
    ll->poll = eth_poll_stats;
    ll->send = eth_send_stats;
#else
    ll->poll = eth_poll;
    ll->send = eth_send;
#endif
    return 0;
}

uint32_t dwc_eqos_mode(void)
{
    return g_mode;
}

int dwc_eqos_running(void)
{
    return g_running;
}

int dwc_eqos_dma_mem_ok(void)
{
    return DWC_EQOS_DMA_MEM_OK(g_rx_desc, sizeof(g_rx_desc)) &&
           DWC_EQOS_DMA_MEM_OK(g_tx_desc, sizeof(g_tx_desc)) &&
           DWC_EQOS_DMA_MEM_OK(g_rx_buf, sizeof(g_rx_buf)) &&
           DWC_EQOS_DMA_MEM_OK(g_tx_buf, sizeof(g_tx_buf));
}

uint32_t dwc_eqos_bus_errors(void)
{
    return g_bus_errors;
}

uint32_t dwc_eqos_rx_des3(uint32_t idx)
{
    if (idx >= RX_DESC_NUM)
        return 0xFFFFFFFFUL;
    return g_rx_desc[idx].des3;
}

uint32_t dwc_eqos_tx_des3(uint32_t idx)
{
    if (idx >= TX_DESC_NUM)
        return 0xFFFFFFFFUL;
    return g_tx_desc[idx].des3;
}
