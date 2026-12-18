/* dwc_eqos.h
 *
 * wolfIP driver core for the Synopsys DesignWare Ethernet QoS controller
 * (DWC EQoS), the ETH of the STM32 C5, H5, H7 and N6 and the EMAC of the NXP
 * MCX E31B. The core programs the MAC, MTL and DMA and runs the descriptor
 * rings; the port sets up clocks, pins and the PHY and supplies the chip
 * settings in dwc_eqos_port.h, found on the include path (see README.md).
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
#ifndef WOLFIP_DWC_EQOS_H
#define WOLFIP_DWC_EQOS_H

#include <stdint.h>
#include "wolfip.h"
#include "dwc_eqos_port.h"

#ifndef DWC_EQOS_BASE
#error "dwc_eqos_port.h must define DWC_EQOS_BASE"
#endif
#ifndef DWC_EQOS_MDIO_CR
#error "dwc_eqos_port.h must define DWC_EQOS_MDIO_CR"
#endif

/* Receive and transmit descriptors, one buffer each. A full transmit ring
 * keeps one descriptor free. */
#ifndef DWC_EQOS_RX_DESC
#define DWC_EQOS_RX_DESC        4U
#endif
#ifndef DWC_EQOS_TX_DESC
#define DWC_EQOS_TX_DESC        4U
#endif
/* Frame buffer size: holds a maximum received frame */
#ifndef DWC_EQOS_BUF_SIZE
#define DWC_EQOS_BUF_SIZE       1536U
#endif
/* Longest frame send() takes; the MAC appends the FCS */
#ifndef DWC_EQOS_MAX_FRAME_LEN
#define DWC_EQOS_MAX_FRAME_LEN  DWC_EQOS_BUF_SIZE
#endif
/* Alignment of the descriptors and buffers, in bytes */
#ifndef DWC_EQOS_ALIGN
#define DWC_EQOS_ALIGN          32
#endif
/* Section attribute for the descriptors and buffers, empty for .bss */
#ifndef DWC_EQOS_SECTION
#define DWC_EQOS_SECTION
#endif
/* Words the DMA skips after each descriptor (DMA_CH0_Control[DSL]) */
#ifndef DWC_EQOS_DESC_SKIP_WORDS
#define DWC_EQOS_DESC_SKIP_WORDS 0
#endif
/* Address of p as the EMAC DMA sees it */
#ifndef DWC_EQOS_DMA_ADDR
#define DWC_EQOS_DMA_ADDR(p)    ((uint32_t)(uintptr_t)(p))
#endif
/* Non-zero when the DMA can use len bytes at p */
#ifndef DWC_EQOS_DMA_MEM_OK
#define DWC_EQOS_DMA_MEM_OK(p, len) 1
#endif
/* DMA_CH0_Control value: descriptor skip length (DSL, bits 20:18, set
 * when DWC_EQOS_DESC_SKIP_WORDS is), MSS */
#ifndef DWC_EQOS_CH_CTRL
#define DWC_EQOS_CH_CTRL        0U
#endif
/* 32-bit words per DSL unit: the DMA bus width (2 for 64 bits) */
#ifndef DWC_EQOS_DSL_WORDS
#define DWC_EQOS_DSL_WORDS      2U
#endif
/* Non-zero: write the speed and duplex into MAC_Configuration while the
 * software reset runs (MCX E RMII samples them there) */
#ifndef DWC_EQOS_RESET_SETS_MODE
#define DWC_EQOS_RESET_SETS_MODE 0
#endif
/* DMA_SysBus_Mode value */
#ifndef DWC_EQOS_SYSBUS
#define DWC_EQOS_SYSBUS         (EQOS_DMA_SYSBUS_FB | EQOS_DMA_SYSBUS_AAL)
#endif
/* DMA burst length in beats, 1, 2, 4, 8, 16 or 32 */
#ifndef DWC_EQOS_PBL
#define DWC_EQOS_PBL            8U
#endif
/* 1: the transmit DMA operates on the second frame */
#ifndef DWC_EQOS_TX_OSF
#define DWC_EQOS_TX_OSF         1
#endif
/* MAC_Configuration bits besides speed, duplex, TE and RE; PS for an
 * MII/RMII port where the MAC also has a GMII one */
#ifndef DWC_EQOS_MAC_CONFIG
#define DWC_EQOS_MAC_CONFIG     (EQOS_MAC_CONFIG_ACS | EQOS_MAC_CONFIG_CST)
#endif
/* MAC_Packet_Filter value */
#ifndef DWC_EQOS_PKT_FILTER
#define DWC_EQOS_PKT_FILTER     0U
#endif
/* DWC_EQOS_RXQ_CTRL0: MAC_RxQ_Ctrl0 value, left at reset when undefined */
/* MTL queue 0 sizes in bytes, 0 for the whole FIFO */
#ifndef DWC_EQOS_MTL_TXQ_SIZE
#define DWC_EQOS_MTL_TXQ_SIZE   0U
#endif
#ifndef DWC_EQOS_MTL_RXQ_SIZE
#define DWC_EQOS_MTL_RXQ_SIZE   0U
#endif
/* 1: receive interrupt. The handler (DWC_EQOS_IRQ_HANDLER) marks frames
 * waiting, so poll() returns at once when there are none. 0: polled. */
#ifndef DWC_EQOS_IRQ
#define DWC_EQOS_IRQ            0
#endif
/* Name of the interrupt handler */
#ifndef DWC_EQOS_IRQ_HANDLER
#define DWC_EQOS_IRQ_HANDLER    dwc_eqos_irq_handler
#endif
/* DMA_CH0_Interrupt_Enable value when polled */
#ifndef DWC_EQOS_DMA_INT_POLLED
#define DWC_EQOS_DMA_INT_POLLED 0U
#endif
/* Port hooks: interrupt controller on and off, chip registers set before
 * the DMA starts, and chip work after it started */
#ifndef DWC_EQOS_IRQ_ENABLE
#define DWC_EQOS_IRQ_ENABLE()   do { } while (0)
#endif
#ifndef DWC_EQOS_IRQ_DISABLE
#define DWC_EQOS_IRQ_DISABLE()  do { } while (0)
#endif
#ifndef DWC_EQOS_PORT_CONFIG
#define DWC_EQOS_PORT_CONFIG()  do { } while (0)
#endif
#ifndef DWC_EQOS_PORT_START
#define DWC_EQOS_PORT_START()   do { } while (0)
#endif
/* Stops what DWC_EQOS_PORT_START() started (other DMA channels), before
 * the MAC transmitter turns off */
#ifndef DWC_EQOS_PORT_STOP
#define DWC_EQOS_PORT_STOP()    do { } while (0)
#endif
/* 1: count frames, and the cycles DWC_EQOS_CYCLES() spent in the driver */
#ifndef DWC_EQOS_STATS
#define DWC_EQOS_STATS          0
#endif
#ifndef DWC_EQOS_CYCLES
#define DWC_EQOS_CYCLES()       0U
#endif
#ifndef DWC_EQOS_CORE_HZ
#define DWC_EQOS_CORE_HZ()      0U
#endif
/* Bounds of the software reset, an MDIO transfer and the transmit drain
 * on stop */
#ifndef DWC_EQOS_RESET_TIMEOUT_US
#define DWC_EQOS_RESET_TIMEOUT_US 10000U
#endif
#ifndef DWC_EQOS_MDIO_TIMEOUT_US
#define DWC_EQOS_MDIO_TIMEOUT_US 1000U
#endif
#ifndef DWC_EQOS_STOP_TIMEOUT_US
#define DWC_EQOS_STOP_TIMEOUT_US 5000U
#endif

/* Link mode bits for dwc_eqos_reset(), dwc_eqos_start() and
 * dwc_eqos_set_mode() */
#define DWC_EQOS_MODE_100M      0x1U
#define DWC_EQOS_MODE_FULL      0x2U

/* Normal descriptor: four words, then the words the DMA skips */
struct dwc_eqos_desc {
    volatile uint32_t des0;
    volatile uint32_t des1;
    volatile uint32_t des2;
    volatile uint32_t des3;
#if DWC_EQOS_DESC_SKIP_WORDS > 0
    volatile uint32_t skip[DWC_EQOS_DESC_SKIP_WORDS];
#endif
};

/* Supplied by the port: wait until (*reg & mask) == value, for at most us
 * microseconds. Returns 0, or -1 on timeout. */
int dwc_eqos_port_wait(volatile uint32_t *reg, uint32_t mask, uint32_t value,
                       uint32_t us);

/* Software reset of the MAC and DMA, with the speed and duplex of mode
 * selected while it runs. Stops the interface. Returns 0, or -1 when the
 * reset does not complete (no PHY reference clock). */
int dwc_eqos_reset(uint32_t mode);

/* Start the MAC and DMA after dwc_eqos_reset() with fresh rings and
 * populate ll with the MAC address, name and poll/send callbacks. Returns
 * 0, or -1 when ll or mac is NULL. */
int dwc_eqos_start(struct wolfIP_ll_dev *ll, const uint8_t *mac,
                   uint32_t mode);

/* Stop the DMA and the MAC, letting a frame in flight finish. */
void dwc_eqos_stop(void);

/* Restart the running MAC with another speed or duplex, dropping the frames
 * in the rings. Returns 0, or -1 when the MAC is not running or the reset
 * fails, which leaves the interface stopped. */
int dwc_eqos_set_mode(uint32_t mode);

/* Mode of the running MAC */
uint32_t dwc_eqos_mode(void);

/* Non-zero while the interface runs */
int dwc_eqos_running(void);

/* Non-zero when the descriptors and buffers are where the DMA can use them
 * (DWC_EQOS_DMA_MEM_OK) */
int dwc_eqos_dma_mem_ok(void);

/* Clause-22 MDIO transfers. Return 0, or -1 on timeout; after a timeout
 * every transfer fails at once until the next dwc_eqos_reset(). */
int dwc_eqos_mdio_read(uint32_t phy, uint32_t reg, uint16_t *value);
int dwc_eqos_mdio_write(uint32_t phy, uint32_t reg, uint16_t value);

/* MDIO_Address[CR] for a CSR clock of csr_hz, for DWC_EQOS_MDIO_CR */
uint32_t dwc_eqos_mdio_cr(uint32_t csr_hz);

/* Fatal bus errors seen since start. The next poll() or send() after one
 * resets and restarts the MAC and DMA, dropping the frames in the rings. */
uint32_t dwc_eqos_bus_errors(void);

/* Status word of receive or transmit descriptor idx, for debugging;
 * 0xFFFFFFFF when idx is out of range */
uint32_t dwc_eqos_rx_des3(uint32_t idx);
uint32_t dwc_eqos_tx_des3(uint32_t idx);

#if DWC_EQOS_IRQ
/* Interrupt handler for the DMA channel 0 interrupt */
void DWC_EQOS_IRQ_HANDLER(void);
#endif

#if DWC_EQOS_STATS
/* Driver counters since the last dwc_eqos_stats_reset(). Cycle counts are
 * DWC_EQOS_CYCLES() units; copy_cycles is included in rx_cycles and
 * tx_cycles. */
struct dwc_eqos_stats {
    uint64_t rx_cycles;         /* poll() calls that returned a frame */
    uint64_t idle_cycles;       /* poll() calls that found no frame */
    uint64_t tx_cycles;         /* send() calls */
    uint64_t copy_cycles;       /* frame copies, both directions */
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint32_t polls;
    uint32_t rx_frames;
    uint32_t tx_frames;
    uint32_t tx_ring_full;      /* send() calls refused: ring full */
    uint32_t rx_errors;         /* frames dropped: error status, or too long
                                 * for the wolfIP buffer */
    uint32_t core_hz;
};

void dwc_eqos_stats_get(struct dwc_eqos_stats *st);
void dwc_eqos_stats_reset(void);
#endif

#endif /* WOLFIP_DWC_EQOS_H */
