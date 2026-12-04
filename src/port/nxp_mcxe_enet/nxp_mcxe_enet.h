/* nxp_mcxe_enet.h
 *
 * NXP MCX E247 ethernet driver for wolfIP on the ENET MAC and an RMII PHY.
 * Board parameters (pins, PHY reset, PHY address) are in
 * nxp_mcxe_enet_board.h; defaults target the FRDM-MCXE247.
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
#ifndef WOLFIP_NXP_MCXE_ENET_H
#define WOLFIP_NXP_MCXE_ENET_H

#include <stdint.h>
#include "wolfip.h"
#include "nxp_mcxe_enet_board.h"

/* Address used when nxp_mcxe_enet_init() is passed mac=NULL. Locally
 * administered: override it when more than one board shares a network. */
#ifndef NXP_MCXE_ENET_MAC
#define NXP_MCXE_ENET_MAC       { 0x02, 0x00, 0xE2, 0x47, 0x00, 0x01 }
#endif

/* 1: interrupt driven. The receive interrupt marks frames waiting, so
 * poll() returns at once when there are none. The application must route
 * ENET interrupts 74 (receive) and 75 (error) to nxp_mcxe_enet_irq_handler().
 * There is no transmit interrupt: when the transmit ring is full, send()
 * returns -WOLFIP_EAGAIN and wolfIP retries. 0: polled, no interrupts. */
#ifndef NXP_MCXE_ENET_IRQ
#define NXP_MCXE_ENET_IRQ       0
#endif

/* NVIC priority of the ENET interrupts (upper 4 bits are used). */
#ifndef NXP_MCXE_ENET_IRQ_PRIO
#define NXP_MCXE_ENET_IRQ_PRIO  0x80U
#endif

/* 1: count frames and the core cycles (DWT) spent in the driver, for
 * throughput profiling. Read with nxp_mcxe_enet_stats_get(). */
#ifndef NXP_MCXE_ENET_STATS
#define NXP_MCXE_ENET_STATS     0
#endif

/* 1: program a system MPU region descriptor that lets the ENET bus master
 * read and write the driver's descriptor rings and frame buffers, and
 * nothing else. The MPU stays enabled. 0: the application sets up the
 * system MPU so the ENET can reach them. */
#ifndef NXP_MCXE_ENET_SYSMPU
#define NXP_MCXE_ENET_SYSMPU    1
#endif

/* System MPU region descriptor used for the ENET (1-15); reserved for this
 * driver. */
#ifndef NXP_MCXE_ENET_SYSMPU_RGD
#define NXP_MCXE_ENET_SYSMPU_RGD    1U
#endif

/* Reset the PHY, wait for link, start the MAC, and populate ll
 * with the MAC address, interface name and poll/send callbacks. May be
 * called again to restart the interface. Returns 0 when the MAC is running,
 * -1 when ll is NULL, -2 when no PHY responds or its reset or setup fails,
 * -3 without link, and -4 when the MAC does not come out of reset. Until
 * a call succeeds again, the interface drops frames sent and receives
 * none. Without link the call blocks for up to about 10 s: the PHY
 * bring-up waits up to about 5 s for auto-negotiation, then up to 5 s more
 * for the link. */
int nxp_mcxe_enet_init(struct wolfIP_ll_dev *ll, const uint8_t *mac);

/* Stop the MAC, its DMA and its interrupts, for example before the core
 * clock changes (changing it while the ENET runs can underrun its FIFO).
 * The interface then drops frames sent and receives none, until
 * nxp_mcxe_enet_init() starts it again. */
void nxp_mcxe_enet_stop(void);

/* MDIO address of the PHY, or -1 before the PHY was found. */
int nxp_mcxe_enet_phy_addr(void);

/* MDIO clause-22 read of the PHY (0xFFFF on error). After an MDIO
 * transfer times out, every read fails until nxp_mcxe_enet_init(). */
uint16_t nxp_mcxe_enet_phy_read(uint8_t reg);

/* Non-zero when the PHY reports link up. A drop that recovered between two
 * calls is not reported. The MAC keeps the speed and duplex found by
 * nxp_mcxe_enet_init(): after the link changes, for example to another
 * switch port, call it again to match the new link. */
uint32_t nxp_mcxe_enet_link_up(void);

/* ENET DMA bus errors seen since start. The next poll() or send() after
 * one restarts the MAC, dropping the frames in its rings. */
uint32_t nxp_mcxe_enet_bus_errors(void);

#if NXP_MCXE_ENET_STATS
/* Driver counters since the last nxp_mcxe_enet_stats_reset(). Cycle counts
 * are core clock cycles; copy_cycles is included in rx_cycles and
 * tx_cycles. */
struct nxp_mcxe_enet_stats {
    uint64_t rx_cycles;         /* poll() calls that returned a frame */
    uint64_t idle_cycles;       /* poll() calls that found no frame */
    uint64_t tx_cycles;         /* send() calls */
    uint64_t copy_cycles;       /* frame copies, both directions */
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint32_t rx_frames;
    uint32_t tx_frames;
    uint32_t tx_ring_full;      /* send() calls refused: ring full */
    uint32_t core_hz;
};

void nxp_mcxe_enet_stats_get(struct nxp_mcxe_enet_stats *st);
void nxp_mcxe_enet_stats_reset(void);
#endif

#if NXP_MCXE_ENET_IRQ
/* Interrupt handler for ENET IRQs 74 (receive) and 75 (error). */
void nxp_mcxe_enet_irq_handler(void);
#endif

#endif /* WOLFIP_NXP_MCXE_ENET_H */
