/* nxp_mcxn_enet.h
 *
 * wolfIP ethernet port for the ENET (Synopsys Ethernet QoS) of the NXP
 * MCXN947 and MCXN947T with a LAN8741 PHY on RMII.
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
#ifndef WOLFIP_NXP_MCXN_ENET_H
#define WOLFIP_NXP_MCXN_ENET_H

#include <stdint.h>
#include "wolfip.h"

/* Address used when nxp_mcxn_enet_init() is passed mac=NULL. Locally
 * administered: override it when more than one board shares a network. */
#ifndef NXP_MCXN_ENET_MAC
#define NXP_MCXN_ENET_MAC       { 0x02, 0x00, 0x94, 0x70, 0x00, 0x01 }
#endif

/* MDIO address of the PHY */
#ifndef NXP_MCXN_ENET_PHY_ADDR
#define NXP_MCXN_ENET_PHY_ADDR  0U
#endif

/* 1: use the secure peripheral aliases. Follows the build by default: secure
 * code (-mcmse) uses them, as the NXP device header does. */
#ifndef NXP_MCXN_ENET_SECURE
#if defined(__ARM_FEATURE_CMSE) && (__ARM_FEATURE_CMSE & 2)
#define NXP_MCXN_ENET_SECURE    1
#else
#define NXP_MCXN_ENET_SECURE    0
#endif
#endif

/* 1: the receive interrupt marks frames waiting, so poll() returns at once
 * when there are none. The application must route ETHERNET_IRQn (139) to
 * nxp_mcxn_enet_irq_handler(). 0: polled. */
#ifndef NXP_MCXN_ENET_IRQ
#define NXP_MCXN_ENET_IRQ       0
#endif

/* NVIC priority of the ENET interrupt (upper 3 bits are used) */
#ifndef NXP_MCXN_ENET_IRQ_PRIO
#define NXP_MCXN_ENET_IRQ_PRIO  0x80U
#endif

/* Receive and transmit descriptors, one 1536-byte buffer each */
#ifndef NXP_MCXN_ENET_RX_DESC
#define NXP_MCXN_ENET_RX_DESC   8U
#endif
#ifndef NXP_MCXN_ENET_TX_DESC
#define NXP_MCXN_ENET_TX_DESC   4U
#endif

/* Reset the PHY, wait for link, start the MAC and populate ll. The
 * application sets up the pins and SystemCoreClock first. Returns 0 when the
 * MAC is running, -1 when ll is NULL, -2 when no LAN8741 answers or its setup
 * fails, -3 without link, -4 when the MAC does not come out of reset (no RMII
 * reference clock) and -5 when the descriptor rings are not in system RAM.
 * Without link the call blocks for up to about 7 s. May be called again. */
int nxp_mcxn_enet_init(struct wolfIP_ll_dev *ll, const uint8_t *mac);

/* Stop the MAC, its DMA and its interrupt. */
void nxp_mcxn_enet_stop(void);

/* MDIO address of the PHY, or -1 before it was found. */
int nxp_mcxn_enet_phy_addr(void);

/* MDIO clause-22 read of the PHY, 0xFFFF on error. */
uint16_t nxp_mcxn_enet_phy_read(uint8_t reg);

/* Non-zero when the link is up. Restarts the MAC when the link came back
 * with another speed or duplex. Call it periodically: poll() and send() do
 * not read the PHY. */
uint32_t nxp_mcxn_enet_link_up(void);

#if NXP_MCXN_ENET_IRQ
void nxp_mcxn_enet_irq_handler(void);
#endif

#endif /* WOLFIP_NXP_MCXN_ENET_H */
