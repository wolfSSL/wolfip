/* dwc_eqos_port.h
 *
 * NXP MCXN947 ENET settings for the DWC EQoS driver core
 * (../dwc_eqos/dwc_eqos.c). The build options are in nxp_mcxn_enet.h.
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
#ifndef WOLFIP_NXP_MCXN_ENET_DWC_EQOS_PORT_H
#define WOLFIP_NXP_MCXN_ENET_DWC_EQOS_PORT_H

#include <stdint.h>
#include "nxp_mcxn_enet.h"

#if NXP_MCXN_ENET_SECURE
#define DWC_EQOS_BASE           0x50100000UL
#else
#define DWC_EQOS_BASE           0x40100000UL
#endif

#define DWC_EQOS_RX_DESC        NXP_MCXN_ENET_RX_DESC
#define DWC_EQOS_TX_DESC        NXP_MCXN_ENET_TX_DESC
#define DWC_EQOS_BUF_SIZE       1536U
/* A VLAN-tagged frame without its FCS (1522 bytes on the wire) */
#define DWC_EQOS_MAX_FRAME_LEN  1518U
#define DWC_EQOS_MAC_CONFIG     (EQOS_MAC_CONFIG_PS | EQOS_MAC_CONFIG_ACS | \
                                 EQOS_MAC_CONFIG_CST)
#define DWC_EQOS_PKT_FILTER     EQOS_MAC_PKT_FILTER_PM
#define DWC_EQOS_RXQ_CTRL0      0x2U    /* queue 0 enabled for DCB */
#define DWC_EQOS_IRQ            NXP_MCXN_ENET_IRQ
#define DWC_EQOS_IRQ_HANDLER    nxp_mcxn_enet_irq_handler

/* The CSR clock is the core clock, which the CMSIS device code keeps in
 * SystemCoreClock */
extern uint32_t SystemCoreClock;
#define DWC_EQOS_MDIO_CR        (dwc_eqos_mdio_cr(SystemCoreClock))
#define DWC_EQOS_DMA_MEM_OK(p, len) nxp_mcxn_enet_dma_mem_ok(p, len)
#define DWC_EQOS_IRQ_ENABLE()   nxp_mcxn_enet_nvic_enable()
#define DWC_EQOS_IRQ_DISABLE()  nxp_mcxn_enet_nvic_disable()

#ifdef DWC_EQOS_CORE
#define MCXN_ENET_IRQN          139U
#define MCXN_NVIC_ISER(n)       (*(volatile uint32_t *)(0xE000E100UL + 4U * (n)))
#define MCXN_NVIC_ICER(n)       (*(volatile uint32_t *)(0xE000E180UL + 4U * (n)))
#define MCXN_NVIC_ICPR(n)       (*(volatile uint32_t *)(0xE000E280UL + 4U * (n)))
#define MCXN_NVIC_IPR(n)        (*(volatile uint8_t *)(0xE000E400UL + (n)))

/* System RAM (RAMA to RAMH, 416 KB), not cached. Bit 28 is the secure
 * alias. The RAMX on the code bus is behind the LPCAC cache. */
static inline int nxp_mcxn_enet_dma_mem_ok(const volatile void *p,
                                           uint32_t len)
{
    uint32_t addr = (uint32_t)(uintptr_t)p & ~0x10000000UL;

    return addr >= 0x20000000UL && addr + len <= 0x20068000UL;
}
static inline void nxp_mcxn_enet_nvic_enable(void)
{
    MCXN_NVIC_IPR(MCXN_ENET_IRQN) = (uint8_t)NXP_MCXN_ENET_IRQ_PRIO;
    MCXN_NVIC_ICPR(MCXN_ENET_IRQN / 32U) = 1UL << (MCXN_ENET_IRQN % 32U);
    MCXN_NVIC_ISER(MCXN_ENET_IRQN / 32U) = 1UL << (MCXN_ENET_IRQN % 32U);
}
static inline void nxp_mcxn_enet_nvic_disable(void)
{
    MCXN_NVIC_ICER(MCXN_ENET_IRQN / 32U) = 1UL << (MCXN_ENET_IRQN % 32U);
}
#endif /* DWC_EQOS_CORE */

#endif /* WOLFIP_NXP_MCXN_ENET_DWC_EQOS_PORT_H */
