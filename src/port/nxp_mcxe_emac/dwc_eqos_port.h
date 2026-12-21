/* dwc_eqos_port.h
 *
 * NXP MCX E EMAC settings for the DWC EQoS driver core
 * (../dwc_eqos/dwc_eqos.c). The build options are in nxp_mcxe_emac.h.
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
#ifndef WOLFIP_NXP_MCXE_EMAC_DWC_EQOS_PORT_H
#define WOLFIP_NXP_MCXE_EMAC_DWC_EQOS_PORT_H

#include <stdint.h>
#include "nxp_mcxe_emac.h"

#define DWC_EQOS_BASE           EMAC_BASE

#define DWC_EQOS_RX_DESC        NXP_MCXE_EMAC_RX_DESC
#define DWC_EQOS_TX_DESC        NXP_MCXE_EMAC_TX_DESC
/* Holds a maximum received frame (1518 bytes with a VLAN tag, as the MAC
 * strips the FCS), so every frame fits in one descriptor */
#define DWC_EQOS_BUF_SIZE       1536U
/* A VLAN-tagged frame without its FCS (1522 bytes on the wire) */
#define DWC_EQOS_MAX_FRAME_LEN  1518U
#define DWC_EQOS_ALIGN          64
#define DWC_EQOS_PBL            NXP_MCXE_EMAC_PBL
#define DWC_EQOS_SYSBUS         NXP_MCXE_EMAC_SYSBUS
#define DWC_EQOS_TX_OSF         NXP_MCXE_EMAC_TX_OSF
#define DWC_EQOS_MAC_CONFIG     (EQOS_MAC_CONFIG_PS | EQOS_MAC_CONFIG_ACS | \
                                 EQOS_MAC_CONFIG_CST)
#define DWC_EQOS_PKT_FILTER     EQOS_MAC_PKT_FILTER_PM
#define DWC_EQOS_RXQ_CTRL0      0x2U    /* queue 0 enabled for DCB */
#define DWC_EQOS_IRQ            NXP_MCXE_EMAC_IRQ
#define DWC_EQOS_IRQ_HANDLER    nxp_mcxe_emac_irq_handler
#define DWC_EQOS_STATS          NXP_MCXE_EMAC_STATS
/* RMII samples the speed and duplex during the software reset */
#define DWC_EQOS_RESET_SETS_MODE 1

/* MDIO clock range and core clock for the clocks the core runs at now: the
 * application may change them after init (nxp_mcxe_emac.c) */
uint32_t nxp_mcxe_emac_mdio_cr(void);
uint32_t nxp_mcxe_emac_core_hz(void);
#define DWC_EQOS_MDIO_CR        (nxp_mcxe_emac_mdio_cr())
#define DWC_EQOS_CORE_HZ()      nxp_mcxe_emac_core_hz()
#define DWC_EQOS_CYCLES()       DWT_CYCCNT
#define DWC_EQOS_DMA_ADDR(p)    nxp_mcxe_emac_dma_addr(p)
#define DWC_EQOS_DMA_MEM_OK(p, len) nxp_mcxe_emac_dma_mem_ok(p, len)
#define DWC_EQOS_IRQ_ENABLE()   nxp_mcxe_emac_nvic_enable()
#define DWC_EQOS_IRQ_DISABLE()  nxp_mcxe_emac_nvic_disable()
#define DWC_EQOS_PORT_CONFIG()  nxp_mcxe_emac_port_config()

/* The helpers below, and the registers they use, only in the core: the
 * application includes dwc_eqos.h for the counters without them */
#ifdef DWC_EQOS_CORE
#include "nxp_mcxe_emac_regs.h"

/* The rings and buffers are in the DTCM, which the core does not cache and
 * the EMAC reaches through its backdoor port */
static inline uint32_t nxp_mcxe_emac_dma_addr(const volatile void *p)
{
    uint32_t addr = (uint32_t)(uintptr_t)p;

    if (addr >= EMAC_DTCM_BASE && addr < EMAC_DTCM_BASE + EMAC_DTCM_SIZE)
        addr += EMAC_DTCM_BACKDOOR_OFFSET;
    return addr;
}
/* The core caches SRAM but not the DTCM, and the driver does no cache
 * maintenance */
static inline int nxp_mcxe_emac_dma_mem_ok(const volatile void *p,
                                           uint32_t len)
{
    uint32_t addr = (uint32_t)(uintptr_t)p;

    return (SCB_CCR & SCB_CCR_DC) == 0U ||
           (addr >= EMAC_DTCM_BASE &&
            addr + len <= EMAC_DTCM_BASE + EMAC_DTCM_SIZE);
}
static inline void nxp_mcxe_emac_nvic_enable(void)
{
    NVIC_IPR(EMAC_IRQN) = (uint8_t)NXP_MCXE_EMAC_IRQ_PRIO;
    NVIC_ICPR(EMAC_IRQN / 32U) = (1UL << (EMAC_IRQN % 32U));
    NVIC_ISER(EMAC_IRQN / 32U) = (1UL << (EMAC_IRQN % 32U));
}
static inline void nxp_mcxe_emac_nvic_disable(void)
{
    NVIC_ICER(EMAC_IRQN / 32U) = (1UL << (EMAC_IRQN % 32U));
}
static inline void nxp_mcxe_emac_port_config(void)
{
    EMAC_MMC_FPE_TX_INT_MASK = 0xFFFFFFFFUL;
    EMAC_MMC_FPE_RX_INT_MASK = 0xFFFFFFFFUL;
}
#endif /* DWC_EQOS_CORE */

#endif /* WOLFIP_NXP_MCXE_EMAC_DWC_EQOS_PORT_H */
