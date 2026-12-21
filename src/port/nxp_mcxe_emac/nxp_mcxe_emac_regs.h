/* nxp_mcxe_emac_regs.h
 *
 * Register definitions used by the NXP MCX E EMAC ethernet port: the EMAC
 * base, clock gating (MC_ME), the EMAC clock muxes (MC_CGM), the RMII select
 * (DCM_GPR), pin muxing (SIUL2) and the Cortex-M7 NVIC, SCB and DWT.
 * Offsets and bits are from the MCX E3 Reference Manual (MCXEP172M160FB0RM,
 * Rev. 5), which covers the MCX E31B, E327 and E32B that have the EMAC; the
 * pin and input mux numbers are those of the MCX E31B (its IOMUX
 * attachment).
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
#ifndef WOLFIP_NXP_MCXE_EMAC_REGS_H
#define WOLFIP_NXP_MCXE_EMAC_REGS_H

#include <stdint.h>

#define EMAC_REG32(addr)        (*(volatile uint32_t *)(addr))
#define EMAC_REG8(addr)         (*(volatile uint8_t *)(addr))

/* EMAC (Synopsys Ethernet QoS): the MAC, MTL and DMA registers are in
 * ../dwc_eqos/dwc_eqos_regs.h */
#define EMAC_BASE               0x40480000UL
/* MMC frame preemption counter interrupt masks */
#define EMAC_MMC_FPE_TX_INT_MASK EMAC_REG32(EMAC_BASE + 0x08A4UL)
#define EMAC_MMC_FPE_RX_INT_MASK EMAC_REG32(EMAC_BASE + 0x08C4UL)

/* EMAC interrupt: IRQ 105 is the common line (sbd_intr), which carries
 * every DMA channel event while DMA_Mode[INTM] is 0 (reset value). */
#define EMAC_IRQN               105U

/* The EMAC reaches the CM7_0 DTCM through its backdoor port */
#define EMAC_DTCM_BASE          0x20000000UL
#define EMAC_DTCM_SIZE          0x00010000UL
#define EMAC_DTCM_BACKDOOR_OFFSET 0x01000000UL

/* MC_ME: EMAC clock is partition 2, COFB set 1, request 32 (bit 0) */
#define MC_ME_BASE              0x402DC000UL
#define MC_ME_CTL_KEY           EMAC_REG32(MC_ME_BASE + 0x000UL)
#define MC_ME_PRTN2_PCONF       EMAC_REG32(MC_ME_BASE + 0x500UL)
#define MC_ME_PRTN2_PUPD        EMAC_REG32(MC_ME_BASE + 0x504UL)
#define MC_ME_PRTN2_COFB1_STAT  EMAC_REG32(MC_ME_BASE + 0x514UL)
#define MC_ME_PRTN2_COFB1_CLKEN EMAC_REG32(MC_ME_BASE + 0x534UL)
#define MC_ME_KEY               0x5AF0UL
#define MC_ME_INVKEY            0xA50FUL
#define MC_ME_PCONF_PCE         (1UL << 0)
#define MC_ME_PUPD_PCUD         (1UL << 0)
#define MC_ME_EMAC_BIT          (1UL << 0)

/* MC_CGM: system clock mux 0 and the EMAC clock muxes 7 (RX), 8 (TX) and
 * 9 (timestamp). Mux n registers are 0x40 apart. */
#define MC_CGM_BASE             0x402D8000UL
#define MC_CGM_MUX_CSC(n)       EMAC_REG32(MC_CGM_BASE + 0x300UL + 0x40UL * (n))
#define MC_CGM_MUX_CSS(n)       EMAC_REG32(MC_CGM_BASE + 0x304UL + 0x40UL * (n))
#define MC_CGM_MUX_DC(n, d)     EMAC_REG32(MC_CGM_BASE + 0x308UL + \
                                          0x40UL * (n) + 4UL * (d))
#define MC_CGM_MUX_DIV_UPD_STAT(n) EMAC_REG32(MC_CGM_BASE + 0x33CUL + \
                                             0x40UL * (n))
#define MC_CGM_MUX_EMAC_RX      7U
#define MC_CGM_MUX_EMAC_TX      8U
#define MC_CGM_MUX_EMAC_TS      9U
#define MC_CGM_CSC_SELCTL(x)    (((uint32_t)(x) & 0x1FUL) << 24)
#define MC_CGM_CSC_CLK_SW       (1UL << 2)
#define MC_CGM_CSS_CLK_SW       (1UL << 2)
#define MC_CGM_CSS_SWIP         (1UL << 16)
#define MC_CGM_CSS_SELSTAT(r)   (((r) >> 24) & 0x1FUL)
#define MC_CGM_DC_DE            (1UL << 31)
#define MC_CGM_DC_DIV(x)        (((uint32_t)(x) & 0x3FUL) << 16)
#define MC_CGM_DC_GET_DIV(r)    (((r) >> 16) & 0x3FUL)
#define MC_CGM_DIV_UPD_STAT_BUSY (1UL << 0)
#define MC_CGM_SEL_FIRC         0U
#define MC_CGM_SEL_PLL_PHI0     8U
#define MC_CGM_SEL_EMAC_RMII_TX_CLK 24U         /* RMII reference clock pin */
/* Mux 0 dividers: 0 = core clock, 1 = AIPS_PLAT_CLK (EMAC CSR clock) */
#define MC_CGM_DIV_CORE         0U
#define MC_CGM_DIV_AIPS_PLAT    1U

/* PLLDIG, to work out PLL_PHI0 */
#define PLL_BASE                0x402E0000UL
#define PLL_PLLDV               EMAC_REG32(PLL_BASE + 0x08UL)
#define PLL_PLLODIV(n)          EMAC_REG32(PLL_BASE + 0x80UL + 4UL * (n))
#define PLL_PLLFD               EMAC_REG32(PLL_BASE + 0x10UL)
#define PLL_PLLFD_MFN(r)        ((r) & 0x7FFFUL)
#define PLL_PLLFD_SDMEN         (1UL << 30)
/* Fractional mode: the loop division factor is MFI + MFN / 18432 */
#define PLL_MFN_DEN             18432UL

/* FIRC divider, set by the Secure BAF (HSE_B.CONFIG_REG_GPR) */
#define HSE_CONFIG_REG_GPR      EMAC_REG32(0x4039C064UL)
#define HSE_FIRC_DIV_SEL(r)     ((r) & 0x3UL)
#define HSE_FIRC_DIV_1          3UL     /* 48 MHz */
#define HSE_FIRC_DIV_16         2UL     /* 3 MHz; 0 and 1: /2, 24 MHz */
#define PLL_PLLDV_MFI(r)        ((r) & 0xFFUL)
#define PLL_PLLDV_RDIV(r)       (((r) >> 12) & 0x7UL)
#define PLL_PLLDV_ODIV2(r)      (((r) >> 25) & 0x3FUL)
#define PLL_PLLODIV_DIV(r)      (((r) >> 16) & 0xFUL)

/* DCM_GPR: EMAC MII/RMII select, sampled when the EMAC is reset */
#define DCM_GPR_BASE            0x402AC000UL
#define DCM_GPR_DCMRWF1         EMAC_REG32(DCM_GPR_BASE + 0x600UL)
#define DCM_GPR_DCMRWF1_MAC_CONF_SEL_MASK (3UL << 6)
#define DCM_GPR_DCMRWF1_MAC_CONF_SEL_RMII (2UL << 6)  /* 00 MII, 01 RGMII */

/* SIUL2. MSCR and GPDO are indexed by the pad number (32 * port + pin);
 * IMCR by the input mux number (the SIUL_IMCR number of the IOMUX
 * attachment less 512). GPDO bytes are big-endian within each word. */
#define SIUL2_BASE              0x40290000UL
#define SIUL2_MSCR(n)           EMAC_REG32(SIUL2_BASE + 0x240UL + 4UL * (n))
#define SIUL2_IMCR(n)           EMAC_REG32(SIUL2_BASE + 0xA40UL + 4UL * (n))
#define SIUL2_GPDO(n)           EMAC_REG8(SIUL2_BASE + 0x1300UL + \
                                         (((n) & ~3UL) | (3UL - ((n) & 3UL))))
#define SIUL2_MSCR_OBE          (1UL << 21)
#define SIUL2_MSCR_IBE          (1UL << 19)
#define SIUL2_MSCR_SRC          (1UL << 14)     /* slow slew rate */
#define SIUL2_MSCR_SSS(x)       ((uint32_t)(x) & 0xFUL)

/* Cortex-M7 NVIC, SCB and DWT */
#define NVIC_ISER(n)            EMAC_REG32(0xE000E100UL + 4UL * (uint32_t)(n))
#define NVIC_ICER(n)            EMAC_REG32(0xE000E180UL + 4UL * (uint32_t)(n))
#define NVIC_ICPR(n)            EMAC_REG32(0xE000E280UL + 4UL * (uint32_t)(n))
#define NVIC_IPR(irq)           EMAC_REG8(0xE000E400UL + (uint32_t)(irq))
#define SCB_CCR                 EMAC_REG32(0xE000ED14UL)
#define SCB_CCR_DC              (1UL << 16)
#define DEMCR                   EMAC_REG32(0xE000EDFCUL)
#define DEMCR_TRCENA            (1UL << 24)
#define DWT_CTRL                EMAC_REG32(0xE0001000UL)
#define DWT_CTRL_CYCCNTENA      (1UL << 0)
#define DWT_CYCCNT              EMAC_REG32(0xE0001004UL)
#define DWT_LAR                 EMAC_REG32(0xE0001FB0UL)
#define DWT_LAR_KEY             0xC5ACCE55UL

#endif /* WOLFIP_NXP_MCXE_EMAC_REGS_H */
