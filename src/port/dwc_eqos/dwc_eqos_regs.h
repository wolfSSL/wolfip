/* dwc_eqos_regs.h
 *
 * Registers and descriptor bits of the Synopsys DesignWare Ethernet QoS
 * controller (DWC EQoS, GMAC 4.x and 5.x) used by the shared driver core:
 * the MAC, MTL queue 0 and DMA channel 0. The block sits at DWC_EQOS_BASE,
 * set by the port (dwc_eqos_port.h).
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
#ifndef WOLFIP_DWC_EQOS_REGS_H
#define WOLFIP_DWC_EQOS_REGS_H

#include <stdint.h>

#define EQOS_REG(off)   (*(volatile uint32_t *)(DWC_EQOS_BASE + (off)))

/* MAC */
#define EQOS_MAC_CONFIG         EQOS_REG(0x0000UL)
#define EQOS_MAC_EXT_CONFIG     EQOS_REG(0x0004UL)
#define EQOS_MAC_PKT_FILTER     EQOS_REG(0x0008UL)
#define EQOS_MAC_WDOG_TIMEOUT   EQOS_REG(0x000CUL)
#define EQOS_MAC_Q0_TX_FLOW     EQOS_REG(0x0070UL)
#define EQOS_MAC_RX_FLOW        EQOS_REG(0x0090UL)
#define EQOS_MAC_RXQ_CTRL0      EQOS_REG(0x00A0UL)
#define EQOS_MAC_INT_ENABLE     EQOS_REG(0x00B4UL)
#define EQOS_MAC_1US_TIC        EQOS_REG(0x00DCUL)
#define EQOS_MAC_HW_FEATURE1    EQOS_REG(0x0120UL)
#define EQOS_MAC_MDIO_ADDR      EQOS_REG(0x0200UL)
#define EQOS_MAC_MDIO_DATA      EQOS_REG(0x0204UL)
#define EQOS_MAC_ADDR0_HIGH     EQOS_REG(0x0300UL)
#define EQOS_MAC_ADDR0_LOW      EQOS_REG(0x0304UL)

#define EQOS_MAC_CONFIG_RE      (1UL << 0)
#define EQOS_MAC_CONFIG_TE      (1UL << 1)
#define EQOS_MAC_CONFIG_DM      (1UL << 13)     /* full duplex */
#define EQOS_MAC_CONFIG_FES     (1UL << 14)     /* 100 Mbit/s */
#define EQOS_MAC_CONFIG_PS      (1UL << 15)     /* MII/RMII port */
#define EQOS_MAC_CONFIG_ACS     (1UL << 20)     /* strip pad and FCS */
#define EQOS_MAC_CONFIG_CST     (1UL << 21)     /* strip FCS, all types */
#define EQOS_MAC_CONFIG_IPC     (1UL << 27)     /* checksum offload */

#define EQOS_MAC_PKT_FILTER_PM  (1UL << 4)      /* pass all multicast */

#define EQOS_MAC_ADDR_HIGH_AE   (1UL << 31)

/* Transmit and receive FIFO sizes: 128 << n bytes */
#define EQOS_HW_FEATURE1_RXFIFOSIZE(r)  ((r) & 0x1FUL)
#define EQOS_HW_FEATURE1_TXFIFOSIZE(r)  (((r) >> 6) & 0x1FUL)

#define EQOS_MDIO_ADDR_GB       (1UL << 0)      /* busy */
#define EQOS_MDIO_ADDR_GOC_WRITE (1UL << 2)
#define EQOS_MDIO_ADDR_GOC_READ (3UL << 2)
#define EQOS_MDIO_ADDR_CR(x)    (((uint32_t)(x) & 0xFUL) << 8)
#define EQOS_MDIO_ADDR_RDA(x)   (((uint32_t)(x) & 0x1FUL) << 16)
#define EQOS_MDIO_ADDR_PA(x)    (((uint32_t)(x) & 0x1FUL) << 21)
#define EQOS_MDIO_DATA_GD_MASK  0xFFFFUL

/* MMC counters and their interrupt masks */
#define EQOS_MMC_RX_INT_MASK    EQOS_REG(0x070CUL)
#define EQOS_MMC_TX_INT_MASK    EQOS_REG(0x0710UL)

/* MTL */
#define EQOS_MTL_OP_MODE        EQOS_REG(0x0C00UL)
#define EQOS_MTL_RXQ_DMA_MAP0   EQOS_REG(0x0C30UL)
#define EQOS_MTL_TXQ0_OP_MODE   EQOS_REG(0x0D00UL)
#define EQOS_MTL_TXQ0_DEBUG     EQOS_REG(0x0D08UL)
#define EQOS_MTL_RXQ0_OP_MODE   EQOS_REG(0x0D30UL)

#define EQOS_MTL_TXQ_OP_FTQ     (1UL << 0)      /* flush */
#define EQOS_MTL_TXQ_OP_TSF     (1UL << 1)      /* store and forward */
#define EQOS_MTL_TXQ_OP_TXQEN   (2UL << 2)      /* enabled */
#define EQOS_MTL_TXQ_OP_TQS(x)  (((uint32_t)(x) & 0x1FUL) << 16)
#define EQOS_MTL_RXQ_OP_RSF     (1UL << 5)      /* store and forward */
#define EQOS_MTL_RXQ_OP_RQS(x)  (((uint32_t)(x) & 0x1FUL) << 20)

/* MTL_TxQ0_Debug: frames still in the queue, read controller state */
#define EQOS_MTL_TXQ_DEBUG_TXQSTS   (1UL << 4)
#define EQOS_MTL_TXQ_DEBUG_TRCSTS   (3UL << 1)

/* DMA and DMA channel 0 */
#define EQOS_DMA_MODE           EQOS_REG(0x1000UL)
#define EQOS_DMA_SYSBUS_MODE    EQOS_REG(0x1004UL)
#define EQOS_DMA_DEBUG_STATUS0  EQOS_REG(0x100CUL)
#define EQOS_DMA_CH0_CTRL       EQOS_REG(0x1100UL)
#define EQOS_DMA_CH0_TX_CTRL    EQOS_REG(0x1104UL)
#define EQOS_DMA_CH0_RX_CTRL    EQOS_REG(0x1108UL)
#define EQOS_DMA_CH0_TXDESC_LIST EQOS_REG(0x1114UL)
#define EQOS_DMA_CH0_RXDESC_LIST EQOS_REG(0x111CUL)
#define EQOS_DMA_CH0_TXDESC_TAIL EQOS_REG(0x1120UL)
#define EQOS_DMA_CH0_RXDESC_TAIL EQOS_REG(0x1128UL)
#define EQOS_DMA_CH0_TXDESC_RLEN EQOS_REG(0x112CUL)
#define EQOS_DMA_CH0_RXDESC_RLEN EQOS_REG(0x1130UL)
#define EQOS_DMA_CH0_INT_EN     EQOS_REG(0x1134UL)
#define EQOS_DMA_CH0_STAT       EQOS_REG(0x1160UL)

#define EQOS_DMA_MODE_SWR       (1UL << 0)

/* DMA_SysBus_Mode */
#define EQOS_DMA_SYSBUS_FB      (1UL << 0)      /* fixed bursts */
#define EQOS_DMA_SYSBUS_AAL     (1UL << 12)     /* address-aligned beats */
#define EQOS_DMA_SYSBUS_MB      (1UL << 14)     /* mixed bursts */

/* DMA_Debug_Status0: channel 0 transmit process state, 0 when stopped */
#define EQOS_DMA_DEBUG_TPS0_MASK (0xFUL << 12)

#define EQOS_DMA_TX_CTRL_ST     (1UL << 0)
#define EQOS_DMA_TX_CTRL_OSF    (1UL << 4)      /* operate on second frame */
#define EQOS_DMA_TX_CTRL_TXPBL(x) (((uint32_t)(x) & 0x3FUL) << 16)
#define EQOS_DMA_RX_CTRL_SR     (1UL << 0)
/* Receive buffer size, in bytes, bits 13:2 of it in bits 14:3 */
#define EQOS_DMA_RX_CTRL_RBSZ(x) ((((uint32_t)(x) >> 2) & 0xFFFUL) << 3)
#define EQOS_DMA_RX_CTRL_RXPBL(x) (((uint32_t)(x) & 0x3FUL) << 16)

/* DMA_CH0_Interrupt_Enable and DMA_CH0_Status share the bit layout; the
 * status bits are write 1 to clear. */
#define EQOS_DMA_INT_TI         (1UL << 0)      /* transmit complete */
#define EQOS_DMA_INT_TPS        (1UL << 1)      /* transmit stopped */
#define EQOS_DMA_INT_TBU        (1UL << 2)      /* transmit buffer unavail. */
#define EQOS_DMA_INT_RI         (1UL << 6)      /* receive complete */
#define EQOS_DMA_INT_RBU        (1UL << 7)      /* receive buffer unavailable */
#define EQOS_DMA_INT_RPS        (1UL << 8)      /* receive stopped */
#define EQOS_DMA_INT_FBE        (1UL << 12)     /* fatal bus error */
#define EQOS_DMA_INT_AI         (1UL << 14)     /* abnormal summary */
#define EQOS_DMA_INT_NI         (1UL << 15)     /* normal summary */

/* Descriptors (read format written by the driver, write-back format
 * written by the DMA). RDES3 / TDES3: */
#define EQOS_DES3_OWN           (1UL << 31)
#define EQOS_RDES3_IOC          (1UL << 30)
#define EQOS_RDES3_BUF1V        (1UL << 24)
#define EQOS_RDES3_CTXT         (1UL << 30)     /* write-back */
#define EQOS_RDES3_FD           (1UL << 29)     /* write-back */
#define EQOS_RDES3_LD           (1UL << 28)     /* write-back */
#define EQOS_RDES3_ES           (1UL << 15)     /* write-back: error summary */
/* Write-back errors that corrupt the frame: CRC, giant, watchdog, overflow
 * and receive error. Each also sets ES. ES also covers a dribble nibble
 * (bit 19), which leaves a frame with a good CRC intact. */
#define EQOS_RDES3_ERRORS       ((1UL << 24) | (1UL << 23) | (1UL << 22) | \
                                 (1UL << 21) | (1UL << 20))
#define EQOS_RDES3_PL_MASK      0x7FFFUL        /* write-back: frame length */
#define EQOS_TDES2_B1L(x)       ((uint32_t)(x) & 0x3FFFUL)
#define EQOS_TDES3_FD           (1UL << 29)
#define EQOS_TDES3_LD           (1UL << 28)
#define EQOS_TDES3_FL(x)        ((uint32_t)(x) & 0x7FFFUL)

#endif /* WOLFIP_DWC_EQOS_REGS_H */
