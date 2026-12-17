/* intel_e610.h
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
 *
 * Intel E610 (ixgbe family) polled PCIe Ethernet driver for wolfIP.
 */
#ifndef WOLFIP_INTEL_E610_H
#define WOLFIP_INTEL_E610_H

#include <stdint.h>
#include "wolfip.h"

/* ---- PCI ------------------------------------------------------------- */
#define E610_PCI_VENDOR_INTEL       0x8086U
#define E610_DEV_BACKPLANE          0x57AEU
#define E610_DEV_SFP                0x57AFU
#define E610_DEV_10G_T              0x57B0U
#define E610_DEV_1G_T               0x57B1U  /* E610-AT2, 1000BASE-T */
#define E610_DEV_SGMII              0x57B2U

#define E610_PCI_ID                 0x00U
#define E610_PCI_COMMAND            0x04U
#define E610_PCI_BAR0               0x10U
#define E610_PCI_BAR1               0x14U
#define E610_PCI_CMD_MEM            0x0002U
#define E610_PCI_CMD_MASTER         0x0004U
#define E610_PCI_BAR_IO             0x1U
#define E610_PCI_BAR_TYPE_MASK      0x6U
#define E610_PCI_BAR_TYPE_64        0x4U
#define E610_PCI_BAR_ADDR_MASK      0xFFFFFFF0UL

/* ---- BAR0 registers -------------------------------------------------- */
/* Bytes of BAR0 the driver accesses, from offset 0 (highest register used is
 * below 0xB7000). BAR0 is at least this large. */
#define E610_BAR0_MAP_SIZE          0x100000UL
#define E610_CTRL                   0x00000UL
#define E610_CTRL_LEAD_DIS          (1UL << 2)
#define E610_CTRL_LRST              (1UL << 3)
#define E610_CTRL_RST               (1UL << 26)
#define E610_STATUS                 0x00008UL
#define E610_STATUS_LEAD_EN         (1UL << 19)
#define E610_CTRL_EXT               0x00018UL
#define E610_CTRL_EXT_DRV_LOAD      (1UL << 28)
#define E610_EICR                   0x00800UL
#define E610_EIMC                   0x00888UL
#define E610_EIMC_EX0               0x00AB0UL
#define E610_EIMC_EX1               0x00AB4UL
#define E610_EIMC_ALL               0x7FFFFFFFUL
#define E610_SRRCTL0                0x01014UL
#define E610_SRRCTL_BSIZE_1K_SHIFT  10U
#define E610_SRRCTL_DESC_ADV_ONE    (1UL << 25)
#define E610_SRRCTL_DROP_EN         (1UL << 28)
#define E610_RXDCTL0                0x01028UL
#define E610_RDRXCTL                0x02F00UL
#define E610_RDRXCTL_CRCSTRIP       (1UL << 1)
#define E610_RDRXCTL_DMAIDONE       (1UL << 3)
#define E610_RXCTRL                 0x03000UL
#define E610_RXCTRL_RXEN            (1UL << 0)
#define E610_RXPBSIZE0              0x03C00UL
#define E610_RXPBSIZE_384K          (384UL << 10)
#define E610_HLREG0                 0x04240UL
#define E610_HLREG0_TXPADEN         (1UL << 10)
#define E610_LINKS                  0x042A4UL
#define E610_LINKS_UP               (1UL << 30)
#define E610_LINKS_SPEED_SHIFT      28U
#define E610_LINKS_SPEED_MASK       0x3UL
#define E610_LINKS_NON_STD          (1UL << 27)
#define E610_DMATXCTL               0x04A80UL
#define E610_DMATXCTL_TE            (1UL << 0)
#define E610_FCTRL                  0x05080UL
#define E610_FCTRL_MPE              (1UL << 8)
#define E610_FCTRL_UPE              (1UL << 9)
#define E610_FCTRL_BAM              (1UL << 10)
#define E610_MTA(n)                 (0x05200UL + ((uint32_t)(n) * 4UL))
#define E610_MTA_ENTRIES            128U
#define E610_TDBAL0                 0x06000UL
#define E610_TDBAH0                 0x06004UL
#define E610_TDLEN0                 0x06008UL
#define E610_TDH0                   0x06010UL
#define E610_TDT0                   0x06018UL
#define E610_TXDCTL0                0x06028UL
#define E610_XDCTL_ENABLE           (1UL << 25)
#define E610_XDCTL_SWFLSH           (1UL << 26)
#define E610_TXDCTL_PTHRESH(n)      ((uint32_t)(n) & 0x7FUL)
#define E610_TXDCTL_HTHRESH(n)      (((uint32_t)(n) & 0x7FUL) << 8)
#define E610_RAL0                   0x0A200UL
#define E610_RAH0                   0x0A204UL
#define E610_RAH_AV                 (1UL << 31)
#define E610_RAL(n)                 (0x0A200UL + ((uint32_t)(n) * 8UL))
#define E610_RAH(n)                 (0x0A204UL + ((uint32_t)(n) * 8UL))
#define E610_RAR_ENTRIES            128U
#define E610_MPSAR_LO(n)            (0x0A600UL + ((uint32_t)(n) * 8UL))
#define E610_MPSAR_HI(n)            (0x0A604UL + ((uint32_t)(n) * 8UL))
#define E610_VMOLR0                 0x0F000UL
#define E610_VMOLR_AUPE             (1UL << 24)
#define E610_VMOLR_BAM              (1UL << 27)
/* Queue 0 lives at 0x01000 with its RXDCTL and SRRCTL, as in Linux ixgbe and
 * on silicon. The datasheet register table puts queues 0-63 at 0x0D000, which
 * is queue 64 on the part. */
#define E610_RDBAL0                 0x01000UL
#define E610_RDBAH0                 0x01004UL
#define E610_RDLEN0                 0x01008UL
#define E610_RDH0                   0x01010UL
#define E610_RDT0                   0x01018UL
#define E610_SWSM                   0x15F70UL
#define E610_SWSM_SMBI              (1UL << 0)
#define E610_SW_FW_SYNC             0x15F78UL
#define E610_SW_FW_SYNC_REGSMP      (1UL << 31)
#define E610_EEC                    0x15FF8UL
#define E610_EEC_AUTO_RD            (1UL << 9)
#define E610_PF_HICR                0x82048UL
#define E610_HICR_EN                (1UL << 0)
#define E610_HICR_C                 (1UL << 1)
#define E610_HICR_SV                (1UL << 2)
#define E610_HICR_EV                (1UL << 3)
#define E610_PF_HIDA(i)             (0x85000UL + ((uint32_t)(i) * 4UL))
#define E610_PF_HIDA_2(i)           (0x85020UL + ((uint32_t)(i) * 4UL))
#define E610_GLNVM_ULD              0xB6008UL
#define E610_GLNVM_ULD_PCIER_DONE   (1UL << 0)
#define E610_GLNVM_ULD_MAC_DONE(n)  (1UL << (3U + (uint32_t)(n)))
#define E610_GL_MNG_FWSM            0xB6134UL
#define E610_FW_MODES_MASK          0x7UL
#define E610_FW_MODE_NORMAL         0x0UL
#define E610_FW_MODE_ROLLBACK       0x4UL

/* ---- Admin Command Interface (ACI) ----------------------------------- */
#define E610_ACI_FLAG_SI            0x2000U
#define E610_ACI_OP_GET_VER         0x0001U
#define E610_ACI_OP_DISABLE_RX      0x000CU
#define E610_ACI_OP_GET_PHY_CAPS    0x0600U
#define E610_ACI_OP_SETUP_LINK      0x0605U
#define E610_ACI_OP_GET_LINK_STATUS 0x0607U
#define E610_ACI_RC_EBUSY           12
#define E610_ACI_API_MAJOR          1U
#define E610_ACI_LINK_RESTART       (1U << 1)
#define E610_ACI_LINK_ENABLE        (1U << 2)

struct e610_aci_desc {
    uint16_t flags;
    uint16_t opcode;
    uint16_t datalen;
    uint16_t retval;
    uint32_t cookie_high;
    uint32_t cookie_low;
    uint8_t  params[16];
};

/* ---- Advanced descriptors (16 bytes, little endian) ------------------ */
struct e610_rx_desc {
    volatile uint64_t qw0;  /* read: buffer addr; wb: rss / packet type */
    volatile uint64_t qw1;  /* read: header addr; wb: status/len */
};
#define E610_RXD_STAT_DD            (1ULL << 0)
#define E610_RXD_STAT_EOP           (1ULL << 1)
#define E610_RXD_ERR_RXE            (1ULL << 29)
#define E610_RXD_LEN(qw1)           ((uint32_t)(((qw1) >> 32) & 0xFFFFU))

struct e610_tx_desc {
    volatile uint64_t addr;
    volatile uint64_t cmd;  /* read: len/dtyp/dcmd/paylen; wb: STA.DD */
};
#define E610_TXD_DTYP_DATA          (0x3ULL << 20)
#define E610_TXD_CMD_EOP            (1ULL << 24)
#define E610_TXD_CMD_IFCS           (1ULL << 25)
#define E610_TXD_CMD_RS             (1ULL << 27)
#define E610_TXD_CMD_DEXT           (1ULL << 29)
#define E610_TXD_PAYLEN_SHIFT       46U
#define E610_TXD_STAT_DD            (1ULL << 32)

/* ---- Sizing ---------------------------------------------------------- */
#ifndef INTEL_E610_RX_RING_SIZE
#define INTEL_E610_RX_RING_SIZE     16U   /* multiple of 8 */
#endif
#ifndef INTEL_E610_TX_RING_SIZE
#define INTEL_E610_TX_RING_SIZE     8U    /* multiple of 8 */
#endif
#if (INTEL_E610_RX_RING_SIZE < 8) || (INTEL_E610_RX_RING_SIZE % 8) != 0 || \
    (INTEL_E610_TX_RING_SIZE < 8) || (INTEL_E610_TX_RING_SIZE % 8) != 0
#error "E610 ring sizes must be non-zero multiples of 8"
#endif
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#error "E610 driver requires a little-endian host"
#endif
#define INTEL_E610_BUF_SIZE         2048U
#define INTEL_E610_MIN_FRAME        17U

/* Poll budgets, in units of the board delay callback. */
#ifndef INTEL_E610_ACI_TIMEOUT_MS
#define INTEL_E610_ACI_TIMEOUT_MS   2000U
#endif

/* Optional section attribute for the device struct (it holds the DMA rings
 * and buffers), so the board can place it in a known, non-overlapping
 * region. */
#ifndef INTEL_E610_DMA_ATTR
#define INTEL_E610_DMA_ATTR
#endif

/* Board services. No bootloader or OS types: everything the driver needs from
 * its host goes through these callbacks. */
struct intel_e610_ops {
    void *ctx;
    /* PCI config space of the E610 function to drive (bus/dev/fn chosen by
     * the board). */
    uint32_t (*cfg_read32)(void *ctx, uint32_t off);
    void (*cfg_write32)(void *ctx, uint32_t off, uint32_t val);
    void (*delay_us)(void *ctx, uint32_t us);
    /* CPU pointer to bus address. NULL = identity mapping. */
    uint64_t (*virt_to_dma)(void *ctx, const void *p);
    /* Map size bytes of BAR0 at PCI bus address bus_addr and return the CPU
     * pointer, or NULL if it cannot be mapped. size is E610_BAR0_MAP_SIZE.
     * NULL hook = identity mapping. */
    volatile uint8_t *(*map_bar)(void *ctx, uint64_t bus_addr, uint64_t size);
    /* Optional progress and error messages. */
    void (*log)(void *ctx, const char *msg);
};

struct intel_e610_dev {
    /* DMA memory first: rings need 128-byte alignment. */
    struct e610_rx_desc rx_ring[INTEL_E610_RX_RING_SIZE]
        __attribute__((aligned(128)));
    struct e610_tx_desc tx_ring[INTEL_E610_TX_RING_SIZE]
        __attribute__((aligned(128)));
    uint8_t rx_buf[INTEL_E610_RX_RING_SIZE][INTEL_E610_BUF_SIZE]
        __attribute__((aligned(128)));
    uint8_t tx_buf[INTEL_E610_TX_RING_SIZE][INTEL_E610_BUF_SIZE]
        __attribute__((aligned(128)));
    volatile uint8_t *bar;
    const struct intel_e610_ops *ops;
    uint32_t rx_idx;
    uint32_t tx_head;   /* next descriptor to fill */
    uint32_t tx_tail;   /* oldest descriptor not yet reclaimed */
    uint32_t tx_used;
    uint16_t device_id;
    uint8_t  fw_api_major;
    uint8_t  fw_api_minor;
    uint8_t  running;
    uint8_t  dma_setup;
    uint8_t  drv_load;
    uint8_t  rx_discard;  /* dropping the rest of a multi-descriptor frame */
    uint8_t  stop_err;    /* a stop could not confirm quiescence */
};

/* Validate and bring up one E610 function: firmware checks, reset, rings,
 * MAC address, link enable. Fills ll (mac, ifname, mtu, poll, send, priv).
 * dev must be zeroed (static storage) or stopped; a running dev is refused.
 * Returns 0 on success, negative on error. Does not wait for link. */
int intel_e610_init(struct intel_e610_dev *dev,
    const struct intel_e610_ops *ops, struct wolfIP_ll_dev *ll);

/* Link speed in Mb/s, or 0 while the link is down. */
uint32_t intel_e610_link_speed(struct intel_e610_dev *dev);

/* Quiesce the function: RX and TX off, reset, driver-load cleared, PCI bus
 * mastering disabled and the descriptor rings zeroed. Must be called on every
 * exit path and before handing control to another program. Every step runs
 * even after a failure. Returns 0 when the queues stopped, the reset
 * completed and Bus Master reads back clear; negative otherwise, in which
 * case the caller must not hand the DMA memory to another program and the
 * descriptor rings are left untouched. A failure
 * is sticky: later calls keep returning it until the next init. Safe to call
 * twice, or on a dev init never touched (returns 0). */
int intel_e610_stop(struct intel_e610_dev *dev);

/* One-call bring-up for a caller that only wants a ready stack: initialize
 * the wolfIP instance, bring up the E610, set a static IPv4 address and wait
 * up to link_timeout_ms for the link. link_timeout_ms 0 does not wait: it
 * returns 0 with the link possibly still coming up (poll
 * intel_e610_link_speed()). On error the device is stopped. Returns 0 on
 * success (stack in *s), -2 if the link did not come up in time (device
 * stopped), -1 on other errors, including a device already running or a
 * stop that could not be confirmed. */
int intel_e610_stack_init(struct wolfIP **s, struct intel_e610_dev *dev,
    const struct intel_e610_ops *ops, ip4 ip, ip4 mask, ip4 gw,
    uint32_t link_timeout_ms);

#endif /* WOLFIP_INTEL_E610_H */
