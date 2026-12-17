/* intel_e610.c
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
 * Intel E610 polled Ethernet driver for wolfIP: one RX and one TX ring with
 * advanced descriptors, no interrupts. The PHY and link are owned by the
 * E610 firmware and reached through the Admin Command Interface (ACI).
 * Written from the Intel Ethernet Controller E610 Datasheet, Rev 1.0.
 */
#include <stdint.h>
#include <string.h>
#include "config.h"
#include "intel_e610.h"

#define E610_MB() __sync_synchronize()

#ifdef INTEL_E610_MMIO_HOOKS
/* Host unit tests supply a register model. */
uint32_t intel_e610_test_rd32(uint32_t off);
void intel_e610_test_wr32(uint32_t off, uint32_t val);

static uint32_t e610_rd(const struct intel_e610_dev *dev, uint32_t off)
{
    (void)dev;
    return intel_e610_test_rd32(off);
}

static void e610_wr(struct intel_e610_dev *dev, uint32_t off, uint32_t val)
{
    (void)dev;
    intel_e610_test_wr32(off, val);
}
#else
static uint32_t e610_rd(const struct intel_e610_dev *dev, uint32_t off)
{
    return *(volatile const uint32_t *)(dev->bar + off);
}

static void e610_wr(struct intel_e610_dev *dev, uint32_t off, uint32_t val)
{
    *(volatile uint32_t *)(dev->bar + off) = val;
}
#endif

static void e610_log(const struct intel_e610_dev *dev, const char *msg)
{
    if (dev->ops != NULL && dev->ops->log != NULL)
        dev->ops->log(dev->ops->ctx, msg);
}

static void e610_delay_us(const struct intel_e610_dev *dev, uint32_t us)
{
    dev->ops->delay_us(dev->ops->ctx, us);
}

static uint64_t e610_dma(const struct intel_e610_dev *dev, const void *p)
{
    if (dev->ops->virt_to_dma != NULL)
        return dev->ops->virt_to_dma(dev->ops->ctx, p);
    return (uint64_t)(uintptr_t)p;
}

/* Poll until (reg & mask) == want, every step_us, at most tries times. */
static int e610_poll(struct intel_e610_dev *dev, uint32_t off, uint32_t mask,
    uint32_t want, uint32_t step_us, uint32_t tries)
{
    uint32_t i;

    for (i = 0; i < tries; i++) {
        if ((e610_rd(dev, off) & mask) == want)
            return 0;
        e610_delay_us(dev, step_us);
    }
    return ((e610_rd(dev, off) & mask) == want) ? 0 : -1;
}

static int e610_is_supported(uint16_t device_id)
{
    return (device_id == E610_DEV_BACKPLANE) || (device_id == E610_DEV_SFP) ||
           (device_id == E610_DEV_10G_T) || (device_id == E610_DEV_1G_T) ||
           (device_id == E610_DEV_SGMII);
}

/* ---- ACI ------------------------------------------------------------- */

static void e610_aci_write_desc(struct intel_e610_dev *dev,
    const struct e610_aci_desc *d)
{
    uint32_t w[8];
    uint32_t i;

    w[0] = (uint32_t)d->flags | ((uint32_t)d->opcode << 16);
    w[1] = (uint32_t)d->datalen | ((uint32_t)d->retval << 16);
    w[2] = d->cookie_high;
    w[3] = d->cookie_low;
    for (i = 0; i < 4; i++) {
        w[4 + i] = (uint32_t)d->params[i * 4] |
                   ((uint32_t)d->params[i * 4 + 1] << 8) |
                   ((uint32_t)d->params[i * 4 + 2] << 16) |
                   ((uint32_t)d->params[i * 4 + 3] << 24);
    }
    for (i = 0; i < 8; i++)
        e610_wr(dev, E610_PF_HIDA(i), w[i]);
}

static void e610_aci_read_desc(struct intel_e610_dev *dev, uint32_t base,
    struct e610_aci_desc *d)
{
    uint32_t w;
    uint32_t i;

    w = e610_rd(dev, base);
    d->flags = (uint16_t)(w & 0xFFFFU);
    d->opcode = (uint16_t)(w >> 16);
    w = e610_rd(dev, base + 4U);
    d->datalen = (uint16_t)(w & 0xFFFFU);
    d->retval = (uint16_t)(w >> 16);
    d->cookie_high = e610_rd(dev, base + 8U);
    d->cookie_low = e610_rd(dev, base + 12U);
    for (i = 0; i < 4; i++) {
        w = e610_rd(dev, base + 16U + i * 4U);
        d->params[i * 4] = (uint8_t)w;
        d->params[i * 4 + 1] = (uint8_t)(w >> 8);
        d->params[i * 4 + 2] = (uint8_t)(w >> 16);
        d->params[i * 4 + 3] = (uint8_t)(w >> 24);
    }
}

/* Send one direct ACI command and wait for its completion. d is updated
 * with the firmware response. */
static int e610_aci_send_once(struct intel_e610_dev *dev,
    struct e610_aci_desc *d)
{
    uint16_t opcode = d->opcode;
    uint32_t hicr;
    uint32_t ms;
    uint32_t resp_base;

    hicr = e610_rd(dev, E610_PF_HICR);
    if ((hicr & E610_HICR_EN) == 0)
        return -1;
    if ((hicr & E610_HICR_C) != 0)
        return -E610_ACI_RC_EBUSY;

    d->flags |= E610_ACI_FLAG_SI;
    e610_aci_write_desc(dev, d);
    E610_MB();
    e610_wr(dev, E610_PF_HICR,
        (hicr | E610_HICR_C) & ~(E610_HICR_SV | E610_HICR_EV));

    /* Firmware clears C when done. A command that completes later answers
     * in HIDA_2 with EV set, which wins over an earlier SV answer. */
    for (ms = 0; ; ms++) {
        hicr = e610_rd(dev, E610_PF_HICR);
        if ((hicr & E610_HICR_C) == 0)
            break;
        if (ms >= INTEL_E610_ACI_TIMEOUT_MS) {
            e610_log(dev, "e610: ACI timeout");
            return -1;
        }
        e610_delay_us(dev, 1000);
    }
    if ((hicr & E610_HICR_EV) != 0)
        resp_base = E610_PF_HIDA_2(0);
    else if ((hicr & E610_HICR_SV) != 0)
        resp_base = E610_PF_HIDA(0);
    else
        return -1;
    e610_aci_read_desc(dev, resp_base, d);
    if (d->opcode != opcode)
        return -1;
    if (d->retval != 0)
        return -(int)d->retval;
    return 0;
}

static int e610_aci_send(struct intel_e610_dev *dev, struct e610_aci_desc *d)
{
    struct e610_aci_desc req = *d;
    int retries = 3;
    int ret;

    for (;;) {
        *d = req;
        ret = e610_aci_send_once(dev, d);
        if (ret != -E610_ACI_RC_EBUSY || --retries <= 0)
            break;
        e610_delay_us(dev, 10000);
    }
    return ret;
}

static void e610_aci_init_desc(struct e610_aci_desc *d, uint16_t opcode)
{
    memset(d, 0, sizeof(*d));
    d->opcode = opcode;
}

static int e610_aci_get_version(struct intel_e610_dev *dev)
{
    struct e610_aci_desc d;
    int ret;

    e610_aci_init_desc(&d, E610_ACI_OP_GET_VER);
    ret = e610_aci_send(dev, &d);
    if (ret != 0)
        return ret;
    /* Response bytes 29/30 of the descriptor: API major / minor. */
    dev->fw_api_major = d.params[13];
    dev->fw_api_minor = d.params[14];
    return 0;
}

static uint8_t e610_lan_id(struct intel_e610_dev *dev)
{
    return (uint8_t)((e610_rd(dev, E610_STATUS) >> 2) & 0x3U);
}

static int e610_aci_setup_link(struct intel_e610_dev *dev)
{
    struct e610_aci_desc d;

    e610_aci_init_desc(&d, E610_ACI_OP_SETUP_LINK);
    d.params[0] = e610_lan_id(dev);
    d.params[2] = (uint8_t)(E610_ACI_LINK_ENABLE | E610_ACI_LINK_RESTART);
    return e610_aci_send(dev, &d);
}

static int e610_aci_disable_rx(struct intel_e610_dev *dev)
{
    struct e610_aci_desc d;

    e610_aci_init_desc(&d, E610_ACI_OP_DISABLE_RX);
    d.params[0] = e610_lan_id(dev);
    return e610_aci_send(dev, &d);
}

/* ---- Reset ----------------------------------------------------------- */

static void e610_mask_irqs(struct intel_e610_dev *dev)
{
    e610_wr(dev, E610_EIMC, E610_EIMC_ALL);
    e610_wr(dev, E610_EIMC_EX0, 0xFFFFFFFFUL);
    e610_wr(dev, E610_EIMC_EX1, 0xFFFFFFFFUL);
    (void)e610_rd(dev, E610_EICR);
}

/* Stop the function mastering the bus. On timeout continue, as the
 * datasheet allows for X550 and later. */
static void e610_lead_disable(struct intel_e610_dev *dev)
{
    e610_wr(dev, E610_CTRL, e610_rd(dev, E610_CTRL) | E610_CTRL_LEAD_DIS);
    (void)e610_rd(dev, E610_CTRL);
    if (e610_poll(dev, E610_STATUS, E610_STATUS_LEAD_EN, 0, 10, 80) != 0)
        e610_log(dev, "e610: bus lead disable timeout");
}

static int e610_sem_take(struct intel_e610_dev *dev)
{
    uint32_t i;

    for (i = 0; i < 1000; i++) {
        if ((e610_rd(dev, E610_SWSM) & E610_SWSM_SMBI) == 0)
            break;
        e610_delay_us(dev, 10);
    }
    if (i == 1000)
        return -1;
    for (i = 0; i < 5000; i++) {
        if ((e610_rd(dev, E610_SW_FW_SYNC) & E610_SW_FW_SYNC_REGSMP) == 0)
            return 0;
        e610_delay_us(dev, 10);
    }
    e610_wr(dev, E610_SWSM, e610_rd(dev, E610_SWSM) & ~E610_SWSM_SMBI);
    return -1;
}

static void e610_sem_give(struct intel_e610_dev *dev)
{
    e610_wr(dev, E610_SW_FW_SYNC,
        e610_rd(dev, E610_SW_FW_SYNC) & ~E610_SW_FW_SYNC_REGSMP);
    e610_wr(dev, E610_SWSM, e610_rd(dev, E610_SWSM) & ~E610_SWSM_SMBI);
}

static int e610_reset(struct intel_e610_dev *dev)
{
    int have_sem;
    uint32_t v;

    e610_mask_irqs(dev);
    e610_lead_disable(dev);
    have_sem = (e610_sem_take(dev) == 0);
    if (!have_sem)
        e610_log(dev, "e610: register semaphore busy, resetting anyway");
    e610_wr(dev, E610_CTRL, e610_rd(dev, E610_CTRL) | E610_CTRL_RST);
    (void)e610_rd(dev, E610_STATUS);
    if (have_sem)
        e610_sem_give(dev);
    e610_delay_us(dev, 1000);
    if (e610_poll(dev, E610_CTRL, E610_CTRL_RST | E610_CTRL_LRST, 0,
            1000, 10) != 0) {
        e610_log(dev, "e610: reset did not complete");
        return -1;
    }
    e610_delay_us(dev, 100000);
    e610_mask_irqs(dev);
    if (e610_poll(dev, E610_EEC, E610_EEC_AUTO_RD, E610_EEC_AUTO_RD,
            1000, 1000) != 0) {
        e610_log(dev, "e610: NVM auto-read not done");
        return -1;
    }
    v = E610_GLNVM_ULD_PCIER_DONE | E610_GLNVM_ULD_MAC_DONE(e610_lan_id(dev));
    if (e610_poll(dev, E610_GLNVM_ULD, v, v, 1000, 1000) != 0) {
        e610_log(dev, "e610: manageability config load not done");
        return -1;
    }
    if (e610_poll(dev, E610_RDRXCTL, E610_RDRXCTL_DMAIDONE,
            E610_RDRXCTL_DMAIDONE, 1000, 1000) != 0) {
        e610_log(dev, "e610: RX DMA init not done");
        return -1;
    }
    return 0;
}

/* ---- Data path ------------------------------------------------------- */

static void e610_rx_arm(struct intel_e610_dev *dev, uint32_t i)
{
    /* Null header addresses are not allowed. With header split off the
     * header buffer is never written, so point it at the packet buffer. */
    dev->rx_ring[i].qw0 = e610_dma(dev, dev->rx_buf[i]);
    dev->rx_ring[i].qw1 = e610_dma(dev, dev->rx_buf[i]);
}

static int e610_setup_rx(struct intel_e610_dev *dev)
{
    uint64_t ring = e610_dma(dev, dev->rx_ring);
    uint32_t i;

    for (i = 0; i < INTEL_E610_RX_RING_SIZE; i++)
        e610_rx_arm(dev, i);
    dev->rx_idx = 0;
    E610_MB();

    e610_wr(dev, E610_RXDCTL0, 0);
    e610_wr(dev, E610_RDBAL0, (uint32_t)ring);
    e610_wr(dev, E610_RDBAH0, (uint32_t)(ring >> 32));
    e610_wr(dev, E610_RDLEN0,
        (uint32_t)sizeof(dev->rx_ring));
    e610_wr(dev, E610_RDH0, 0);
    e610_wr(dev, E610_RDT0, 0);
    e610_wr(dev, E610_SRRCTL0, E610_SRRCTL_DESC_ADV_ONE |
        E610_SRRCTL_DROP_EN |
        (INTEL_E610_BUF_SIZE >> E610_SRRCTL_BSIZE_1K_SHIFT));
    e610_wr(dev, E610_RXDCTL0, E610_XDCTL_ENABLE);
    if (e610_poll(dev, E610_RXDCTL0, E610_XDCTL_ENABLE, E610_XDCTL_ENABLE,
            1000, 10) != 0) {
        e610_log(dev, "e610: RX queue enable timeout");
        return -1;
    }
    e610_wr(dev, E610_RDT0, INTEL_E610_RX_RING_SIZE - 1U);
    e610_wr(dev, E610_RXCTRL, e610_rd(dev, E610_RXCTRL) | E610_RXCTRL_RXEN);
    return 0;
}

static int e610_setup_tx(struct intel_e610_dev *dev)
{
    uint64_t ring = e610_dma(dev, dev->tx_ring);

    memset((void *)dev->tx_ring, 0, sizeof(dev->tx_ring));
    dev->tx_head = 0;
    dev->tx_tail = 0;
    dev->tx_used = 0;
    E610_MB();

    e610_wr(dev, E610_TXDCTL0, 0);
    e610_wr(dev, E610_TDBAL0, (uint32_t)ring);
    e610_wr(dev, E610_TDBAH0, (uint32_t)(ring >> 32));
    e610_wr(dev, E610_TDLEN0, (uint32_t)sizeof(dev->tx_ring));
    e610_wr(dev, E610_TDH0, 0);
    e610_wr(dev, E610_TDT0, 0);
    e610_wr(dev, E610_DMATXCTL,
        e610_rd(dev, E610_DMATXCTL) | E610_DMATXCTL_TE);
    e610_wr(dev, E610_TXDCTL0, E610_XDCTL_ENABLE | E610_TXDCTL_PTHRESH(32) |
        E610_TXDCTL_HTHRESH(1));
    if (e610_poll(dev, E610_TXDCTL0, E610_XDCTL_ENABLE, E610_XDCTL_ENABLE,
            1000, 10) != 0) {
        e610_log(dev, "e610: TX queue enable timeout");
        return -1;
    }
    return 0;
}

static void e610_tx_reclaim(struct intel_e610_dev *dev)
{
    while (dev->tx_used > 0 &&
           (dev->tx_ring[dev->tx_tail].cmd & E610_TXD_STAT_DD) != 0) {
        dev->tx_tail = (dev->tx_tail + 1U) % INTEL_E610_TX_RING_SIZE;
        dev->tx_used--;
    }
}

static int e610_eth_poll(struct wolfIP_ll_dev *ll, void *buf, uint32_t len)
{
    struct intel_e610_dev *dev;
    struct e610_rx_desc *d;
    uint64_t qw1;
    uint32_t idx;
    uint32_t n = 0;

    if (ll == NULL || ll->priv == NULL || buf == NULL)
        return -1;
    dev = (struct intel_e610_dev *)ll->priv;
    if (!dev->running)
        return 0;
    idx = dev->rx_idx;
    d = &dev->rx_ring[idx];
    if ((d->qw1 & E610_RXD_STAT_DD) == 0)
        return 0;
    E610_MB();
    /* Re-read after DD: a 64-bit load may be split on a 32-bit CPU. */
    qw1 = d->qw1;
    if ((qw1 & E610_RXD_STAT_EOP) == 0) {
        dev->rx_discard = 1;
    }
    else if (dev->rx_discard) {
        dev->rx_discard = 0;
    }
    else if ((qw1 & E610_RXD_ERR_RXE) == 0) {
        n = E610_RXD_LEN(qw1);
        if (n > INTEL_E610_BUF_SIZE)
            n = INTEL_E610_BUF_SIZE;
        if (n > len)
            n = len;
        memcpy(buf, dev->rx_buf[idx], n);
    }
    e610_rx_arm(dev, idx);
    E610_MB();
    e610_wr(dev, E610_RDT0, idx);
    dev->rx_idx = (idx + 1U) % INTEL_E610_RX_RING_SIZE;
    return (int)n;
}

static int e610_eth_send(struct wolfIP_ll_dev *ll, void *buf, uint32_t len)
{
    struct intel_e610_dev *dev;
    struct e610_tx_desc *d;
    uint32_t idx;

    if (ll == NULL || ll->priv == NULL || buf == NULL)
        return -1;
    dev = (struct intel_e610_dev *)ll->priv;
    if (!dev->running || len < INTEL_E610_MIN_FRAME ||
            len > INTEL_E610_BUF_SIZE)
        return -1;
    e610_tx_reclaim(dev);
    /* TDT == TDH means empty, so at most size - 1 descriptors in flight. */
    if (dev->tx_used >= INTEL_E610_TX_RING_SIZE - 1U)
        return -WOLFIP_EAGAIN;
    idx = dev->tx_head;
    d = &dev->tx_ring[idx];
    memcpy(dev->tx_buf[idx], buf, len);
    d->addr = e610_dma(dev, dev->tx_buf[idx]);
    d->cmd = (uint64_t)len | E610_TXD_DTYP_DATA | E610_TXD_CMD_EOP |
             E610_TXD_CMD_IFCS | E610_TXD_CMD_RS | E610_TXD_CMD_DEXT |
             ((uint64_t)len << E610_TXD_PAYLEN_SHIFT);
    dev->tx_head = (idx + 1U) % INTEL_E610_TX_RING_SIZE;
    dev->tx_used++;
    E610_MB();
    e610_wr(dev, E610_TDT0, dev->tx_head);
    return (int)len;
}

/* ---- Public API ------------------------------------------------------ */

uint32_t intel_e610_link_speed(struct intel_e610_dev *dev)
{
    uint32_t links;
    uint32_t sp;

    if (dev == NULL || dev->bar == NULL)
        return 0;
    links = e610_rd(dev, E610_LINKS);
    if ((links & E610_LINKS_UP) == 0)
        return 0;
    sp = (links >> E610_LINKS_SPEED_SHIFT) & E610_LINKS_SPEED_MASK;
    if ((links & E610_LINKS_NON_STD) != 0)
        return (sp == 1U) ? 5000U : (sp == 3U) ? 2500U : 0U;
    switch (sp) {
        case 0:
            return 10U;
        case 1:
            return 100U;
        case 2:
            return 1000U;
        default:
            return 10000U;
    }
}

int intel_e610_init(struct intel_e610_dev *dev,
    const struct intel_e610_ops *ops, struct wolfIP_ll_dev *ll)
{
    uint32_t id;
    uint32_t bar_lo;
    uint64_t bar;
    uint32_t cmd;
    uint32_t v;
    uint32_t ral;
    uint32_t rah;
    uint32_t i;

    if (dev == NULL || ops == NULL || ll == NULL ||
            ops->cfg_read32 == NULL || ops->cfg_write32 == NULL ||
            ops->delay_us == NULL || dev->running)
        return -1;
    memset(dev, 0, sizeof(*dev));
    dev->ops = ops;

    id = ops->cfg_read32(ops->ctx, E610_PCI_ID);
    dev->device_id = (uint16_t)(id >> 16);
    if ((id & 0xFFFFU) != E610_PCI_VENDOR_INTEL ||
            !e610_is_supported(dev->device_id)) {
        e610_log(dev, "e610: not an E610 function");
        dev->ops = NULL;
        return -1;
    }
    /* Stop any DMA left running by an earlier stage before anything else
     * can fail. Writing zeros to the upper half leaves the RW1C status bits
     * alone. */
    cmd = ops->cfg_read32(ops->ctx, E610_PCI_COMMAND) & 0xFFFFU;
    ops->cfg_write32(ops->ctx, E610_PCI_COMMAND,
        cmd & ~(uint32_t)E610_PCI_CMD_MASTER);
    bar_lo = ops->cfg_read32(ops->ctx, E610_PCI_BAR0);
    if ((bar_lo & E610_PCI_BAR_IO) != 0) {
        e610_log(dev, "e610: BAR0 is not a memory BAR");
        return -1;
    }
    bar = bar_lo & E610_PCI_BAR_ADDR_MASK;
    if ((bar_lo & E610_PCI_BAR_TYPE_MASK) == E610_PCI_BAR_TYPE_64)
        bar |= (uint64_t)ops->cfg_read32(ops->ctx, E610_PCI_BAR1) << 32;
    if (bar == 0) {
        e610_log(dev, "e610: BAR0 not assigned");
        return -1;
    }
    if (ops->map_bar != NULL) {
        dev->bar = ops->map_bar(ops->ctx, bar, E610_BAR0_MAP_SIZE);
    }
    else if (sizeof(uintptr_t) < sizeof(uint64_t) && (bar >> 32) != 0) {
        e610_log(dev, "e610: BAR0 above the addressable range");
        return -1;
    }
    else {
        dev->bar = (volatile uint8_t *)(uintptr_t)bar;
    }
    if (dev->bar == NULL) {
        e610_log(dev, "e610: BAR0 not mapped");
        return -1;
    }
    if ((e610_dma(dev, dev->rx_ring) & 0x7FU) != 0 ||
            (e610_dma(dev, dev->tx_ring) & 0x7FU) != 0) {
        e610_log(dev, "e610: descriptor rings not 128-byte aligned");
        return -1;
    }

    /* Memory decode only: bus mastering stays off until the function has
     * been reset. */
    cmd = ops->cfg_read32(ops->ctx, E610_PCI_COMMAND) & 0xFFFFU;
    ops->cfg_write32(ops->ctx, E610_PCI_COMMAND,
        (cmd | E610_PCI_CMD_MEM) & ~(uint32_t)E610_PCI_CMD_MASTER);

    if (e610_poll(dev, E610_PF_HICR, E610_HICR_EN, E610_HICR_EN,
            1000, 1000) != 0) {
        e610_log(dev, "e610: admin interface not enabled");
        goto fail;
    }
    v = e610_rd(dev, E610_GL_MNG_FWSM) & E610_FW_MODES_MASK;
    if (v == E610_FW_MODE_ROLLBACK) {
        e610_log(dev, "e610: firmware in rollback mode");
    }
    else if (v != E610_FW_MODE_NORMAL) {
        e610_log(dev, "e610: firmware in recovery or debug mode");
        goto fail;
    }
    if (e610_aci_get_version(dev) != 0) {
        e610_log(dev, "e610: ACI get version failed");
        goto fail;
    }
    if (dev->fw_api_major != E610_ACI_API_MAJOR) {
        e610_log(dev, "e610: unsupported firmware API major version");
        goto fail;
    }

    if (e610_reset(dev) != 0)
        goto fail;
    e610_wr(dev, E610_CTRL_EXT,
        e610_rd(dev, E610_CTRL_EXT) | E610_CTRL_EXT_DRV_LOAD);
    dev->drv_load = 1;
    e610_wr(dev, E610_RXPBSIZE0, E610_RXPBSIZE_384K);

    ral = e610_rd(dev, E610_RAL0);
    rah = e610_rd(dev, E610_RAH0);
    if ((rah & E610_RAH_AV) == 0) {
        e610_log(dev, "e610: no valid MAC address in RAR0");
        goto fail;
    }
    ll->mac[0] = (uint8_t)ral;
    ll->mac[1] = (uint8_t)(ral >> 8);
    ll->mac[2] = (uint8_t)(ral >> 16);
    ll->mac[3] = (uint8_t)(ral >> 24);
    ll->mac[4] = (uint8_t)rah;
    ll->mac[5] = (uint8_t)(rah >> 8);

    /* A unicast match on RAR0 is delivered only to the pools set for it in
     * MPSAR, which is undefined at power-up and not loaded from NVM. */
    for (i = 1; i < E610_RAR_ENTRIES; i++) {
        e610_wr(dev, E610_RAH(i), 0);
        e610_wr(dev, E610_RAL(i), 0);
    }
    for (i = 0; i < E610_RAR_ENTRIES; i++) {
        e610_wr(dev, E610_MPSAR_LO(i), 0);
        e610_wr(dev, E610_MPSAR_HI(i), 0);
    }
    e610_wr(dev, E610_MPSAR_LO(0), 1);
    e610_wr(dev, E610_RAL0, ral);
    e610_wr(dev, E610_RAH0, rah);
    e610_wr(dev, E610_VMOLR0, E610_VMOLR_AUPE | E610_VMOLR_BAM);

    for (i = 0; i < E610_MTA_ENTRIES; i++)
        e610_wr(dev, E610_MTA(i), 0);
    v = e610_rd(dev, E610_FCTRL) & ~(E610_FCTRL_UPE | E610_FCTRL_MPE);
    e610_wr(dev, E610_FCTRL, v | E610_FCTRL_BAM);
    e610_wr(dev, E610_HLREG0, e610_rd(dev, E610_HLREG0) | E610_HLREG0_TXPADEN);
    e610_wr(dev, E610_RDRXCTL,
        e610_rd(dev, E610_RDRXCTL) | E610_RDRXCTL_CRCSTRIP);

    cmd = ops->cfg_read32(ops->ctx, E610_PCI_COMMAND) & 0xFFFFU;
    ops->cfg_write32(ops->ctx, E610_PCI_COMMAND, cmd | E610_PCI_CMD_MASTER);
    dev->dma_setup = 1;
    if (e610_setup_tx(dev) != 0 || e610_setup_rx(dev) != 0)
        goto fail;

    /* Firmware brings the link up by itself unless the NVM says otherwise;
     * only ask for it when it is down, never reconfigure a working link. */
    if ((e610_rd(dev, E610_LINKS) & E610_LINKS_UP) == 0) {
        if (e610_aci_setup_link(dev) != 0) {
            e610_log(dev, "e610: setup link command failed");
            goto fail;
        }
    }

    strncpy(ll->ifname, "e610", sizeof(ll->ifname) - 1);
    ll->ifname[sizeof(ll->ifname) - 1] = '\0';
    ll->mtu = LINK_MTU;
    ll->poll = e610_eth_poll;
    ll->send = e610_eth_send;
    ll->priv = dev;
    dev->running = 1;
    e610_log(dev, "e610: up");
    return 0;

fail:
    (void)intel_e610_stop(dev);
    return -1;
}

int intel_e610_stop(struct intel_e610_dev *dev)
{
    uint32_t cmd;
    uint32_t i;
    int ret = 0;

    if (dev == NULL)
        return -1;
    if (dev->ops == NULL)
        return 0;
    dev->running = 0;
    if (dev->bar != NULL && dev->dma_setup) {
        dev->dma_setup = 0;
        if (e610_aci_disable_rx(dev) != 0) {
            e610_wr(dev, E610_RXCTRL,
                e610_rd(dev, E610_RXCTRL) & ~E610_RXCTRL_RXEN);
        }
        e610_wr(dev, E610_RXDCTL0,
            e610_rd(dev, E610_RXDCTL0) & ~E610_XDCTL_ENABLE);
        if (e610_poll(dev, E610_RXDCTL0, E610_XDCTL_ENABLE, 0, 1000, 10) != 0)
            ret = -1;
        /* Let queued frames go out, bounded. */
        for (i = 0; i < 100; i++) {
            if (e610_rd(dev, E610_TDH0) == e610_rd(dev, E610_TDT0))
                break;
            e610_delay_us(dev, 100);
        }
        e610_wr(dev, E610_TXDCTL0, E610_XDCTL_SWFLSH);
        if (e610_poll(dev, E610_TXDCTL0, E610_XDCTL_ENABLE, 0, 1000, 10) != 0)
            ret = -1;
        if (e610_reset(dev) != 0)
            ret = -1;
    }
    if (dev->bar != NULL && dev->drv_load) {
        dev->drv_load = 0;
        e610_wr(dev, E610_CTRL_EXT,
            e610_rd(dev, E610_CTRL_EXT) & ~E610_CTRL_EXT_DRV_LOAD);
    }
    cmd = dev->ops->cfg_read32(dev->ops->ctx, E610_PCI_COMMAND) & 0xFFFFU;
    dev->ops->cfg_write32(dev->ops->ctx, E610_PCI_COMMAND,
        cmd & ~(uint32_t)E610_PCI_CMD_MASTER);
    cmd = dev->ops->cfg_read32(dev->ops->ctx, E610_PCI_COMMAND);
    if ((cmd & E610_PCI_CMD_MASTER) != 0) {
        e610_log(dev, "e610: bus master still set after stop");
        ret = -1;
    }
    if (ret != 0)
        dev->stop_err = 1;
    if (dev->stop_err) {
        /* The device may still fetch descriptors: leave them as they are. */
        e610_log(dev, "e610: stop not confirmed");
        return -1;
    }
    memset(dev->rx_ring, 0, sizeof(dev->rx_ring));
    memset(dev->tx_ring, 0, sizeof(dev->tx_ring));
    return 0;
}

int intel_e610_stack_init(struct wolfIP **s, struct intel_e610_dev *dev,
    const struct intel_e610_ops *ops, ip4 ip, ip4 mask, ip4 gw,
    uint32_t link_timeout_ms)
{
    struct wolfIP_ll_dev *ll;
    uint32_t ms;

    if (s == NULL || dev == NULL || ops == NULL || dev->running)
        return -1;
    wolfIP_init_static(s);
    if (*s == NULL)
        return -1;
    ll = wolfIP_getdev(*s);
    if (ll == NULL)
        return -1;
    if (intel_e610_init(dev, ops, ll) != 0)
        return -1;
    wolfIP_ipconfig_set(*s, ip, mask, gw);
    if (link_timeout_ms == 0)
        return 0;
    for (ms = 0; ms < link_timeout_ms; ms++) {
        if (intel_e610_link_speed(dev) != 0)
            return 0;
        e610_delay_us(dev, 1000);
    }
    if (intel_e610_link_speed(dev) != 0)
        return 0;
    e610_log(dev, "e610: no link");
    if (intel_e610_stop(dev) != 0)
        return -1;
    return -2;
}
