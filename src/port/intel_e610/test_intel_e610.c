/* test_intel_e610.c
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
 * Host unit test for the E610 driver against a register model.
 * Build with -DINTEL_E610_MMIO_HOOKS.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "config.h"
#include "intel_e610.h"

#define REG_SPACE   0xC0000U

static uint32_t regs[REG_SPACE / 4];
static uint32_t cfg[64];

static struct {
    uint64_t now_us;
    uint32_t resets;
    uint32_t aci_count;
    uint16_t aci_ops[32];
    uint32_t aci_before_first_reset;
    uint8_t  api_major;
    uint8_t  fw_hang;
    uint8_t  busy_left;
    uint8_t  link_on_setup;
    uint8_t  aci_async;
    uint16_t setup_link_err;
    uint32_t map_bar_calls;
    uint64_t map_bar_addr;
    uint64_t map_bar_size;
    uint8_t  rxq_stuck;
    uint8_t  bme_stuck;
} m;

static int failures;
static int checks;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static uint32_t *reg(uint32_t off)
{
    return &regs[off / 4];
}

static void model_aci(void)
{
    uint32_t dw0 = *reg(E610_PF_HIDA(0));
    uint16_t op = (uint16_t)(dw0 >> 16);
    uint16_t retval = 0;

    if (m.aci_count < 32)
        m.aci_ops[m.aci_count] = op;
    m.aci_count++;
    if (m.resets == 0)
        m.aci_before_first_reset = m.aci_count;
    if (m.fw_hang) {
        *reg(E610_PF_HICR) = E610_HICR_EN | E610_HICR_C;
        return;
    }
    if (m.busy_left > 0) {
        m.busy_left--;
        retval = E610_ACI_RC_EBUSY;
    }
    else if (op == E610_ACI_OP_GET_VER) {
        /* API major is descriptor byte 29: dword 7, bits 15:8 */
        *reg(E610_PF_HIDA(7)) = ((uint32_t)m.api_major << 8) | (5U << 16);
    }
    else if (op == E610_ACI_OP_SETUP_LINK) {
        retval = m.setup_link_err;
        if (m.link_on_setup && retval == 0)
            *reg(E610_LINKS) = E610_LINKS_UP | (2UL << 28);
    }
    else if (op == E610_ACI_OP_DISABLE_RX) {
        *reg(E610_RXCTRL) &= ~E610_RXCTRL_RXEN;
    }
    *reg(E610_PF_HIDA(0)) = dw0 | 0x3U;
    *reg(E610_PF_HIDA(1)) = (*reg(E610_PF_HIDA(1)) & 0xFFFFU) |
                            ((uint32_t)retval << 16);
    if (m.aci_async) {
        uint32_t i;

        /* Final answer in HIDA_2; HIDA keeps a stale, failing one. */
        for (i = 0; i < 8; i++)
            *reg(E610_PF_HIDA_2(i)) = *reg(E610_PF_HIDA(i));
        *reg(E610_PF_HIDA(1)) |= (uint32_t)E610_ACI_RC_EBUSY << 16;
        *reg(E610_PF_HIDA(7)) = 0;
        *reg(E610_PF_HICR) = E610_HICR_EN | E610_HICR_SV | E610_HICR_EV;
        return;
    }
    *reg(E610_PF_HICR) = E610_HICR_EN | E610_HICR_SV;
}

uint32_t intel_e610_test_rd32(uint32_t off)
{
    uint32_t v;

    if (off >= REG_SPACE)
        return 0xFFFFFFFFUL;
    v = *reg(off);
    if (off == E610_SWSM)
        *reg(off) |= E610_SWSM_SMBI;
    if (off == E610_SW_FW_SYNC)
        *reg(off) |= E610_SW_FW_SYNC_REGSMP;
    return v;
}

void intel_e610_test_wr32(uint32_t off, uint32_t val)
{
    if (off >= REG_SPACE)
        return;
    if (off == E610_CTRL && (val & E610_CTRL_RST) != 0) {
        m.resets++;
        *reg(E610_CTRL) = 0;
        *reg(E610_RXDCTL0) = 0;
        *reg(E610_TXDCTL0) = 0;
        *reg(E610_RXCTRL) = 0;
        *reg(E610_DMATXCTL) = 0;
        *reg(E610_CTRL_EXT) &= ~E610_CTRL_EXT_DRV_LOAD;
        return;
    }
    if (off == E610_RXDCTL0 && m.rxq_stuck)
        val |= *reg(off) & E610_XDCTL_ENABLE;
    *reg(off) = val;
    if (off == E610_PF_HICR && (val & E610_HICR_C) != 0)
        model_aci();
}

static uint32_t t_cfg_read(void *ctx, uint32_t off)
{
    (void)ctx;
    return cfg[(off & 0xFFU) / 4];
}

static void t_cfg_write(void *ctx, uint32_t off, uint32_t val)
{
    (void)ctx;
    if (off == E610_PCI_COMMAND && m.bme_stuck)
        val |= E610_PCI_CMD_MASTER;
    cfg[(off & 0xFFU) / 4] = val;
}

static void t_delay(void *ctx, uint32_t us)
{
    (void)ctx;
    m.now_us += us;
}

#define DMA_OFFSET 0x100000000ULL

static uint64_t t_dma_offset(void *ctx, const void *p)
{
    (void)ctx;
    return (uint64_t)(uintptr_t)p + DMA_OFFSET;
}

static uint64_t t_dma_misaligned(void *ctx, const void *p)
{
    (void)ctx;
    return (uint64_t)(uintptr_t)p + 0x40U;
}

static uint8_t fake_bar;

static volatile uint8_t *t_map_bar(void *ctx, uint64_t bus_addr,
    uint64_t size)
{
    (void)ctx;
    m.map_bar_calls++;
    m.map_bar_addr = bus_addr;
    m.map_bar_size = size;
    return &fake_bar;
}

static volatile uint8_t *t_map_bar_fail(void *ctx, uint64_t bus_addr,
    uint64_t size)
{
    (void)ctx;
    (void)bus_addr;
    (void)size;
    return NULL;
}

static const struct intel_e610_ops ops = {
    NULL, t_cfg_read, t_cfg_write, t_delay, NULL, NULL, NULL
};

static struct intel_e610_dev dev;
static struct wolfIP_ll_dev ll;

static void model_reset(void)
{
    memset(regs, 0, sizeof(regs));
    memset(cfg, 0, sizeof(cfg));
    memset(&m, 0, sizeof(m));
    memset(&ll, 0, sizeof(ll));
    memset(&dev, 0, sizeof(dev));
    cfg[0] = ((uint32_t)E610_DEV_1G_T << 16) | E610_PCI_VENDOR_INTEL;
    /* 64-bit BAR; the value only has to be non-zero: MMIO goes to hooks. */
    cfg[E610_PCI_BAR0 / 4] = 0xB7000000UL | E610_PCI_BAR_TYPE_64 | 0x8U;
    cfg[E610_PCI_BAR1 / 4] = 0;
    cfg[E610_PCI_COMMAND / 4] = 0x00100000UL;  /* status: cap list */
    *reg(E610_PF_HICR) = E610_HICR_EN;
    *reg(E610_EEC) = E610_EEC_AUTO_RD;
    *reg(E610_GLNVM_ULD) = E610_GLNVM_ULD_PCIER_DONE |
                           E610_GLNVM_ULD_MAC_DONE(1);
    *reg(E610_RDRXCTL) = E610_RDRXCTL_DMAIDONE;
    *reg(E610_STATUS) = 1U << 2;  /* LAN_ID 1 */
    *reg(E610_RAL0) = 0x44332211UL;
    *reg(E610_RAH0) = E610_RAH_AV | 0x6655U;
    *reg(E610_FCTRL) = E610_FCTRL_UPE;
    m.api_major = E610_ACI_API_MAJOR;
    m.link_on_setup = 1;
}

static int bus_master_on(void)
{
    return (cfg[E610_PCI_COMMAND / 4] & E610_PCI_CMD_MASTER) != 0;
}

static void test_init_ok(void)
{
    static const uint8_t mac[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };

    model_reset();
    /* power-up garbage in the address and pool tables */
    *reg(E610_MPSAR_LO(0)) = 0xFFFF0000UL;
    *reg(E610_MPSAR_HI(0)) = 0x1UL;
    *reg(E610_MPSAR_HI(127)) = 0x80000000UL;
    *reg(E610_RAL(3)) = 0x12345678UL;
    *reg(E610_RAH(3)) = E610_RAH_AV | 0x9ABCU;
    *reg(E610_RAH(127)) = E610_RAH_AV;
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    CHECK(memcmp(ll.mac, mac, 6) == 0);
    /* RAR0 kept and routed to pool 0 only; every other entry cleared */
    CHECK(*reg(E610_RAH0) == (E610_RAH_AV | 0x6655U));
    CHECK(*reg(E610_RAL0) == 0x44332211UL);
    CHECK(*reg(E610_MPSAR_LO(0)) == 1U && *reg(E610_MPSAR_HI(0)) == 0U);
    CHECK(*reg(E610_MPSAR_HI(127)) == 0U);
    CHECK(*reg(E610_RAL(3)) == 0U && *reg(E610_RAH(3)) == 0U);
    CHECK(*reg(E610_RAH(127)) == 0U);
    CHECK(*reg(E610_VMOLR0) == (E610_VMOLR_AUPE | E610_VMOLR_BAM));
    CHECK(ll.poll != NULL && ll.send != NULL && ll.priv == &dev);
    CHECK(ll.mtu == LINK_MTU);
    CHECK((cfg[E610_PCI_COMMAND / 4] & 0xFFFFU) ==
          (E610_PCI_CMD_MEM | E610_PCI_CMD_MASTER));
    /* RW1C status half not written back */
    CHECK((cfg[E610_PCI_COMMAND / 4] >> 16) == 0);
    CHECK(m.aci_ops[0] == E610_ACI_OP_GET_VER);
    CHECK(m.aci_before_first_reset == 1);
    CHECK(m.resets == 1);
    CHECK((*reg(E610_CTRL_EXT) & E610_CTRL_EXT_DRV_LOAD) != 0);
    CHECK(*reg(E610_RXPBSIZE0) == E610_RXPBSIZE_384K);
    /* every queue-0 RX register in one 0x40 block */
    CHECK((E610_RDBAL0 & ~0x3FUL) == (E610_RXDCTL0 & ~0x3FUL));
    CHECK((E610_RDT0 & ~0x3FUL) == (E610_SRRCTL0 & ~0x3FUL));
    CHECK(*reg(E610_RDBAL0) == (uint32_t)(uintptr_t)dev.rx_ring);
    CHECK(*reg(E610_RDBAH0) == (uint32_t)((uint64_t)(uintptr_t)dev.rx_ring >> 32));
    CHECK(*reg(E610_RDLEN0) == INTEL_E610_RX_RING_SIZE * 16U);
    CHECK(*reg(E610_RDT0) == INTEL_E610_RX_RING_SIZE - 1U);
    CHECK((*reg(E610_SRRCTL0) & 0x1FU) == INTEL_E610_BUF_SIZE / 1024U);
    CHECK((*reg(E610_SRRCTL0) & E610_SRRCTL_DESC_ADV_ONE) != 0);
    CHECK((*reg(E610_RXCTRL) & E610_RXCTRL_RXEN) != 0);
    CHECK(*reg(E610_TDBAL0) == (uint32_t)(uintptr_t)dev.tx_ring);
    CHECK(*reg(E610_TDLEN0) == INTEL_E610_TX_RING_SIZE * 16U);
    CHECK((*reg(E610_DMATXCTL) & E610_DMATXCTL_TE) != 0);
    CHECK((*reg(E610_TXDCTL0) & E610_XDCTL_ENABLE) != 0);
    CHECK((*reg(E610_FCTRL) & (E610_FCTRL_UPE | E610_FCTRL_MPE)) == 0);
    CHECK((*reg(E610_FCTRL) & E610_FCTRL_BAM) != 0);
    CHECK((*reg(E610_RDRXCTL) & E610_RDRXCTL_CRCSTRIP) != 0);
    /* link was down: one setup-link with enable + restart on port 1 */
    CHECK(m.aci_count == 2 && m.aci_ops[1] == E610_ACI_OP_SETUP_LINK);
    CHECK((*reg(E610_PF_HIDA(4)) & 0xFFU) == 1U);
    CHECK(((*reg(E610_PF_HIDA(4)) >> 16) & 0xFFU) ==
          (E610_ACI_LINK_ENABLE | E610_ACI_LINK_RESTART));
    CHECK(intel_e610_link_speed(&dev) == 1000U);
    CHECK(dev.rx_ring[0].qw0 == (uint64_t)(uintptr_t)dev.rx_buf[0]);
    CHECK(dev.rx_ring[0].qw1 == (uint64_t)(uintptr_t)dev.rx_buf[0]);
    /* a running device is not re-initialized */
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(m.resets == 1);
}

static void test_init_link_already_up(void)
{
    model_reset();
    *reg(E610_LINKS) = E610_LINKS_UP | (2UL << 28);
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    CHECK(m.aci_count == 1);  /* get version only, link left alone */
}

static void test_init_rejects(void)
{
    /* a function that is not an E610 is never touched, not even by stop */
    model_reset();
    cfg[0] = ((uint32_t)0x1572U << 16) | E610_PCI_VENDOR_INTEL;
    cfg[E610_PCI_COMMAND / 4] = E610_PCI_CMD_MEM | E610_PCI_CMD_MASTER;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(m.aci_count == 0 && m.resets == 0);
    CHECK(intel_e610_stop(&dev) == 0);
    CHECK(cfg[E610_PCI_COMMAND / 4] ==
          (E610_PCI_CMD_MEM | E610_PCI_CMD_MASTER));

    model_reset();
    cfg[0] = ((uint32_t)E610_DEV_1G_T << 16) | 0x10ECU;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);

    /* Bus Master left on by an earlier stage is cleared before the BAR
     * checks can fail */
    model_reset();
    cfg[E610_PCI_BAR0 / 4] = E610_PCI_BAR_TYPE_64;
    cfg[E610_PCI_COMMAND / 4] = E610_PCI_CMD_MEM | E610_PCI_CMD_MASTER;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(!bus_master_on());

    model_reset();
    cfg[E610_PCI_BAR0 / 4] = 0x1001U;  /* I/O BAR */
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);

    model_reset();
    CHECK(intel_e610_init(&dev, NULL, &ll) == -1);
    CHECK(intel_e610_init(NULL, &ops, &ll) == -1);
    CHECK(intel_e610_init(&dev, &ops, NULL) == -1);
}

static void test_init_fw_states(void)
{
    model_reset();
    *reg(E610_GL_MNG_FWSM) = 0x2U;  /* recovery */
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(m.aci_count == 0 && m.resets == 0);
    CHECK(!bus_master_on());

    model_reset();
    *reg(E610_GL_MNG_FWSM) = E610_FW_MODE_ROLLBACK;
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);

    model_reset();
    m.api_major = 2;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(m.resets == 0);
    CHECK(!bus_master_on());

    model_reset();
    *reg(E610_PF_HICR) = 0;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(m.now_us <= 2000000U);

    model_reset();
    m.fw_hang = 1;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(m.aci_count == 1);
    CHECK(m.now_us <= (uint64_t)INTEL_E610_ACI_TIMEOUT_MS * 1000U + 10000U);

    model_reset();
    m.busy_left = 2;
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    CHECK(m.aci_ops[0] == E610_ACI_OP_GET_VER &&
          m.aci_ops[1] == E610_ACI_OP_GET_VER &&
          m.aci_ops[2] == E610_ACI_OP_GET_VER);

    model_reset();
    m.busy_left = 3;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);

    model_reset();
    *reg(E610_RAH0) = 0x6655U;  /* AV clear */
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(!bus_master_on());
    CHECK((*reg(E610_CTRL_EXT) & E610_CTRL_EXT_DRV_LOAD) == 0);

    /* completion in HIDA_2 (EV) wins over the stale HIDA (SV) answer */
    model_reset();
    m.aci_async = 1;
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    CHECK(dev.fw_api_major == E610_ACI_API_MAJOR);

    /* manageability load not done for this port (MAC1) */
    model_reset();
    *reg(E610_GLNVM_ULD) = E610_GLNVM_ULD_PCIER_DONE |
                           E610_GLNVM_ULD_MAC_DONE(0);
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(!bus_master_on());

    model_reset();
    *reg(E610_EEC) = 0;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);

    /* firmware refuses to enable the link */
    model_reset();
    m.setup_link_err = 5;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(!bus_master_on());
    CHECK((*reg(E610_RXCTRL) & E610_RXCTRL_RXEN) == 0);

    /* an error code with a zero low byte is still an error */
    model_reset();
    m.setup_link_err = 0x100;
    CHECK(intel_e610_init(&dev, &ops, &ll) == -1);
    CHECK(!bus_master_on());
}

static void test_init_mapping(void)
{
    struct intel_e610_ops o = ops;
    uint64_t rx = (uint64_t)(uintptr_t)dev.rx_ring + DMA_OFFSET;
    uint64_t tx = (uint64_t)(uintptr_t)dev.tx_ring + DMA_OFFSET;
    uint8_t frame[60];

    model_reset();
    o.virt_to_dma = t_dma_offset;
    CHECK(intel_e610_init(&dev, &o, &ll) == 0);
    CHECK(*reg(E610_RDBAL0) == (uint32_t)rx);
    CHECK(*reg(E610_RDBAH0) == (uint32_t)(rx >> 32));
    CHECK(*reg(E610_TDBAL0) == (uint32_t)tx);
    CHECK(*reg(E610_TDBAH0) == (uint32_t)(tx >> 32));
    CHECK(dev.rx_ring[3].qw0 ==
          (uint64_t)(uintptr_t)dev.rx_buf[3] + DMA_OFFSET);
    memset(frame, 0, sizeof(frame));
    CHECK(ll.send(&ll, frame, sizeof(frame)) == (int)sizeof(frame));
    CHECK(dev.tx_ring[0].addr ==
          (uint64_t)(uintptr_t)dev.tx_buf[0] + DMA_OFFSET);
    intel_e610_stop(&dev);

    model_reset();
    o.virt_to_dma = t_dma_misaligned;
    CHECK(intel_e610_init(&dev, &o, &ll) == -1);
    CHECK(m.aci_count == 0 && !bus_master_on());

    model_reset();
    o.virt_to_dma = NULL;
    o.map_bar = t_map_bar;
    CHECK(intel_e610_init(&dev, &o, &ll) == 0);
    CHECK(m.map_bar_calls == 1 && m.map_bar_addr == 0xB7000000ULL);
    CHECK(m.map_bar_size == E610_BAR0_MAP_SIZE);
    CHECK(dev.bar == &fake_bar);
    intel_e610_stop(&dev);

    model_reset();
    o.map_bar = t_map_bar_fail;
    CHECK(intel_e610_init(&dev, &o, &ll) == -1);
    CHECK(m.aci_count == 0 && !bus_master_on());
}

static void rx_complete(uint32_t i, uint32_t len, uint64_t flags)
{
    dev.rx_ring[i].qw1 = flags | ((uint64_t)len << 32);
}

static void test_rx(void)
{
    uint8_t out[2048];
    uint32_t i;

    model_reset();
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    CHECK(ll.poll(&ll, out, sizeof(out)) == 0);

    for (i = 0; i < 64; i++)
        dev.rx_buf[0][i] = (uint8_t)(i + 1);
    rx_complete(0, 64, E610_RXD_STAT_DD | E610_RXD_STAT_EOP);
    CHECK(ll.poll(&ll, out, sizeof(out)) == 64);
    CHECK(memcmp(out, dev.rx_buf[0], 64) == 0);
    CHECK(dev.rx_ring[0].qw1 == (uint64_t)(uintptr_t)dev.rx_buf[0]);
    CHECK(dev.rx_ring[0].qw0 == (uint64_t)(uintptr_t)dev.rx_buf[0]);
    CHECK(*reg(E610_RDT0) == 0);
    CHECK(ll.poll(&ll, out, sizeof(out)) == 0);

    /* error summary: dropped, slot re-armed */
    rx_complete(1, 64, E610_RXD_STAT_DD | E610_RXD_STAT_EOP |
        E610_RXD_ERR_RXE);
    CHECK(ll.poll(&ll, out, sizeof(out)) == 0);
    CHECK(*reg(E610_RDT0) == 1);
    CHECK(dev.rx_ring[1].qw1 == (uint64_t)(uintptr_t)dev.rx_buf[1]);

    /* frame spanning descriptors: every fragment through EOP dropped */
    rx_complete(2, 2048, E610_RXD_STAT_DD);
    CHECK(ll.poll(&ll, out, sizeof(out)) == 0);
    CHECK(*reg(E610_RDT0) == 2);
    rx_complete(3, 2048, E610_RXD_STAT_DD);
    CHECK(ll.poll(&ll, out, sizeof(out)) == 0);
    rx_complete(4, 100, E610_RXD_STAT_DD | E610_RXD_STAT_EOP);
    CHECK(ll.poll(&ll, out, sizeof(out)) == 0);
    CHECK(*reg(E610_RDT0) == 4);

    /* clamps to the caller buffer and to the descriptor buffer */
    rx_complete(5, 1500, E610_RXD_STAT_DD | E610_RXD_STAT_EOP);
    CHECK(ll.poll(&ll, out, 100) == 100);
    rx_complete(6, 0xFFFF, E610_RXD_STAT_DD | E610_RXD_STAT_EOP);
    CHECK(ll.poll(&ll, out, sizeof(out)) == (int)INTEL_E610_BUF_SIZE);

    /* wrap */
    for (i = 7; i < INTEL_E610_RX_RING_SIZE; i++) {
        rx_complete(i, 60, E610_RXD_STAT_DD | E610_RXD_STAT_EOP);
        CHECK(ll.poll(&ll, out, sizeof(out)) == 60);
    }
    CHECK(dev.rx_idx == 0);
    rx_complete(0, 61, E610_RXD_STAT_DD | E610_RXD_STAT_EOP);
    CHECK(ll.poll(&ll, out, sizeof(out)) == 61);

    CHECK(ll.poll(NULL, out, sizeof(out)) == -1);
    CHECK(ll.poll(&ll, NULL, sizeof(out)) == -1);
}

static void test_tx(void)
{
    uint8_t frame[1600];
    uint64_t cmd;
    uint32_t i;

    model_reset();
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    for (i = 0; i < sizeof(frame); i++)
        frame[i] = (uint8_t)i;

    CHECK(ll.send(&ll, frame, 60) == 60);
    CHECK(*reg(E610_TDT0) == 1);
    CHECK(dev.tx_ring[0].addr == (uint64_t)(uintptr_t)dev.tx_buf[0]);
    CHECK(memcmp(dev.tx_buf[0], frame, 60) == 0);
    cmd = dev.tx_ring[0].cmd;
    CHECK((cmd & 0xFFFFU) == 60);
    CHECK((cmd >> E610_TXD_PAYLEN_SHIFT) == 60);
    CHECK((cmd & (0xFULL << 20)) == E610_TXD_DTYP_DATA);
    CHECK((cmd & (E610_TXD_CMD_EOP | E610_TXD_CMD_IFCS | E610_TXD_CMD_RS |
          E610_TXD_CMD_DEXT)) == (E610_TXD_CMD_EOP | E610_TXD_CMD_IFCS |
          E610_TXD_CMD_RS | E610_TXD_CMD_DEXT));

    /* ring holds size - 1 frames */
    for (i = 1; i < INTEL_E610_TX_RING_SIZE - 1U; i++)
        CHECK(ll.send(&ll, frame, 1514) == 1514);
    CHECK(ll.send(&ll, frame, 1514) == -WOLFIP_EAGAIN);
    dev.tx_ring[0].cmd |= E610_TXD_STAT_DD;
    CHECK(ll.send(&ll, frame, 1514) == 1514);
    CHECK(*reg(E610_TDT0) == 0);  /* wrapped */
    CHECK(ll.send(&ll, frame, 1514) == -WOLFIP_EAGAIN);

    CHECK(ll.send(&ll, frame, INTEL_E610_MIN_FRAME - 1U) == -1);
    CHECK(ll.send(&ll, frame, INTEL_E610_BUF_SIZE + 1U) == -1);
    CHECK(ll.send(NULL, frame, 60) == -1);
}

static int rings_zero(void)
{
    static const uint8_t zero[sizeof(dev.rx_ring)];
    static const uint8_t zero_tx[sizeof(dev.tx_ring)];

    return memcmp(dev.rx_ring, zero, sizeof(zero)) == 0 &&
           memcmp(dev.tx_ring, zero_tx, sizeof(zero_tx)) == 0;
}

static void test_stop(void)
{
    uint8_t frame[64];
    uint32_t resets;
    struct intel_e610_dev fresh;

    model_reset();
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    resets = m.resets;
    memset(frame, 0, sizeof(frame));
    CHECK(intel_e610_stop(&dev) == 0);
    CHECK(m.aci_ops[m.aci_count - 1] == E610_ACI_OP_DISABLE_RX);
    CHECK((*reg(E610_RXCTRL) & E610_RXCTRL_RXEN) == 0);
    CHECK((*reg(E610_RXDCTL0) & E610_XDCTL_ENABLE) == 0);
    CHECK((*reg(E610_TXDCTL0) & E610_XDCTL_ENABLE) == 0);
    CHECK(m.resets == resets + 1);
    CHECK((*reg(E610_CTRL_EXT) & E610_CTRL_EXT_DRV_LOAD) == 0);
    CHECK(!bus_master_on());
    CHECK(rings_zero());
    CHECK(ll.send(&ll, frame, 60) == -1);
    CHECK(ll.poll(&ll, frame, sizeof(frame)) == 0);
    /* second stop is harmless */
    CHECK(intel_e610_stop(&dev) == 0);
    CHECK(m.resets == resets + 1);
    CHECK(intel_e610_stop(NULL) == -1);
    memset(&fresh, 0, sizeof(fresh));
    CHECK(intel_e610_stop(&fresh) == 0);

    /* RX queue that never reports disabled: reported, and sticky */
    model_reset();
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    m.rxq_stuck = 1;
    CHECK(intel_e610_stop(&dev) == -1);
    CHECK(!bus_master_on() && !rings_zero());
    m.rxq_stuck = 0;
    CHECK(intel_e610_stop(&dev) == -1);

    /* reset that never completes */
    model_reset();
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    *reg(E610_EEC) = 0;
    CHECK(intel_e610_stop(&dev) == -1);
    CHECK(!bus_master_on());

    /* Bus Master that does not read back clear */
    model_reset();
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    m.bme_stuck = 1;
    CHECK(intel_e610_stop(&dev) == -1);
    CHECK(!rings_zero());
    m.bme_stuck = 0;
}

static void test_link_speed(void)
{
    model_reset();
    CHECK(intel_e610_init(&dev, &ops, &ll) == 0);
    *reg(E610_LINKS) = 0;
    CHECK(intel_e610_link_speed(&dev) == 0);
    *reg(E610_LINKS) = E610_LINKS_UP | (1UL << 28);
    CHECK(intel_e610_link_speed(&dev) == 100U);
    *reg(E610_LINKS) = E610_LINKS_UP | (2UL << 28);
    CHECK(intel_e610_link_speed(&dev) == 1000U);
    *reg(E610_LINKS) = E610_LINKS_UP | E610_LINKS_NON_STD | (3UL << 28);
    CHECK(intel_e610_link_speed(&dev) == 2500U);
    CHECK(intel_e610_link_speed(NULL) == 0);
}

/* wolfIP stubs for intel_e610_stack_init() */
static struct wolfIP_ll_dev stub_ll;
static int stub_stack;
static ip4 stub_ip;
static int stub_inits;

void wolfIP_init_static(struct wolfIP **s)
{
    stub_inits++;
    *s = (struct wolfIP *)&stub_stack;
}

struct wolfIP_ll_dev *wolfIP_getdev(struct wolfIP *s)
{
    (void)s;
    return &stub_ll;
}

void wolfIP_ipconfig_set(struct wolfIP *s, ip4 ip, ip4 mask, ip4 gw)
{
    (void)s;
    (void)mask;
    (void)gw;
    stub_ip = ip;
}

static void test_stack_init(void)
{
    struct wolfIP *s = NULL;

    model_reset();
    memset(&stub_ll, 0, sizeof(stub_ll));
    CHECK(intel_e610_stack_init(&s, &dev, &ops, 0x0A000464U, 0xFFFFFF00U,
          0x0A000401U, 5000) == 0);
    CHECK(s != NULL && stub_ip == 0x0A000464U);
    CHECK(stub_ll.priv == &dev && bus_master_on());

    model_reset();
    m.link_on_setup = 0;
    CHECK(intel_e610_stack_init(&s, &dev, &ops, 0x0A000464U, 0xFFFFFF00U,
          0x0A000401U, 50) == -2);
    CHECK(!bus_master_on());
    CHECK(m.now_us >= 50000U);
    CHECK(intel_e610_stop(&dev) == 0);

    /* a failed stop inside stack_init is reported, and stays sticky */
    model_reset();
    m.link_on_setup = 0;
    m.rxq_stuck = 1;
    CHECK(intel_e610_stack_init(&s, &dev, &ops, 0x0A000464U, 0xFFFFFF00U,
          0x0A000401U, 1) == -1);
    m.rxq_stuck = 0;
    CHECK(intel_e610_stop(&dev) == -1);

    /* timeout 0: no wait, the device stays up with the link pending */
    model_reset();
    m.link_on_setup = 0;
    CHECK(intel_e610_stack_init(&s, &dev, &ops, 0x0A000464U, 0xFFFFFF00U,
          0x0A000401U, 0) == 0);
    CHECK(bus_master_on() && intel_e610_link_speed(&dev) == 0);
    CHECK(intel_e610_stop(&dev) == 0);

    /* a second call on a running device is refused before the stack is
     * touched */
    model_reset();
    CHECK(intel_e610_stack_init(&s, &dev, &ops, 0x0A000464U, 0xFFFFFF00U,
          0x0A000401U, 0) == 0);
    stub_inits = 0;
    CHECK(intel_e610_stack_init(&s, &dev, &ops, 0x0A000465U, 0xFFFFFF00U,
          0x0A000401U, 0) == -1);
    CHECK(stub_inits == 0 && stub_ip == 0x0A000464U && bus_master_on());
    CHECK(intel_e610_stop(&dev) == 0);

    CHECK(intel_e610_stack_init(NULL, &dev, &ops, 0, 0, 0, 0) == -1);
}

int main(void)
{
    test_init_ok();
    test_init_link_already_up();
    test_init_rejects();
    test_init_fw_states();
    test_init_mapping();
    test_rx();
    test_tx();
    test_stop();
    test_link_speed();
    test_stack_init();
    printf("intel_e610: %d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
