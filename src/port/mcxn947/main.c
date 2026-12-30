/* main.c
 *
 * wolfIP demo for the FRDM-MCXN947 and FRDM-MCXN947T: DHCP, a TCP echo
 * server on port 7 and, with ENABLE_TLS=1, a TLS 1.3 echo server on port
 * 8443. The NXP MCUXpresso SDK sets up the clocks, pins and console.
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
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "fsl_common.h"
#include "fsl_clock.h"
#include "fsl_lpflexcomm.h"
#include "fsl_lpuart.h"
#include "fsl_port.h"
#include "fsl_reset.h"
#include "clock_config.h"

#include "config.h"
#include "wolfip.h"
#include "nxp_mcxn_enet.h"
#ifdef ENABLE_TLS
#include "../stm32h563/tls_server.h"
#endif

#ifndef BOARD_NAME
#define BOARD_NAME          "FRDM-MCXN947"
#endif

#define CONSOLE_BAUD        115200U
#define CONSOLE_CLK_HZ      12000000U
#define ELS_CMD_RND_REQ     24U

#define LINK_POLL_MS        1000U
#define ECHO_PORT           7
#define TLS_PORT            8443

static volatile uint64_t tick_ms;
static struct wolfIP *IPStack;
static int listen_fd = -1;
static int client_fd = -1;
static uint8_t echo_buf[LINK_MTU];
static uint32_t echo_len;
static uint32_t echo_off;
static int echo_closing;

void SysTick_Handler(void)
{
    tick_ms++;
}

#if NXP_MCXN_ENET_IRQ
void ETHERNET_IRQHandler(void)
{
    nxp_mcxn_enet_irq_handler();
}
#endif

static uint64_t get_tick_ms(void)
{
    uint64_t val;
    uint32_t primask = DisableGlobalIRQ();

    val = tick_ms;
    EnableGlobalIRQ(primask);
    return val;
}

static void pins_init(void)
{
    /* RMII and MDIO of the LAN8741: TX_CLK (50 MHz in), TX_EN, TXD0, TXD1,
     * RX_DV, RXD0, RXD1, MDC, MDIO */
    static const uint8_t enet_pins[] = { 4, 5, 6, 7, 13, 14, 15, 20, 21 };
    port_pin_config_t cfg;
    uint32_t i;

    CLOCK_EnableClock(kCLOCK_Port1);

    memset(&cfg, 0, sizeof(cfg));
    cfg.inputBuffer = kPORT_InputBufferEnable;
    cfg.mux = kPORT_MuxAlt9;
    for (i = 0; i < sizeof(enet_pins); i++)
        PORT_SetPinConfig(PORT1, enet_pins[i], &cfg);

    /* Console: FC4_P0 (RX) and FC4_P1 (TX), to the on-board probe */
    cfg.mux = kPORT_MuxAlt2;
    PORT_SetPinConfig(PORT1, 9U, &cfg);
    cfg.pullSelect = kPORT_PullUp;
    PORT_SetPinConfig(PORT1, 8U, &cfg);
}

static void console_init(void)
{
    lpuart_config_t cfg;

    CLOCK_SetClkDiv(kCLOCK_DivFlexcom4Clk, 1U);
    CLOCK_AttachClk(kFRO12M_to_FLEXCOMM4);
    (void)LP_FLEXCOMM_Init(4U, LP_FLEXCOMM_PERIPH_LPUART);
    LPUART_GetDefaultConfig(&cfg);
    cfg.baudRate_Bps = CONSOLE_BAUD;
    cfg.enableTx = true;
    (void)LPUART_Init(LPUART4, &cfg, CONSOLE_CLK_HZ);
    setvbuf(stdout, NULL, _IONBF, 0);
}

int _write(int fd, const char *buf, int len)
{
    (void)fd;
    (void)LPUART_WriteBlocking(LPUART4, (const uint8_t *)buf, (size_t)len);
    return len;
}

static void els_init(void)
{
    CLOCK_EnableClock(kCLOCK_Css);
    ELS->ELS_CTRL = S50_ELS_CTRL_ELS_EN(1);
    while ((ELS->ELS_STATUS & S50_ELS_STATUS_ELS_BUSY_MASK) != 0U) {
    }
}

/* One word from the ELS random generator. Returns 0, or -1 on an ELS
 * error. */
static int els_random_word(uint32_t *out)
{
    static volatile uint32_t word;

    ELS->ELS_DMA_RES0 = (uint32_t)(uintptr_t)&word;
    ELS->ELS_DMA_RES0_LEN = sizeof(word);
    ELS->ELS_CMDCFG0 = 0U;
    __DSB();
    ELS->ELS_CTRL = S50_ELS_CTRL_ELS_EN(1) | S50_ELS_CTRL_ELS_START(1) |
                    S50_ELS_CTRL_ELS_CMD(ELS_CMD_RND_REQ);
    while ((ELS->ELS_STATUS & S50_ELS_STATUS_ELS_BUSY_MASK) != 0U) {
    }
    __DSB();
    *out = word;
    return ((ELS->ELS_STATUS & S50_ELS_STATUS_ELS_ERR_MASK) != 0U) ? -1 : 0;
}

uint32_t wolfIP_getrandom(void)
{
    uint32_t val = 0U;

    if (els_random_word(&val) != 0) {
        printf("ELS random generator failed\r\n");
        for (;;) {
        }
    }
    return val;
}

#ifdef ENABLE_TLS
int mcxn_seed(unsigned char *output, unsigned int sz)
{
    uint32_t word;
    unsigned int n;

    while (sz > 0U) {
        if (els_random_word(&word) != 0)
            return -1;
        n = (sz < sizeof(word)) ? sz : (unsigned int)sizeof(word);
        memcpy(output, &word, n);
        output += n;
        sz -= n;
    }
    return 0;
}

static void tls_debug(const char *msg)
{
    /* The messages end in a bare newline */
    printf("%.*s\r\n", (int)strcspn(msg, "\r\n"), msg);
}
#endif

static void echo_cb(int fd, uint16_t event, void *arg);

static void echo_accept(struct wolfIP *s)
{
    int fd = wolfIP_sock_accept(s, listen_fd, NULL, NULL);

    if (fd >= 0) {
        client_fd = fd;
        wolfIP_register_callback(s, client_fd, echo_cb, s);
    }
}

/* With a full transmit buffer the FIN does not fit: the next writable event
 * tries again. A client that connected meanwhile is accepted here. */
static void echo_close(struct wolfIP *s)
{
    echo_closing = (wolfIP_sock_close(s, client_fd) == -WOLFIP_EAGAIN);
    if (!echo_closing) {
        client_fd = -1;
        echo_len = 0U;
        echo_off = 0U;
        echo_accept(s);
    }
}

/* Send back what was received before reading more, so a full transmit buffer
 * drops nothing */
static void echo_run(struct wolfIP *s)
{
    int ret;

    for (;;) {
        if (echo_off == echo_len) {
            ret = wolfIP_sock_recv(s, client_fd, echo_buf, sizeof(echo_buf),
                                   0);
            if (ret == -WOLFIP_EAGAIN)
                return;
            if (ret <= 0) {
                echo_close(s);
                return;
            }
            echo_len = (uint32_t)ret;
            echo_off = 0U;
        }
        ret = wolfIP_sock_send(s, client_fd, echo_buf + echo_off,
                               echo_len - echo_off, 0);
        if (ret == -WOLFIP_EAGAIN)
            return;
        if (ret <= 0) {
            echo_close(s);
            return;
        }
        echo_off += (uint32_t)ret;
    }
}

static void echo_cb(int fd, uint16_t event, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;

    if (fd == listen_fd) {
        if ((event & CB_EVENT_READABLE) != 0U && client_fd < 0)
            echo_accept(s);
    }
    else if (fd == client_fd) {
        /* The last data can come with the close: echo_run() sends it back
         * and closes when there is no more */
        if (!echo_closing &&
                (event & (CB_EVENT_READABLE | CB_EVENT_WRITABLE)) != 0U)
            echo_run(s);
        else
            echo_close(s);
    }
}

static int echo_init(struct wolfIP *s)
{
    struct wolfIP_sockaddr_in addr;

    listen_fd = wolfIP_sock_socket(s, AF_INET, IPSTACK_SOCK_STREAM, 0);
    if (listen_fd < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(ECHO_PORT);
    if (wolfIP_sock_bind(s, listen_fd, (struct wolfIP_sockaddr *)&addr,
                         sizeof(addr)) < 0 ||
            wolfIP_sock_listen(s, listen_fd, 1) < 0) {
        (void)wolfIP_sock_close(s, listen_fd);
        listen_fd = -1;
        return -1;
    }
    wolfIP_register_callback(s, listen_fd, echo_cb, s);
    return 0;
}

static void print_ip(const char *msg)
{
    ip4 ip = 0;
    ip4 nm = 0;
    ip4 gw = 0;

    wolfIP_ipconfig_get(IPStack, &ip, &nm, &gw);
    printf("%s%u.%u.%u.%u\r\n", msg, (unsigned)((ip >> 24) & 0xFFU),
           (unsigned)((ip >> 16) & 0xFFU), (unsigned)((ip >> 8) & 0xFFU),
           (unsigned)(ip & 0xFFU));
}

static void static_ip(void)
{
    wolfIP_ipconfig_set(IPStack, atoip4(WOLFIP_IP), atoip4(WOLFIP_NETMASK),
                        atoip4(WOLFIP_GW));
    print_ip("Static IP: ");
}

static int link_start(void)
{
    int ret = nxp_mcxn_enet_init(wolfIP_getdev(IPStack), NULL);

    if (ret == 0) {
        printf("PHY %d ID %04x:%04x, link up, SCSR %04x\r\n",
               nxp_mcxn_enet_phy_addr(), nxp_mcxn_enet_phy_read(2),
               nxp_mcxn_enet_phy_read(3), nxp_mcxn_enet_phy_read(31));
    }
    else {
        printf("Ethernet init failed (%d)\r\n", ret);
    }
    return ret;
}

int main(void)
{
    uint64_t now;
    uint64_t link_ms;
    uint32_t link = 1U;
    uint32_t up;
#ifdef DHCP
    int configured = 0;
#endif

    BOARD_InitBootClocks();
    pins_init();
    console_init();
    els_init();
    (void)SysTick_Config(SystemCoreClock / 1000U);

    printf("\r\n=== wolfIP " BOARD_NAME " ===\r\n");

    wolfIP_init_static(&IPStack);
    while (link_start() != 0) {
    }

    now = get_tick_ms();
    (void)wolfIP_poll(IPStack, now);
#ifdef DHCP
    printf("Starting DHCP\r\n");
    (void)dhcp_client_init(IPStack);
#else
    static_ip();
#endif

    if (echo_init(IPStack) != 0)
        printf("Echo server failed\r\n");
#ifdef ENABLE_TLS
    if (tls_server_init(IPStack, TLS_PORT, tls_debug) != 0)
        printf("TLS server failed\r\n");
#endif

    link_ms = now;
    for (;;) {
        now = get_tick_ms();
        (void)wolfIP_poll(IPStack, now);
#ifdef DHCP
        if (!configured) {
            if (dhcp_bound(IPStack)) {
                print_ip("DHCP bound: ");
                configured = 1;
            }
            else if (!dhcp_client_is_running(IPStack)) {
                printf("DHCP failed\r\n");
                static_ip();
                configured = 1;
            }
        }
#endif
        if ((now - link_ms) >= LINK_POLL_MS) {
            link_ms = now;
            up = nxp_mcxn_enet_link_up();
            if (up != link) {
                link = up;
                printf("Link %s\r\n", (link != 0U) ? "up" : "down");
            }
        }
    }
}
