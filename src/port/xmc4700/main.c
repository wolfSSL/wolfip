/* main.c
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
#include <string.h>
#include "config.h"
#include "wolfip.h"
#include "wolfHAL_board.h"
#include "wolfhal_eth.h"

#define RX_BUF_SIZE        1024
#define DHCP_TIMEOUT_MS    10000
#define LINK_POLL_MS       500
#define LED_BLINK_MS       500
#define ECHO_LINGER_MS     5000

/* DWT cycle counter, used only to stir the PRNG below */
#define DEMCR         (*(volatile uint32_t *)0xE000EDFCu)
#define DEMCR_TRCENA  (1u << 24)
#define DWT_CTRL      (*(volatile uint32_t *)0xE0001000u)
#define DWT_CYCCNT    (*(volatile uint32_t *)0xE0001004u)
#define SYST_CVR      (*(volatile uint32_t *)0xE000E018u)

static struct wolfIP *IPStack;
static struct wolfhal_eth_ctx eth_ctx;
static int listen_fd = -1;
static int client_fd = -1;
static uint8_t rx_buf[RX_BUF_SIZE];
static uint32_t rx_off;
static uint32_t rx_len;
static uint64_t fin_ms;
static uint32_t prng_state;
static uint8_t eth_ready;
static ip4 shown_ip;
#ifdef DHCP
static uint64_t dhcp_start;
#endif

static void uart_puts(const char *s)
{
    (void)whal_Uart_Send(WHAL_INTERNAL_DEV, s, strlen(s));
}

static void uart_putc(char c)
{
    (void)whal_Uart_Send(WHAL_INTERNAL_DEV, &c, 1);
}

static void uart_puthex8(uint8_t val)
{
    static const char hex[] = "0123456789ABCDEF";

    uart_putc(hex[(val >> 4) & 0xF]);
    uart_putc(hex[val & 0xF]);
}

static void uart_putdec(uint32_t val)
{
    char buf[12];
    int i = 0;

    if (val == 0) {
        uart_putc('0');
        return;
    }
    while (val > 0 && i < 11) {
        buf[i++] = (char)('0' + (val % 10));
        val /= 10;
    }
    while (i > 0)
        uart_putc(buf[--i]);
}

static void uart_putip4(ip4 ip)
{
    uart_putdec((ip >> 24) & 0xFF);
    uart_putc('.');
    uart_putdec((ip >> 16) & 0xFF);
    uart_putc('.');
    uart_putdec((ip >> 8) & 0xFF);
    uart_putc('.');
    uart_putdec(ip & 0xFF);
}

/* The XMC4700 has no TRNG. This xorshift32 generator, stirred with the
 * cycle counter and SysTick phase on every call, only serves the stack's
 * non-cryptographic needs (ephemeral ports, TCP ISN, DHCP xid). It is not
 * suitable for key material. */
static uint32_t prng_next(void)
{
    uint32_t x = prng_state ^ DWT_CYCCNT ^ (SYST_CVR << 16);

    if (x == 0)
        x = 0x6D2B79F5u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    prng_state = x;
    return x;
}

static void prng_seed(const uint8_t *mac)
{
    DEMCR |= DEMCR_TRCENA;
    DWT_CYCCNT = 0;
    DWT_CTRL |= 1u;
    prng_state = ((uint32_t)mac[2] << 24) | ((uint32_t)mac[3] << 16) |
                 ((uint32_t)mac[4] << 8) | mac[5];
    prng_state ^= SYST_CVR;
}

int custom_rand_gen_block(unsigned char *output, unsigned int sz)
{
    uint32_t word;

    while (sz > 0u) {
        word = prng_next();
        *output++ = (unsigned char)word;
        sz--;
    }
    return 0;
}

uint32_t wolfIP_getrandom(void)
{
    return prng_next();
}

/* While the transmit buffer has no room for the FIN, the socket is kept and
 * echo_pump() tries again, until ECHO_LINGER_MS pass. */
static void echo_close(struct wolfIP *s)
{
    uint64_t now = board_get_tick();
    int ret = wolfIP_sock_close(s, client_fd);

    if (fin_ms == 0)
        fin_ms = now;
    if (ret == -WOLFIP_EAGAIN && (now - fin_ms) <= ECHO_LINGER_MS)
        return;
    if (ret < 0)
        (void)wolfIP_sock_abort(s, client_fd);
    client_fd = -1;
    rx_off = 0;
    rx_len = 0;
    fin_ms = 0;
}

/* Echo with back-pressure: no more data is read until the last block has
 * been sent. The main loop calls this too, to resume once transmit space is
 * free again. After a peer FIN the data already received is still echoed,
 * until ECHO_LINGER_MS pass without progress. */
static void echo_pump(struct wolfIP *s)
{
    int ret;

    while (client_fd >= 0) {
        if (rx_off < rx_len) {
            ret = wolfIP_sock_sendto(s, client_fd, rx_buf + rx_off,
                                     (uint32_t)(rx_len - rx_off), 0, NULL, 0);
            if (ret <= 0)
                break;
            rx_off += (uint32_t)ret;
            if (fin_ms != 0)
                fin_ms = board_get_tick();
        }
        else {
            ret = wolfIP_sock_recvfrom(s, client_fd, rx_buf, sizeof(rx_buf), 0,
                                       NULL, NULL);
            if (ret > 0) {
                rx_len = (uint32_t)ret;
                rx_off = 0;
            }
            else {
                if (ret == 0 || fin_ms != 0)
                    echo_close(s);
                break;
            }
        }
    }
    if (client_fd >= 0 && fin_ms != 0 &&
            (board_get_tick() - fin_ms) > ECHO_LINGER_MS)
        echo_close(s);
}

static void echo_cb(int fd, uint16_t event, void *arg);

/* The main loop calls this too: a connection queued while a client is being
 * served raises no new event once that client is gone. */
static void echo_accept(struct wolfIP *s)
{
    int ret;

    if (listen_fd < 0 || client_fd >= 0)
        return;
    ret = wolfIP_sock_accept(s, listen_fd, NULL, NULL);
    if (ret < 0)
        return;
    client_fd = ret;
    wolfIP_register_callback(s, client_fd, echo_cb, s);
}

static void echo_cb(int fd, uint16_t event, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;

    if (fd == listen_fd) {
        if (event & CB_EVENT_READABLE)
            echo_accept(s);
        return;
    }
    if (fd != client_fd)
        return;

    if ((event & CB_EVENT_CLOSED) && fin_ms == 0)
        fin_ms = board_get_tick();
    echo_pump(s);
}

static void print_ipconfig(void)
{
    ip4 ip = 0, nm = 0, gw = 0;

    wolfIP_ipconfig_get(IPStack, &ip, &nm, &gw);
    uart_puts("  IP: ");
    uart_putip4(ip);
    uart_puts("\n  Mask: ");
    uart_putip4(nm);
    uart_puts("\n  GW: ");
    uart_putip4(gw);
    uart_puts("\n");
}

static void set_static_ip(void)
{
    wolfIP_ipconfig_set(IPStack, atoip4(WOLFIP_IP), atoip4(WOLFIP_NETMASK),
                        atoip4(WOLFIP_GW));
}

/* Bind the bridge to the stack and get an address. wolfhal_eth_init() only
 * binds once the link is up, so without a cable this is retried on link-up. */
static int net_start(void)
{
    struct wolfIP_ll_dev *ll = wolfIP_getdev(IPStack);
    int ret;
    int i;

    ret = wolfhal_eth_init(ll, &eth_ctx);
    if (ret < 0)
        return ret;
    eth_ready = 1;

    uart_puts("  MAC: ");
    for (i = 0; i < 6; i++) {
        if (i > 0)
            uart_putc(':');
        uart_puthex8(ll->mac[i]);
    }
    uart_puts("\n");

#ifdef DHCP
    uart_puts("Starting DHCP client...\n");
    dhcp_start = board_get_tick();
    (void)dhcp_client_init(IPStack);
#else
    set_static_ip();
#endif
    return 0;
}

/* Fall back to the static address when DHCP yields none, and report every
 * address change: the client keeps running, so a late lease still wins. */
static void ip_poll(uint64_t now)
{
    ip4 ip = 0;

    if (!eth_ready)
        return;
    wolfIP_ipconfig_get(IPStack, &ip, NULL, NULL);
#ifdef DHCP
    if (ip == 0 && (!dhcp_client_is_running(IPStack) ||
                    (now - dhcp_start) >= DHCP_TIMEOUT_MS)) {
        uart_puts("  No DHCP lease, using static IP\n");
        set_static_ip();
        wolfIP_ipconfig_get(IPStack, &ip, NULL, NULL);
    }
#else
    (void)now;
#endif
    if (ip != shown_ip) {
        shown_ip = ip;
        print_ipconfig();
    }
}

static void net_error(int ret)
{
    uart_puts("  ERROR: wolfhal_eth_init failed (-");
    uart_putdec((uint32_t)(-ret));
    uart_puts(")\n");
}

/* The MAC speed/duplex must follow the PHY when the cable is moved to a
 * different link partner, so restart the MAC on every link-up edge. */
static void link_poll(uint8_t *was_up)
{
    uint8_t up = 0, speed = 0, duplex = 0;
    int ret;

    if (whal_EthPhy_GetLinkState(&g_whalEthPhy, &up, &speed, &duplex)
            != WHAL_SUCCESS)
        return;
    if (up == *was_up)
        return;
    *was_up = up;
    if (up && !eth_ready) {
        uart_puts("Link up\n");
        ret = net_start();
        if (ret < 0)
            net_error(ret);
    }
    else if (up) {
        (void)whal_Eth_Stop(&g_whalEth);
        if (whal_Eth_Start(&g_whalEth, speed, duplex) != WHAL_SUCCESS) {
            uart_puts("Link up, MAC start failed\n");
            return;
        }
        uart_puts("Link up: ");
        uart_putdec(speed);
        uart_puts(duplex == WHAL_ETH_DUPLEX_FULL ? " Mb/s full\n" :
                  " Mb/s half\n");
#ifdef DHCP
        /* The client stops after its retries. Try again on the new link;
         * this does nothing if it is running or has a lease. */
        (void)dhcp_client_init(IPStack);
#endif
    }
    else {
        uart_puts("Link down\n");
    }
}

int main(void)
{
    struct wolfIP_sockaddr_in addr;
    uint64_t now;
    uint64_t last_link = 0;
    uint64_t last_led = 0;
    uint8_t link_up = 0;
    int led = 0;
    int ret;
    int i;

    if (board_init() != WHAL_SUCCESS) {
        /* The console may not be up; fast-blink the LED */
        while (1) {
            board_led_set(led ^= 1);
            for (i = 0; i < 2000000; i++)
                __asm volatile ("nop");
        }
    }

    uart_puts("\n\n=== wolfIP XMC4700 Relax Kit (wolfHAL) ===\n");

    prng_seed(g_whalEth.macAddr);

    uart_puts("Initializing wolfIP stack...\n");
    wolfIP_init_static(&IPStack);

    uart_puts("Initializing Ethernet (waiting for link)...\n");
    eth_ctx.eth = &g_whalEth;
    eth_ctx.phy = &g_whalEthPhy;
    ret = net_start();
    if (ret == 0)
        link_up = 1;
    else if (ret == -4)
        uart_puts("  No link, waiting for a cable\n");
    else
        net_error(ret);

    listen_fd = wolfIP_sock_socket(IPStack, AF_INET, IPSTACK_SOCK_STREAM, 0);
    if (listen_fd < 0) {
        uart_puts("ERROR: socket failed\n");
    }
    else {
        wolfIP_register_callback(IPStack, listen_fd, echo_cb, IPStack);
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = ee16(ECHO_PORT);
        addr.sin_addr.s_addr = 0;
        if (wolfIP_sock_bind(IPStack, listen_fd,
                (struct wolfIP_sockaddr *)&addr, sizeof(addr)) < 0 ||
            wolfIP_sock_listen(IPStack, listen_fd, 1) < 0) {
            uart_puts("ERROR: bind/listen failed\n");
        }
        else {
            uart_puts("TCP echo server listening on port 7\n");
        }
    }
    uart_puts("Ready\n");

    while (1) {
        now = board_get_tick();
        (void)wolfIP_poll(IPStack, now);
        ip_poll(now);
        echo_accept(IPStack);
        echo_pump(IPStack);
        if (now - last_link >= LINK_POLL_MS) {
            last_link = now;
            link_poll(&link_up);
        }
        if (now - last_led >= LED_BLINK_MS) {
            last_led = now;
            board_led_set(led ^= 1);
        }
    }
    return 0;
}
