/* main.c - wolfIP demo for the WIZnet W5100S-EVB-Pico (RP2040)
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
 * DHCP (static fallback), then a TCP and UDP echo server on port 7, or
 * with SPEED_TEST TCP throughput servers: discard on port 9 (receive) and
 * chargen on port 19 (transmit).
 *
 * Console keys: 'b' reboot into the USB BOOTSEL loader, 'r' reset,
 * 's' driver statistics. With NET_CONSOLE the same one-letter commands
 * are accepted as UDP datagrams on port 9999 and the status line is
 * broadcast there every two seconds; that port is unauthenticated and
 * meant for bring-up without a UART. Such a build also drops into the USB
 * loader when the Ethernet controller or DHCP fails, or (boot guard in
 * startup.c) after a crash or hang, so a bad image cannot leave a
 * console-less board unreachable.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "board.h"
#include "config.h"
#include "wolfip.h"
#include "rp2040.h"
#include "wolfHAL_board.h"
#include "wolfhal_eth.h"
#ifdef WOLFBOOT_APP
#include "target.h"
#include "wolfboot/wolfboot.h"
#endif
#ifdef ENABLE_TFTP
#include "tftp_update.h"
#endif
#ifdef ENABLE_TLS
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include "tls_echo.h"
#endif
#ifdef WOLFCRYPT_BENCH
#include <wolfcrypt/benchmark/benchmark.h>
#endif

#define ECHO_PORT           7U
#define DISCARD_PORT        9U
#define CHARGEN_PORT        19U
#define DHCP_TIMEOUT_MS     30000U
#define DHCP_REINIT_MS      10000U
#define ECHO_LINGER_MS      5000U
#define IO_BUF_SIZE         LINK_MTU
#define NETCON_PORT         9999U
#define NETCON_ANNOUNCE_MS  2000U
#define UPDATE_RESET_DELAY_MS 250U
#define STATUS_LEN          176
/* Console text wolfBoot leaves in the SRAM4 scratch bank when built with
 * RP2040_RAM_LOG=1: magic, length, text. */
#define BOOT_LOG_BASE       0x20040000UL
#define BOOT_LOG_MAGIC      0x474C4257UL
#define BOOT_LOG_MAX        (0x1000UL - 8UL)
#define NETCON_CHUNK        1024U

static struct wolfIP *IPStack;
static uint8_t io_buf[IO_BUF_SIZE];
static int udp_fd = -1;
#ifdef ENABLE_TFTP
static ip4 local_ip;
#endif
static uint32_t spi_hz;
#ifdef NET_CONSOLE
static int netcon_fd = -1;
static uint64_t netcon_last_ms;
#endif

#ifdef SPEED_TEST
struct speed_srv {
    uint64_t start_ms;
    uint32_t bytes;
    int listen_fd;
    int client_fd;
    int chargen;
};
static struct speed_srv speed_rx = { 0, 0, -1, -1, 0 };
static struct speed_srv speed_tx = { 0, 0, -1, -1, 1 };
#else
static int listen_fd = -1;
static int client_fd = -1;
static uint8_t echo_buf[IO_BUF_SIZE];
static int echo_len;
static int echo_off;
static uint64_t echo_fin_ms;
#endif

/* TCP sequence numbers, ports and DHCP transaction IDs. The API has no
 * error return: if the ring oscillator stays stuck, the timer is mixed in
 * so the values still differ between calls. */
uint32_t wolfIP_getrandom(void)
{
    uint32_t v = 0;
    int i;

    for (i = 0; i < 4; i++) {
        if (rp2040_rosc_random32(&v) == 0)
            return v;
    }
    return v ^ (uint32_t)rp2040_time_us();
}

#ifdef ENABLE_TLS
/* Seed for the wolfCrypt Hash-DRBG: each byte folds 32 ring oscillator
 * samples, since single samples are biased. */
int rp2040_rand_seed(unsigned char *output, unsigned int sz)
{
    uint32_t v;
    unsigned int i;

    for (i = 0; i < sz; i++) {
        if (rp2040_rosc_random32(&v) != 0)
            return -1;
        output[i] = (unsigned char)(v ^ (v >> 8) ^ (v >> 16) ^ (v >> 24));
    }
    return 0;
}
#endif

#ifdef WOLFCRYPT_BENCH
/* The benchmark runs for minutes without returning to the main loop. */
double current_time(int reset)
{
    (void)reset;
#ifdef NET_CONSOLE
    rp2040_watchdog_feed();
#endif
    return (double)rp2040_time_us() / 1000000.0;
}
#endif

static void print_ip(const char *label, ip4 ip)
{
    printf("%s%u.%u.%u.%u\n", label,
        (unsigned)((ip >> 24) & 0xFFU), (unsigned)((ip >> 16) & 0xFFU),
        (unsigned)((ip >> 8) & 0xFFU), (unsigned)(ip & 0xFFU));
}

/* snprintf returns the untruncated length; clamp it to what is in the buffer */
static int status_len(int n, size_t len)
{
    if (n < 0 || len == 0)
        return 0;
    if ((size_t)n >= len)
        return (int)len - 1;
    return n;
}

static int format_status(char *out, size_t len)
{
    whal_W5100s_Eth_Stats st = {0};
    uint8_t phy = 0;

    (void)whal_W5100s_Eth_Ext_GetStats(BOARD_ETH_DEV, &st);
    (void)whal_W5100s_Eth_Ext_GetPhyStatus(BOARD_ETH_DEV, &phy);
#ifdef ENABLE_TFTP
    if (tftp_update_status() != TFTP_UPDATE_IDLE) {
        return status_len(snprintf(out, len, "fw v%lu, tftp status %d, %lu bytes\n",
            (unsigned long)wolfBoot_current_firmware_version(),
            tftp_update_status(), (unsigned long)tftp_update_bytes()), len);
    }
#endif
    return status_len(snprintf(out, len,
#ifdef WOLFBOOT_APP
        "fw v%lu, "
#endif
        "spi %lu Hz link %s %sM %s, "
        "rx %lu (resync %lu), tx %lu (busy %lu), "
        "up %lu s\n",
#ifdef WOLFBOOT_APP
        (unsigned long)wolfBoot_current_firmware_version(),
#endif
        (unsigned long)spi_hz,
        (phy & WHAL_W5100S_ETH_PHYSR_LINK) ? "up" : "down",
        (phy & WHAL_W5100S_ETH_PHYSR_SPD10) ? "10" : "100",
        (phy & WHAL_W5100S_ETH_PHYSR_HALF) ? "half" : "full",
        (unsigned long)st.rxFrames, (unsigned long)st.rxResync,
        (unsigned long)st.txFrames, (unsigned long)st.txBusy,
        (unsigned long)(rp2040_time_ms() / 1000ULL)), len);
}

static void print_stats(void)
{
    char line[STATUS_LEN];

    (void)format_status(line, sizeof(line));
    printf("%s", line);
}

static void command(int c)
{
    if (c == 'b') {
        printf("Rebooting to USB BOOTSEL\n");
        rp2040_delay_ms(20);
        rp2040_reset_to_usb_boot();
    }
    else if (c == 'r') {
        printf("Reset\n");
        rp2040_delay_ms(20);
        rp2040_system_reset();
    }
    else if (c == 's') {
        print_stats();
    }
#ifdef WOLFCRYPT_BENCH
    else if (c == 'c') {
        printf("wolfCrypt benchmark, clk_sys %u MHz\n",
            (unsigned)BOARD_SYS_MHZ);
        (void)benchmark_test(NULL);
        printf("benchmark done\n");
    }
#endif
#ifdef ENABLE_TFTP
    else if (c == 't') {
        printf("TFTP: get %s from %s: %s\n", TFTP_FILENAME, TFTP_SERVER_IP,
            (tftp_update_start(IPStack, local_ip, atoip4(TFTP_SERVER_IP),
                TFTP_FILENAME) == 0) ? "started" : "FAILED");
    }
#endif
#ifdef WOLFBOOT_APP
    else if (c == 'u') {
        printf("Update requested\n");
        wolfBoot_update_trigger();
        rp2040_delay_ms(20);
        rp2040_system_reset();
    }
#endif
}

#ifdef SPEED_TEST
/* RX: dd if=/dev/zero bs=1460 count=7000 | nc -q1 <ip> 9
 * TX: nc <ip> 19 </dev/null | pv -r >/dev/null */
static void speed_done(struct speed_srv *srv)
{
    uint32_t elapsed = (uint32_t)(rp2040_time_ms() - srv->start_ms);

    if (elapsed == 0U)
        elapsed = 1;
    printf("Speed %s: %lu bytes in %lu ms (%lu B/s)\n",
        srv->chargen ? "TX" : "RX", (unsigned long)srv->bytes,
        (unsigned long)elapsed,
        (unsigned long)((uint64_t)srv->bytes * 1000U / elapsed));
    /* close fails (EAGAIN) when the FIN cannot be queued: reset instead,
     * so the descriptor is never lost. */
    if (wolfIP_sock_close(IPStack, srv->client_fd) < 0)
        (void)wolfIP_sock_abort(IPStack, srv->client_fd);
    srv->client_fd = -1;
}

/* Socket events are edge-triggered: drain and fill until no progress. */
static void speed_pump(struct speed_srv *srv)
{
    int ret;

    if (srv->client_fd < 0)
        return;
    do {
        ret = wolfIP_sock_recvfrom(IPStack, srv->client_fd, io_buf,
            sizeof(io_buf), 0, NULL, NULL);
        if (ret > 0 && !srv->chargen)
            srv->bytes += (uint32_t)ret;
    } while (ret > 0);
    if (ret == 0) {
        speed_done(srv);
        return;
    }
    if (srv->chargen) {
        do {
            ret = wolfIP_sock_send(IPStack, srv->client_fd, io_buf,
                sizeof(io_buf), 0);
            if (ret > 0)
                srv->bytes += (uint32_t)ret;
        } while (ret > 0);
    }
}

static void speed_cb(int fd, uint16_t event, void *arg);

/* Also called from the main loop: a connection queued while the slot was
 * busy raises no new event once the slot frees up. */
static void speed_accept(struct speed_srv *srv)
{
    int ret;

    if (srv->listen_fd < 0 || srv->client_fd >= 0)
        return;
    ret = wolfIP_sock_accept(IPStack, srv->listen_fd, NULL, NULL);
    if (ret < 0)
        return;
    srv->client_fd = ret;
    wolfIP_register_callback(IPStack, srv->client_fd, speed_cb, srv);
    srv->bytes = 0;
    srv->start_ms = rp2040_time_ms();
}

static void speed_cb(int fd, uint16_t event, void *arg)
{
    struct speed_srv *srv = (struct speed_srv *)arg;

    if (fd == srv->listen_fd) {
        if ((event & CB_EVENT_READABLE) != 0)
            speed_accept(srv);
        return;
    }
    if (fd != srv->client_fd)
        return;
    speed_pump(srv);
    if (srv->client_fd >= 0 && (event & CB_EVENT_CLOSED) != 0)
        speed_done(srv);
}
#else
static void echo_close(struct wolfIP *s)
{
    printf("Echo: client disconnected\n");
    if (wolfIP_sock_close(s, client_fd) < 0)
        (void)wolfIP_sock_abort(s, client_fd);
    client_fd = -1;
    echo_len = 0;
    echo_off = 0;
    echo_fin_ms = 0;
}

/* Socket events are edge-triggered, so move data until neither direction
 * makes progress; the main loop calls this too, to resume once the peer
 * has acknowledged data and transmit space is free again.
 *
 * CB_EVENT_CLOSED for a peer FIN is a half-close: what was received before
 * it is still echoed, bounded by ECHO_LINGER_MS in case the peer is gone. */
static void echo_pump(struct wolfIP *s)
{
    int ret;

    while (client_fd >= 0) {
        if (echo_off < echo_len) {
            ret = wolfIP_sock_send(s, client_fd, echo_buf + echo_off,
                (size_t)(echo_len - echo_off), 0);
            if (ret <= 0)
                break;
            echo_off += ret;
        }
        else {
            ret = wolfIP_sock_recvfrom(s, client_fd, echo_buf,
                sizeof(echo_buf), 0, NULL, NULL);
            if (ret > 0) {
                echo_len = ret;
                echo_off = 0;
            }
            else {
                if (ret == 0 || echo_fin_ms != 0)
                    echo_close(s);
                break;
            }
        }
    }
    if (client_fd >= 0 && echo_fin_ms != 0 &&
            (rp2040_time_ms() - echo_fin_ms) > ECHO_LINGER_MS)
        echo_close(s);
}

static void echo_cb(int fd, uint16_t event, void *arg);

/* Also called from the main loop: a connection queued while the slot was
 * busy raises no new event once the slot frees up. */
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
    printf("Echo: client connected\n");
}

static void echo_cb(int fd, uint16_t event, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;

    if (fd == listen_fd) {
        if ((event & CB_EVENT_READABLE) != 0)
            echo_accept(s);
        return;
    }
    if (fd != client_fd)
        return;

    if ((event & CB_EVENT_CLOSED) != 0 && echo_fin_ms == 0)
        echo_fin_ms = rp2040_time_ms();
    echo_pump(s);
}
#endif /* SPEED_TEST */

static int tcp_listen(uint16_t port, tsocket_cb cb, void *arg)
{
    struct wolfIP_sockaddr_in addr;
    int fd;

    fd = wolfIP_sock_socket(IPStack, AF_INET, IPSTACK_SOCK_STREAM, 0);
    if (fd < 0)
        return fd;
    wolfIP_register_callback(IPStack, fd, cb, arg);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(port);
    if (wolfIP_sock_bind(IPStack, fd, (struct wolfIP_sockaddr *)&addr,
            sizeof(addr)) != 0 || wolfIP_sock_listen(IPStack, fd, 1) != 0) {
        (void)wolfIP_sock_close(IPStack, fd);
        return -1;
    }
    return fd;
}

/* (Re)open *fd as a UDP socket bound to ip:port. */
static void udp_bind(int *fd, uint16_t port, ip4 ip)
{
    struct wolfIP_sockaddr_in addr;

    if (*fd >= 0)
        (void)wolfIP_sock_close(IPStack, *fd);
    *fd = wolfIP_sock_socket(IPStack, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    if (*fd < 0)
        return;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(port);
    addr.sin_addr.s_addr = ee32(ip);
    if (wolfIP_sock_bind(IPStack, *fd, (struct wolfIP_sockaddr *)&addr,
            sizeof(addr)) != 0) {
        (void)wolfIP_sock_close(IPStack, *fd);
        *fd = -1;
    }
}

static void services_start(ip4 ip)
{
#ifdef ENABLE_TFTP
    local_ip = ip;
#endif

#ifdef SPEED_TEST
    speed_rx.listen_fd = tcp_listen(DISCARD_PORT, speed_cb, &speed_rx);
    speed_tx.listen_fd = tcp_listen(CHARGEN_PORT, speed_cb, &speed_tx);
    printf("TCP discard on port %u, chargen on port %u: %s\n", DISCARD_PORT,
        CHARGEN_PORT, (speed_rx.listen_fd >= 0 && speed_tx.listen_fd >= 0) ?
        "ready" : "FAILED");
#else
    listen_fd = tcp_listen(ECHO_PORT, echo_cb, IPStack);
    printf("TCP echo on port %u: %s\n", ECHO_PORT,
        (listen_fd >= 0) ? "ready" : "FAILED");
#endif

    /* A UDP socket bound to 0.0.0.0 only matches while DHCP is running,
     * so bind the configured address. */
    udp_bind(&udp_fd, ECHO_PORT, ip);
    printf("UDP echo on port %u: %s\n", ECHO_PORT,
        (udp_fd >= 0) ? "ready" : "FAILED");
#ifdef ENABLE_TLS
    (void)wolfSSL_Init();
    printf("TLS 1.3 echo on port %u: %s\n", TLS_PORT,
        (tls_echo_init(IPStack, TLS_PORT) == 0) ? "ready" : "FAILED");
#endif
}

static void udp_echo_poll(void)
{
    struct wolfIP_sockaddr_in from;
    socklen_t from_len = sizeof(from);
    int ret;

    if (udp_fd < 0)
        return;
    ret = wolfIP_sock_recvfrom(IPStack, udp_fd, io_buf, sizeof(io_buf), 0,
        (struct wolfIP_sockaddr *)&from, &from_len);
    if (ret > 0) {
        (void)wolfIP_sock_sendto(IPStack, udp_fd, io_buf, (size_t)ret, 0,
            (struct wolfIP_sockaddr *)&from, from_len);
    }
}

#ifdef WOLFBOOT_APP
/* Reaching a configured network is this image's proof of life: mark it
 * good so wolfBoot does not roll back to the previous one on next boot. */
static void confirm_image(void)
{
    uint8_t st = IMG_STATE_SUCCESS;

    if (wolfBoot_get_partition_state(PART_BOOT, &st) != 0 ||
            st != IMG_STATE_SUCCESS)
        wolfBoot_success();
    printf("wolfBoot: firmware v%lu confirmed\n",
        (unsigned long)wolfBoot_current_firmware_version());
}
#endif

#ifdef ENABLE_TFTP
static void update_poll(uint64_t now)
{
    static int last = TFTP_UPDATE_IDLE;
    static uint64_t done_ms;
    int st;

    tftp_update_poll((uint32_t)now);
    st = tftp_update_status();
    /* Keep the stack running a moment so the final ACK reaches the server. */
    if (st == TFTP_UPDATE_DONE && last == TFTP_UPDATE_DONE &&
            (now - done_ms) > UPDATE_RESET_DELAY_MS)
        rp2040_system_reset();
    if (st == last)
        return;
    last = st;
    if (st == TFTP_UPDATE_DONE) {
        done_ms = now;
        printf("TFTP: %lu bytes stored, resetting to install\n",
            (unsigned long)tftp_update_bytes());
    }
    else if (st < 0) {
        printf("TFTP: failed (%d) after %lu bytes\n", st,
            (unsigned long)tftp_update_bytes());
    }
}
#endif

static void console_poll(void)
{
    command(rp2040_uart_getc());
}

#ifdef NET_CONSOLE
static void netcon_start(ip4 ip)
{
    udp_bind(&netcon_fd, NETCON_PORT, ip);
}

static void netcon_send_text(const char *text, uint32_t len,
    const struct wolfIP_sockaddr_in *peer, socklen_t peer_len)
{
    uint32_t off;
    uint32_t n;

    if (len == 0) {
        (void)wolfIP_sock_sendto(IPStack, netcon_fd, "(empty)\n", 8, 0,
            (const struct wolfIP_sockaddr *)peer, peer_len);
        return;
    }
    for (off = 0; off < len; off += n) {
        n = len - off;
        if (n > NETCON_CHUNK)
            n = NETCON_CHUNK;
        (void)wolfIP_sock_sendto(IPStack, netcon_fd, text + off, n, 0,
            (const struct wolfIP_sockaddr *)peer, peer_len);
        (void)wolfIP_poll(IPStack, rp2040_time_ms());
    }
}

static void netcon_boot_log(const struct wolfIP_sockaddr_in *peer,
    socklen_t peer_len)
{
    const uint32_t *hdr = (const uint32_t *)BOOT_LOG_BASE;
    uint32_t len = hdr[1];

    if (hdr[0] != BOOT_LOG_MAGIC || len > BOOT_LOG_MAX)
        len = 0;
    netcon_send_text((const char *)(BOOT_LOG_BASE + 8UL), len, peer,
        peer_len);
}

static void netcon_poll(uint64_t now)
{
    struct wolfIP_sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    char line[STATUS_LEN];
    char cmd[4];
    int n;

    if (netcon_fd < 0)
        return;
    n = wolfIP_sock_recvfrom(IPStack, netcon_fd, cmd, sizeof(cmd), 0,
        (struct wolfIP_sockaddr *)&peer, &peer_len);
    if (n > 0) {
        if (cmd[0] == 's') {
            n = format_status(line, sizeof(line));
            (void)wolfIP_sock_sendto(IPStack, netcon_fd, line, (size_t)n, 0,
                (struct wolfIP_sockaddr *)&peer, peer_len);
        }
        else if (cmd[0] == 'o') {
            netcon_send_text(console_log, console_log_len, &peer, peer_len);
        }
        else if (cmd[0] == 'l') {
            netcon_boot_log(&peer, peer_len);
        }
        else {
            command(cmd[0]);
        }
    }
    if ((now - netcon_last_ms) >= NETCON_ANNOUNCE_MS) {
        netcon_last_ms = now;
        memset(&peer, 0, sizeof(peer));
        peer.sin_family = AF_INET;
        peer.sin_port = ee16(NETCON_PORT);
        peer.sin_addr.s_addr = 0xFFFFFFFFU;
        n = format_status(line, sizeof(line));
        (void)wolfIP_sock_sendto(IPStack, netcon_fd, line, (size_t)n, 0,
            (struct wolfIP_sockaddr *)&peer, sizeof(peer));
    }
}
#endif /* NET_CONSOLE */

int main(void)
{
    static struct wolfhal_eth_ctx eth_ctx;
    struct wolfIP_ll_dev *ll;
    uint64_t now;
    uint64_t dhcp_start_ms;
    uint64_t dhcp_reinit_ms;
    ip4 ip = 0;
    ip4 nm = 0;
    ip4 gw = 0;
#ifdef DHCP
    int configured = 0;
#endif
    int ret;

    ret = board_init();
    printf("\n=== wolfIP on W5100S-EVB-Pico (RP2040) ===\n");
    printf("clk_sys %u MHz\n", (unsigned)BOARD_SYS_MHZ);
#ifdef XIP_QUAD
    printf("XIP quad read, clk_sys / %u: %s\n", (unsigned)XIP_QUAD,
        (whal_Rp2040_Flash_Ext_SetQuadXip(BOARD_FLASH_DEV, XIP_QUAD) ==
        WHAL_SUCCESS) ? "on" : "flash has no QE bit");
#endif
    spi_hz = board_spi_hz();
    printf("SPI0 %lu Hz\n", (unsigned long)spi_hz);
    printf("W5100S init %d\n", ret);

    wolfIP_init_static(&IPStack);
    ll = wolfIP_getdev(IPStack);
    if (ret == 0) {
        eth_ctx.eth = BOARD_ETH_DEV;
        eth_ctx.phy = BOARD_ETH_PHY_DEV;
        /* Without a cable the bridge gives up after
         * WOLFHAL_ETH_LINK_TIMEOUT_MS; keep the console alive and retry. */
        for (;;) {
#ifdef NET_CONSOLE
            rp2040_watchdog_feed();
#endif
            ret = wolfhal_eth_init(ll, &eth_ctx);
            if (ret != -4)
                break;
            command(rp2040_uart_getc());
        }
    }
    if (ret != 0) {
#ifdef NET_CONSOLE
        rp2040_reset_to_usb_boot();
#endif
        printf("Ethernet controller not usable; console only\n");
        for (;;)
            console_poll();
    }
    printf("MAC %02X:%02X:%02X:%02X:%02X:%02X\n", ll->mac[0], ll->mac[1],
        ll->mac[2], ll->mac[3], ll->mac[4], ll->mac[5]);

    print_stats();

#ifdef DHCP
    (void)dhcp_client_init(IPStack);
    printf("DHCP: requesting lease\n");
#else
    ip = atoip4(WOLFIP_IP);
    nm = atoip4(WOLFIP_NETMASK);
    gw = atoip4(WOLFIP_GW);
    wolfIP_ipconfig_set(IPStack, ip, nm, gw);
    print_ip("Static IP: ", ip);
    services_start(ip);
#ifdef WOLFBOOT_APP
    confirm_image();
#endif
#ifdef NET_CONSOLE
    netcon_start(ip);
#endif
#endif
    dhcp_start_ms = rp2040_time_ms();
    dhcp_reinit_ms = dhcp_start_ms;

    for (;;) {
        now = rp2040_time_ms();
#ifdef NET_CONSOLE
        rp2040_watchdog_feed();
#endif
        (void)wolfIP_poll(IPStack, now);
        udp_echo_poll();
#ifdef SPEED_TEST
        speed_accept(&speed_rx);
        speed_accept(&speed_tx);
        speed_pump(&speed_tx);
#else
        echo_accept(IPStack);
        echo_pump(IPStack);
#endif
        console_poll();
#ifdef NET_CONSOLE
        netcon_poll(now);
#endif
#ifdef ENABLE_TFTP
        update_poll(now);
#endif
#ifdef ENABLE_TLS
        tls_echo_poll();
#endif

#ifdef DHCP
        if (!configured) {
            if (dhcp_bound(IPStack)) {
                wolfIP_ipconfig_get(IPStack, &ip, &nm, &gw);
                print_ip("DHCP: lease ", ip);
                configured = 1;
            }
            else if ((now - dhcp_start_ms) > DHCP_TIMEOUT_MS) {
#ifdef NET_CONSOLE
                rp2040_reset_to_usb_boot();
#endif
                ip = atoip4(WOLFIP_IP);
                nm = atoip4(WOLFIP_NETMASK);
                gw = atoip4(WOLFIP_GW);
                wolfIP_ipconfig_set(IPStack, ip, nm, gw);
                print_ip("DHCP: no lease, static ", ip);
                configured = 1;
            }
            else if ((now - dhcp_reinit_ms) > DHCP_REINIT_MS) {
                (void)dhcp_client_init(IPStack);
                dhcp_reinit_ms = now;
            }
            if (configured) {
                services_start(ip);
#ifdef WOLFBOOT_APP
                confirm_image();
#endif
#ifdef NET_CONSOLE
                netcon_start(ip);
#endif
            }
        }
        else {
            /* DHCP keeps running after the first lease (and after the
             * static fallback); rebind the address-bound sockets when the
             * address changes. */
            ip4 cur = 0;

            wolfIP_ipconfig_get(IPStack, &cur, &nm, &gw);
            if (cur != 0 && cur != ip) {
                ip = cur;
                print_ip("DHCP: address now ", ip);
                udp_bind(&udp_fd, ECHO_PORT, ip);
#ifdef ENABLE_TFTP
                local_ip = ip;
#endif
#ifdef NET_CONSOLE
                netcon_start(ip);
#endif
            }
        }
#else
        (void)dhcp_start_ms;
        (void)dhcp_reinit_ms;
#endif
    }
    return 0;
}
