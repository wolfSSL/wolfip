/* unit_shared.c
 *
 * Copyright (C) 2024 wolfSSL Inc.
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
#include "check.h"
#include "../../../config.h"
#undef DEBUG_UDP
#define DEBUG_UDP 1
#undef CONFIG_IPFILTER
#define CONFIG_IPFILTER 1
#undef WOLFIP_RAWSOCKETS
#define WOLFIP_RAWSOCKETS 1
#undef WOLFIP_PACKET_SOCKETS
#define WOLFIP_PACKET_SOCKETS 1
#undef WOLFIP_MAX_INTERFACES
#if WOLFIP_VLAN
/* Need room for 1 loopback + 1 physical + multiple VLAN sub-ifaces. */
#define WOLFIP_MAX_INTERFACES 6
#else
#define WOLFIP_MAX_INTERFACES 3
#endif
#undef WOLFIP_ENABLE_LOOPBACK
#define WOLFIP_ENABLE_LOOPBACK 1
#undef WOLFIP_ENABLE_FORWARDING
#ifndef WOLFIP_ENABLE_FORWARDING
#define WOLFIP_ENABLE_FORWARDING 1
#endif
#undef WOLFIP_ENABLE_TFTP
#define WOLFIP_ENABLE_TFTP 1
#if WOLFIP_ENABLE_LOOPBACK
#define TEST_LOOPBACK_IF 0U
#define TEST_PRIMARY_IF 1U
#define TEST_SECOND_IF 2U
#else
#define TEST_LOOPBACK_IF 0U
#define TEST_PRIMARY_IF 0U
#define TEST_SECOND_IF 1U
#endif
#include <stdio.h>
#include "../../wolfip.c"
#include "../../tftp/wolftftp.c"
#include <stdlib.h> /* for random() */
#include "mocks/wolfssl/wolfcrypt/settings.h"
#include "mocks/wolfssl/wolfcrypt/memory.h"
#include "mocks/wolfssl/ssl.h"

/* MOCKS */
/* pseudo random number generator to mock the random number generator */
static int test_rand_override_enabled;
static uint32_t test_rand_override_value;

uint32_t wolfIP_getrandom(void)
{
    unsigned int seed = 0xDAC0FFEE;
    if (test_rand_override_enabled)
        return test_rand_override_value;
    srandom(seed);
    return random();
}

static uint8_t mem[8 * 1024];
static uint32_t memsz = 8 * 1024;
static const uint8_t ifmac[] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
static uint8_t last_frame_sent[LINK_MTU];
static uint32_t last_frame_sent_size = 0;
static uint32_t last_frame_sent_count = 0;

/* When armed, the next send() returns -WOLFIP_EAGAIN without transmitting,
 * leaving any in-flight descriptor queued in the socket txbuf. */
static int mock_send_eagain_armed = 0;

/* Ring of the most recent frames actually transmitted (up to 4). */
#define MOCK_SENT_FRAMES_MAX 4
static uint8_t mock_sent_frames[MOCK_SENT_FRAMES_MAX][LINK_MTU];
static uint32_t mock_sent_frames_size[MOCK_SENT_FRAMES_MAX];
static uint32_t mock_sent_frames_count = 0;

static int mock_send(struct wolfIP_ll_dev *dev, void *frame, uint32_t  len)
{
    (void)dev;
    if (mock_send_eagain_armed) {
        mock_send_eagain_armed = 0;
        return -WOLFIP_EAGAIN;
    }
    memcpy(last_frame_sent, frame, len);
    last_frame_sent_size = len;
    last_frame_sent_count++;
    if (mock_sent_frames_count < MOCK_SENT_FRAMES_MAX) {
        memcpy(mock_sent_frames[mock_sent_frames_count], frame, len);
        mock_sent_frames_size[mock_sent_frames_count] = len;
        mock_sent_frames_count++;
    }
    return 0;
}

void mock_link_capture_reset(void)
{
    last_frame_sent_size = 0;
    last_frame_sent_count = 0;
    mock_sent_frames_count = 0;
    /* Disarm so a test that fails before consuming the flag cannot
     * poison the next transmit in a later test. */
    mock_send_eagain_armed = 0;
}

static int mock_poll(struct wolfIP_ll_dev *dev, void *frame, uint32_t len)
{
    (void)dev;
    (void)frame;
    (void)len;
    return 0;
}

static void mock_link_init_idx(struct wolfIP *s, unsigned int idx, const uint8_t *mac_override)
{
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, idx);
    ck_assert_ptr_nonnull(ll);
    memset(ll, 0, sizeof(*ll));
    snprintf((char *)ll->ifname, sizeof(ll->ifname), "mock%u", idx);
    if (mac_override) {
        memcpy(ll->mac, mac_override, 6);
    } else {
        memcpy(ll->mac, ifmac, 6);
        ll->mac[5] ^= (uint8_t)(idx + 1);
    }
    ll->poll = mock_poll;
    ll->send = mock_send;
}

/* wolfSSL IO mocks (used by tests below) */
static CallbackIORecv g_ctx_recv_cb;
static CallbackIOSend g_ctx_send_cb;
static void *g_last_read_ctx;
static void *g_last_write_ctx;
static WOLFSSL_CTX *g_last_ctx;
static int test_recv_ret;
static int test_send_ret;
static uint8_t test_recv_fill[32];
static int test_recv_fill_len;
static uint8_t test_send_capture[32];
static int test_send_capture_len;
static int test_send_last_len;
static int test_recv_step;
static int test_recv_steps_len;
static int test_recv_steps[8];
static int test_recv_step_total;
static int filter_cb_calls;
static struct wolfIP_filter_event filter_last_event;
static enum wolfIP_filter_reason filter_block_reason;
static int filter_block_calls;
static int socket_cb_calls;
static int socket_cb_last_fd;
static uint16_t socket_cb_last_events;
static int timer_cb_calls;
static uint32_t dns_lookup_ip;
static int dns_lookup_calls;
static int dns_lookup_evil_calls;

struct tcp_seg_buf {
    struct wolfIP_tcp_seg seg;
    uint8_t pad[TCP_HEADER_LEN];
};

int wolfSSL_SetIORecv(WOLFSSL_CTX *ctx, CallbackIORecv cb)
{
    g_last_ctx = ctx;
    g_ctx_recv_cb = cb;
    return 0;
}

int wolfSSL_SetIOSend(WOLFSSL_CTX *ctx, CallbackIOSend cb)
{
    g_last_ctx = ctx;
    g_ctx_send_cb = cb;
    return 0;
}

int wolfSSL_SetIOReadCtx(WOLFSSL *ssl, void *ctx)
{
    if (ssl)
        ssl->rctx = ctx;
    g_last_read_ctx = ctx;
    return 0;
}

int wolfSSL_SetIOWriteCtx(WOLFSSL *ssl, void *ctx)
{
    if (ssl)
        ssl->wctx = ctx;
    g_last_write_ctx = ctx;
    return 0;
}

void *wolfSSL_GetIOReadCtx(WOLFSSL *ssl)
{
    if (!ssl)
        return NULL;
    return ssl->rctx;
}

WOLFSSL_CTX *wolfSSL_get_SSL_CTX(WOLFSSL *ssl)
{
    if (!ssl)
        return NULL;
    return ssl->ctx;
}

static int test_wolfIP_sock_recv(struct wolfIP *s, int fd, void *buf, int sz, int flags)
{
    (void)s;
    (void)fd;
    (void)flags;
    if (test_recv_steps_len > 0) {
        int step = 0;
        if (test_recv_step < test_recv_steps_len)
            step = test_recv_steps[test_recv_step++];
        if (step == -WOLFIP_EAGAIN) {
            return -WOLFIP_EAGAIN;
        } else if (step > 0) {
            int offset = test_recv_step_total;
            int copy_len = step;
            if (copy_len > sz)
                copy_len = sz;
            if (offset + copy_len > (int)sizeof(test_recv_fill))
                copy_len = (int)sizeof(test_recv_fill) - offset;
            if (copy_len > 0) {
                memcpy(buf, test_recv_fill + offset, (size_t)copy_len);
                test_recv_step_total += copy_len;
            }
            return step;
        } else {
            return step;
        }
    }
    if (test_recv_fill_len > 0 && test_recv_ret > 0) {
        int copy_len = test_recv_fill_len;
        if (copy_len > sz)
            copy_len = sz;
        memcpy(buf, test_recv_fill, (size_t)copy_len);
    }
    return test_recv_ret;
}

static int test_wolfIP_sock_send(struct wolfIP *s, int fd, const void *buf, int sz, int flags)
{
    (void)s;
    (void)fd;
    (void)flags;
    test_send_last_len = sz;
    if (test_send_capture_len > 0) {
        int copy_len = test_send_capture_len;
        if (copy_len > sz)
            copy_len = sz;
        memcpy(test_send_capture, buf, (size_t)copy_len);
    }
    return test_send_ret;
}

#define wolfIP_sock_recv test_wolfIP_sock_recv
#define wolfIP_sock_send test_wolfIP_sock_send
#include "../../port/wolfssl_io.c"
#undef wolfIP_sock_recv
#undef wolfIP_sock_send

/* wolfSSH IO glue mocks. */
#include <wolfssh/ssh.h>

void wolfSSH_SetIORecv(WOLFSSH_CTX *ctx, WS_CallbackIORecv cb)
{
    (void)ctx;
    (void)cb;
}

void wolfSSH_SetIOSend(WOLFSSH_CTX *ctx, WS_CallbackIOSend cb)
{
    (void)ctx;
    (void)cb;
}

void wolfSSH_SetIOReadCtx(WOLFSSH *ssh, void *ctx)
{
    if (ssh)
        ssh->rctx = ctx;
}

void wolfSSH_SetIOWriteCtx(WOLFSSH *ssh, void *ctx)
{
    if (ssh)
        ssh->wctx = ctx;
}

void *wolfSSH_GetIOReadCtx(WOLFSSH *ssh)
{
    if (!ssh)
        return NULL;
    return ssh->rctx;
}

/* wolfssh_io.c reuses the same static names (io_descs / io_desc_alloc /
 * io_desc_free) as wolfssl_io.c above; rename them to avoid a collision in
 * this single translation unit, and route its socket IO to the same mocks. */
#define io_descs wolfssh_io_descs
#define io_desc_alloc wolfssh_io_desc_alloc
#define io_desc_free wolfssh_io_desc_free
#define wolfIP_sock_recv test_wolfIP_sock_recv
#define wolfIP_sock_send test_wolfIP_sock_send
#include "../../port/wolfssh_io.c"
#undef wolfIP_sock_recv
#undef wolfIP_sock_send
#undef io_descs
#undef io_desc_alloc
#undef io_desc_free

/* wolfCert IO glue mocks. The transport drives the stack itself, so it needs
 * socket, connect, close and poll on top of the recv/send pair above. They
 * refuse any descriptor but the one socket handed out. */
#include <wolfcert/types.h>

static int wc_socket_ret;
static int wc_socket_calls;
static int wc_connect_steps[8];
static int wc_connect_steps_len;
static int wc_connect_step;
static int wc_recv_steps[8];
static int wc_recv_steps_len;
static int wc_recv_step;
static int wc_send_steps[8];
static int wc_send_steps_len;
static int wc_send_step;
static uint32_t wc_connect_last_ip;
static uint16_t wc_connect_last_port;
static int wc_connect_last_family;
static int wc_socket_last_domain;
#if WOLFIP_IPV6
static ip6 wc_connect_last_ip6;
#endif
static int wc_connect_calls;
static int wc_reset_at;
static int wc_reuse_at;
static int wc_close_calls;
static int wc_close_last_fd;
static int wc_close_ret;
static int wc_abort_calls;
static int wc_poll_calls;
static int wc_nslookup_ret;
static int wc_nslookup_steps[8];
static int wc_nslookup_steps_len;
static int wc_nslookup_step;
static uint32_t wc_nslookup_ip;
static int wc_nslookup_answer;
static void (*wc_dns_cb)(uint32_t ip);
static int wc_dns_pending;
static uint32_t wc_dns_ips[4];
static int wc_dns_ips_len;
static int wc_dns_ip_idx;
static uint64_t wc_fake_now;
static uint64_t wc_now_step_ms;

static int wc_next_step(const int *steps, int len, int *cursor, int dflt)
{
    if (len <= 0)
        return dflt;
    if (*cursor < len)
        return steps[(*cursor)++];
    return steps[len - 1];
}

static uint64_t test_wc_now_ms(void)
{
    return wc_fake_now;
}

static int test_wc_sock_socket(struct wolfIP *s, int domain, int type, int proto)
{
    (void)s;
    (void)type;
    (void)proto;
    wc_socket_calls++;
    wc_socket_last_domain = domain;
    return wc_socket_ret;
}

static int test_wc_sock_connect(struct wolfIP *s, int fd,
                                const struct wolfIP_sockaddr *addr,
                                socklen_t addrlen)
{
    const struct wolfIP_sockaddr_in *sin;

    if (fd != wc_socket_ret)
        return -WOLFIP_EBADF;
    (void)s;
    (void)addrlen;
    wc_connect_calls++;
#if WOLFIP_IPV6
    if ((addr != NULL) && (addr->sa_family == AF_INET6)) {
        const struct wolfIP_sockaddr_in6 *sin6 =
            (const struct wolfIP_sockaddr_in6 *)addr;

        ck_assert_uint_ge(addrlen, sizeof(*sin6));
        wc_connect_last_family = AF_INET6;
        memcpy(wc_connect_last_ip6.addr, &sin6->sin6_addr, 16);
        wc_connect_last_port = ee16(sin6->sin6_port);
        addr = NULL;
    }
#endif
    if (addr != NULL) {
        sin = (const struct wolfIP_sockaddr_in *)addr;
        /* Read it back the way wolfIP_sock_connect does, so a dropped or
         * doubled ee16/ee32 shows up here. */
        wc_connect_last_family = AF_INET;
        wc_connect_last_ip = ee32(sin->sin_addr.s_addr);
        wc_connect_last_port = ee16(sin->sin_port);
    }
    return wc_next_step(wc_connect_steps, wc_connect_steps_len,
                        &wc_connect_step, 0);
}

static int test_wc_sock_recv(struct wolfIP *s, int fd, void *buf, size_t len,
                             int flags)
{
    int step;

    if (fd != wc_socket_ret)
        return -WOLFIP_EBADF;
    (void)s;
    (void)flags;
    step = wc_next_step(wc_recv_steps, wc_recv_steps_len, &wc_recv_step, 0);
    if ((step > 0) && (buf != NULL)) {
        if ((size_t)step > len)
            step = (int)len;
        memset(buf, 'x', (size_t)step);
    }
    return step;
}

static int test_wc_sock_send(struct wolfIP *s, int fd, const void *buf,
                             size_t len, int flags)
{
    int step;

    if (fd != wc_socket_ret)
        return -WOLFIP_EBADF;
    (void)s;
    (void)buf;
    (void)flags;
    step = wc_next_step(wc_send_steps, wc_send_steps_len, &wc_send_step, 0);
    if ((step > 0) && ((size_t)step > len))
        step = (int)len;
    return step;
}

/* Reports the peer connect() was given, until wc_reset_at polls have run:
 * then the slot reads as reset (0.0.0.0:0). */
static int test_wc_sock_getpeername(struct wolfIP *s, int fd,
                                    struct wolfIP_sockaddr *addr,
                                    const socklen_t *addrlen)
{
    struct wolfIP_sockaddr_in *sin = (struct wolfIP_sockaddr_in *)addr;
    uint32_t ip = wc_connect_last_ip;
    uint16_t port = wc_connect_last_port;

    if (fd != wc_socket_ret)
        return -WOLFIP_EBADF;
    (void)s;
    (void)addrlen;
    if ((wc_reset_at > 0) && (wc_poll_calls >= wc_reset_at)) {
        ip = 0;
        port = 0;
    }
#if WOLFIP_IPV6
    else if (wc_connect_last_family == AF_INET6) {
        struct wolfIP_sockaddr_in6 *sin6 = (struct wolfIP_sockaddr_in6 *)addr;

        ck_assert_uint_ge(*addrlen, sizeof(*sin6));
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, wc_connect_last_ip6.addr, 16);
        sin6->sin6_port = ee16(port);
        return 0;
    }
#endif
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = ee32(ip);
    sin->sin_port = ee16(port);
    return 0;
}

static int test_wc_sock_close(struct wolfIP *s, int fd)
{
    (void)s;
    wc_close_calls++;
    wc_close_last_fd = fd;
    if (fd != wc_socket_ret)
        return -WOLFIP_EBADF;
    return wc_close_ret;
}

static int test_wc_sock_abort(struct wolfIP *s, int fd)
{
    (void)s;
    wc_abort_calls++;
    if (fd != wc_socket_ret)
        return -WOLFIP_EBADF;
    return 0;
}

static int test_wc_poll(struct wolfIP *s, uint64_t now)
{
    wc_poll_calls++;
    /* Advancing here is what lets a deadline expire inside a pump loop. */
    wc_fake_now += wc_now_step_ms;
    /* The slot goes to a new socket: the old descriptor is now stale. */
    if ((wc_reuse_at > 0) && (wc_poll_calls == wc_reuse_at))
        wc_socket_ret += 0x10000;
    (void)s;
    (void)now;
    if ((wc_dns_pending != 0) && (wc_nslookup_answer != 0) &&
            (wc_dns_cb != NULL)) {
        uint32_t ip = wc_nslookup_ip;
        if (wc_dns_ips_len > 0) {
            ip = wc_dns_ips[wc_dns_ip_idx];
            if (wc_dns_ip_idx < (wc_dns_ips_len - 1))
                wc_dns_ip_idx++;
        }
        wc_dns_pending = 0;
        wc_dns_cb(ip);
    }
    return 0;
}

static int test_wc_nslookup(struct wolfIP *s, const char *name, uint16_t *id,
                            void (*cb)(uint32_t ip))
{
    int ret;

    (void)s;
    (void)name;
    if (id != NULL)
        *id = 1;
    ret = wc_next_step(wc_nslookup_steps, wc_nslookup_steps_len,
                       &wc_nslookup_step, wc_nslookup_ret);
    if (ret == 0) {
        wc_dns_cb = cb;
        wc_dns_pending = 1;
    }
    return ret;
}

#define wolfIP_sock_socket test_wc_sock_socket
#define wolfIP_sock_connect test_wc_sock_connect
#define wolfIP_sock_recv test_wc_sock_recv
#define wolfIP_sock_send test_wc_sock_send
#define wolfIP_sock_close test_wc_sock_close
#define wolfIP_sock_abort test_wc_sock_abort
#define wolfIP_sock_getpeername test_wc_sock_getpeername
#define wolfIP_poll test_wc_poll
#define nslookup test_wc_nslookup
#include "../../port/wolfcert_io.c"
#undef wolfIP_sock_socket
#undef wolfIP_sock_connect
#undef wolfIP_sock_recv
#undef wolfIP_sock_send
#undef wolfIP_sock_close
#undef wolfIP_sock_abort
#undef wolfIP_sock_getpeername
#undef wolfIP_poll
#undef nslookup

static void reset_wolfcert_io_state(void)
{
    memset(io_ctxs, 0, sizeof(io_ctxs));
    wc_socket_ret = 0x100;
    wc_socket_calls = 0;
    wc_connect_steps_len = 0;
    wc_connect_step = 0;
    wc_recv_steps_len = 0;
    wc_recv_step = 0;
    wc_send_steps_len = 0;
    wc_send_step = 0;
    wc_connect_last_ip = 0;
    wc_connect_last_port = 0;
    wc_connect_last_family = 0;
    wc_socket_last_domain = -1;
#if WOLFIP_IPV6
    memset(&wc_connect_last_ip6, 0, sizeof(wc_connect_last_ip6));
#endif
    wc_connect_calls = 0;
    wc_reset_at = 0;
    wc_reuse_at = 0;
    wc_close_calls = 0;
    wc_close_last_fd = -1;
    wc_close_ret = 0;
    wc_abort_calls = 0;
    wc_poll_calls = 0;
    wc_nslookup_ret = 0;
    wc_nslookup_steps_len = 0;
    wc_nslookup_step = 0;
    wc_nslookup_ip = 0x0A000001;
    wc_nslookup_answer = 1;
    wc_dns_cb = NULL;
    wc_dns_pending = 0;
    wc_dns_ips_len = 0;
    wc_dns_ip_idx = 0;
    wc_fake_now = 0;
    wc_now_step_ms = 1;
    dns_result_ip = 0;
    dns_result_ready = 0;
}

static void reset_wolfssh_io_state(void)
{
    memset(wolfssh_io_descs, 0, sizeof(wolfssh_io_descs));
    test_recv_ret = 0;
    test_send_ret = 0;
    test_recv_fill_len = 0;
    test_send_capture_len = 0;
    test_send_last_len = 0;
    test_recv_steps_len = 0;
    test_recv_step = 0;
    test_recv_step_total = 0;
}

static void reset_wolfssl_io_state(void)
{
    memset(ctx_map, 0, sizeof(ctx_map));
    memset(io_descs, 0, sizeof(io_descs));
    g_ctx_recv_cb = NULL;
    g_ctx_send_cb = NULL;
    g_last_read_ctx = NULL;
    g_last_write_ctx = NULL;
    g_last_ctx = NULL;
    test_recv_ret = 0;
    test_send_ret = 0;
    test_recv_fill_len = 0;
    test_send_capture_len = 0;
    test_send_last_len = 0;
    test_recv_step = 0;
    test_recv_steps_len = 0;
    test_recv_step_total = 0;
    memset(test_recv_steps, 0, sizeof(test_recv_steps));
    memset(test_recv_fill, 0, sizeof(test_recv_fill));
    memset(test_send_capture, 0, sizeof(test_send_capture));
}

static int test_filter_cb(void *arg, const struct wolfIP_filter_event *event)
{
    (void)arg;
    if (event) {
        filter_last_event = *event;
        filter_cb_calls++;
    }
    return 0;
}

static int test_filter_cb_block(void *arg, const struct wolfIP_filter_event *event)
{
    (void)arg;
    if (event) {
        filter_block_calls++;
        if (event->reason == filter_block_reason)
            return 1;
    }
    return 0;
}

static void test_socket_cb(int sock_fd, uint16_t events, void *arg)
{
    (void)arg;
    socket_cb_calls++;
    socket_cb_last_fd = sock_fd;
    socket_cb_last_events = events;
}

static void test_timer_cb(void *arg)
{
    (void)arg;
    timer_cb_calls++;
}

static void test_dns_lookup_cb(uint32_t ip)
{
    dns_lookup_ip = ip;
    dns_lookup_calls++;
}

static void test_dns_lookup_evil_cb(uint32_t ip)
{
    (void)ip;
    dns_lookup_evil_calls++;
}

static void test_dns_ptr_cb(const char *name)
{
    (void)name;
}

void mock_link_init(struct wolfIP *s)
{
    unsigned int idx = 0;
#if WOLFIP_ENABLE_LOOPBACK
    idx = 1;
#endif
    mock_link_init_idx(s, idx, NULL);
}

/* Drive the RFC 4331 DAD state machine to completion (probes unanswered
 * -> DHCP_BOUND) after a DHCPACK. Requires a working mock link so the
 * probes can be sent. Bounded so a regression cannot hang the suite. */
#ifdef ETHERNET
static void dhcp_test_complete_dad(struct wolfIP *s)
{
    int iter = 0;
    while (s->dhcp_state == DHCP_DAD && iter < 16) {
        /* Drive the real dispatch: handle_timers pops each fired timer,
         * so the heap stays clean exactly as in production. */
        s->last_tick += DHCP_DAD_INTERVAL_MS;
        handle_timers(s, s->last_tick);
        iter++;
    }
    ck_assert_int_eq(s->dhcp_state, DHCP_BOUND);
}
#endif

static struct timers_binheap heap;
static void reset_heap(void) {
    heap.size = 0;
}

static void setup_stack_with_two_ifaces(struct wolfIP *s, ip4 primary_ip, ip4 secondary_ip)
{
    wolfIP_init(s);
    mock_link_init(s);
    mock_link_init_idx(s, TEST_SECOND_IF, NULL);
    wolfIP_ipconfig_set(s, primary_ip, 0xFFFFFF00U, 0);
    wolfIP_ipconfig_set_ex(s, TEST_SECOND_IF, secondary_ip, 0xFFFFFF00U, 0);
}

static void inject_tcp_syn(struct wolfIP *s, unsigned int if_idx, ip4 dst_ip, uint16_t dst_port)
{
    struct wolfIP_tcp_seg syn;
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, if_idx);
    union transport_pseudo_header ph;
    static const uint8_t src_mac[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};

    ck_assert_ptr_nonnull(ll);
    memset(&syn, 0, sizeof(syn));
    memcpy(syn.ip.eth.dst, ll->mac, 6);
    memcpy(syn.ip.eth.src, src_mac, 6);
    syn.ip.eth.type = ee16(ETH_TYPE_IP);
    syn.ip.ver_ihl = 0x45;
    syn.ip.ttl = 64;
    syn.ip.proto = WI_IPPROTO_TCP;
    syn.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    syn.ip.src = ee32(0x0A0000A1U);
    syn.ip.dst = ee32(dst_ip);
    syn.ip.csum = 0;
    iphdr_set_checksum(&syn.ip);

    syn.src_port = ee16(40000);
    syn.dst_port = ee16(dst_port);
    syn.seq = ee32(1);
    syn.ack = 0;
    syn.hlen = TCP_HEADER_LEN << 2;
    syn.flags = TCP_FLAG_SYN;
    syn.win = ee16(65535);
    syn.csum = 0;
    syn.urg = 0;

    memset(&ph, 0, sizeof(ph));
    ph.ph.src = syn.ip.src;
    ph.ph.dst = syn.ip.dst;
    ph.ph.proto = WI_IPPROTO_TCP;
    ph.ph.len = ee16(TCP_HEADER_LEN);
    syn.csum = ee16(transport_checksum(&ph, &syn.src_port));

    tcp_input(s, if_idx, &syn, sizeof(struct wolfIP_eth_frame) + IP_HEADER_LEN + TCP_HEADER_LEN);
}

/* Marks every other free TCP slot used, so the next allocation must take skip. */
static void take_tcp_slots_except(struct wolfIP *s, int skip)
{
    int i;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        if (i != skip && s->tcpsockets[i].proto == 0)
            s->tcpsockets[i].proto = WI_IPPROTO_TCP;
    }
}

static void inject_tcp_segment(struct wolfIP *s, unsigned int if_idx, ip4 src_ip, ip4 dst_ip,
        uint16_t src_port, uint16_t dst_port, uint32_t seq, uint32_t ack, uint8_t flags)
{
    struct wolfIP_tcp_seg seg;
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, if_idx);
    union transport_pseudo_header ph;
    static const uint8_t src_mac[6] = {0x20, 0x21, 0x22, 0x23, 0x24, 0x25};

    ck_assert_ptr_nonnull(ll);
    memset(&seg, 0, sizeof(seg));
    memcpy(seg.ip.eth.dst, ll->mac, 6);
    memcpy(seg.ip.eth.src, src_mac, 6);
    seg.ip.eth.type = ee16(ETH_TYPE_IP);
    seg.ip.ver_ihl = 0x45;
    seg.ip.ttl = 64;
    seg.ip.proto = WI_IPPROTO_TCP;
    seg.ip.len = ee16(IP_HEADER_LEN + TCP_HEADER_LEN);
    seg.ip.src = ee32(src_ip);
    seg.ip.dst = ee32(dst_ip);
    seg.ip.csum = 0;
    iphdr_set_checksum(&seg.ip);

    seg.src_port = ee16(src_port);
    seg.dst_port = ee16(dst_port);
    seg.seq = ee32(seq);
    seg.ack = ee32(ack);
    seg.hlen = TCP_HEADER_LEN << 2;
    seg.flags = flags;
    seg.win = ee16(65535);
    seg.csum = 0;
    seg.urg = 0;

    memset(&ph, 0, sizeof(ph));
    ph.ph.src = seg.ip.src;
    ph.ph.dst = seg.ip.dst;
    ph.ph.proto = WI_IPPROTO_TCP;
    ph.ph.len = ee16(TCP_HEADER_LEN);
    seg.csum = ee16(transport_checksum(&ph, &seg.src_port));

    tcp_input(s, if_idx, &seg, sizeof(struct wolfIP_eth_frame) + IP_HEADER_LEN + TCP_HEADER_LEN);
}

static struct tsocket *parked_child(struct wolfIP *s, int listen_sd)
{
    int i;

    for (i = 0; i < MAX_TCPSOCKETS; i++) {
        struct tsocket *t = &s->tcpsockets[i];

        if ((t->proto == WI_IPPROTO_TCP) &&
                (tcp_parked_parent(t) == &s->tcpsockets[SOCKET_UNMARK(listen_sd)]))
            return t;
    }
    return NULL;
}

/* accept() parks the child, the peer ACKs its SYN-ACK, accept() hands it out. */
static int accept_after_handshake(struct wolfIP *s, int listen_sd,
        struct wolfIP_sockaddr *addr, socklen_t *addrlen)
{
    struct tsocket *t;

    ck_assert_int_eq(wolfIP_sock_accept(s, listen_sd, addr, addrlen), -WOLFIP_EAGAIN);
    t = parked_child(s, listen_sd);
    ck_assert_ptr_nonnull(t);
    inject_tcp_segment(s, t->if_idx, t->remote_ip, t->local_ip, t->dst_port,
            t->src_port, t->sock.tcp.ack, t->sock.tcp.seq + 1, TCP_FLAG_ACK);
    ck_assert_int_eq(t->sock.tcp.state, TCP_ESTABLISHED);
    return wolfIP_sock_accept(s, listen_sd, addr, addrlen);
}

static int tcp_option_find(const struct wolfIP_tcp_seg *tcp, uint8_t kind)
{
    const uint8_t *opt = tcp->data;
    int opt_len = (tcp->hlen >> 2) - TCP_HEADER_LEN;
    int i = 0;

    while (i < opt_len) {
        if (opt[i] == TCP_OPTION_EOO)
            break;
        if (opt[i] == TCP_OPTION_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= opt_len || opt[i + 1] < 2)
            break;
        if (opt[i] == kind)
            return i;
        i += opt[i + 1];
    }
    return -1;
}

/* Helper to compute and set IP header checksum on an already-constructed packet */
static void fix_ip_checksum(struct wolfIP_ip_packet *ip)
{
    ip->csum = 0;
    iphdr_set_checksum(ip);
}

/* Helper to compute and set TCP checksum on an already-constructed segment.
 * tcp_len is the TCP header + payload length (not including IP/Ethernet headers) */
static void fix_tcp_checksum(struct wolfIP_tcp_seg *tcp, uint16_t tcp_len)
{
    union transport_pseudo_header ph;
    memset(&ph, 0, sizeof(ph));
    ph.ph.src = tcp->ip.src;
    ph.ph.dst = tcp->ip.dst;
    ph.ph.proto = WI_IPPROTO_TCP;
    ph.ph.len = ee16(tcp_len);
    tcp->csum = 0;
    tcp->csum = ee16(transport_checksum(&ph, &tcp->src_port));
}

/* Helper to fix both IP and TCP checksums on a segment */
static void fix_tcp_checksums(struct wolfIP_tcp_seg *tcp)
{
    uint16_t tcp_len = ee16(tcp->ip.len) - IP_HEADER_LEN;
    fix_ip_checksum(&tcp->ip);
    fix_tcp_checksum(tcp, tcp_len);
}

/* Helper to compute and set UDP checksum on an already-constructed datagram.
 * udp_len is the UDP header + payload length (not including IP/Ethernet headers) */
static void fix_udp_checksum(struct wolfIP_udp_datagram *udp, uint16_t udp_len)
{
    union transport_pseudo_header ph;
    memset(&ph, 0, sizeof(ph));
    ph.ph.src = udp->ip.src;
    ph.ph.dst = udp->ip.dst;
    ph.ph.proto = WI_IPPROTO_UDP;
    ph.ph.len = ee16(udp_len);
    udp->csum = 0;
    udp->csum = ee16(transport_checksum(&ph, &udp->src_port));
}

/* Helper to fix both IP and UDP checksums on a datagram */
static void fix_udp_checksums(struct wolfIP_udp_datagram *udp)
{
    uint16_t udp_len = ee16(udp->ip.len) - IP_HEADER_LEN;
    fix_ip_checksum(&udp->ip);
    fix_udp_checksum(udp, udp_len);
}

static void fix_ip_checksum_with_hlen(struct wolfIP_ip_packet *ip, uint16_t ip_hlen)
{
    uint32_t sum = 0;
    uint32_t i;
    const uint8_t *ptr = (const uint8_t *)(&ip->ver_ihl);

    ip->csum = 0;
    for (i = 0; i < ip_hlen; i += 2) {
        uint16_t word;
        memcpy(&word, ptr + i, sizeof(word));
        sum += ee16(word);
    }
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    ip->csum = ee16((uint16_t)~sum);
}

static void fix_udp_checksum_raw(struct wolfIP_ip_packet *ip, void *udp_hdr, uint16_t udp_len)
{
    union transport_pseudo_header ph;
    uint16_t *udp_csum = (uint16_t *)((uint8_t *)udp_hdr + 6);

    memset(&ph, 0, sizeof(ph));
    ph.ph.src = ip->src;
    ph.ph.dst = ip->dst;
    ph.ph.proto = WI_IPPROTO_UDP;
    ph.ph.len = ee16(udp_len);
    *udp_csum = 0;
    *udp_csum = ee16(transport_checksum(&ph, udp_hdr));
}

/* Build a well formed UDP-over-IPv4 Ethernet frame into `frame` and return
 * its total length. Shared by the two injection helpers below so that the
 * frame is identical whichever ingress path a test chooses. */
static uint32_t build_udp_frame(uint8_t *frame, struct wolfIP *s,
        unsigned int if_idx, ip4 src_ip, ip4 dst_ip,
        uint16_t src_port, uint16_t dst_port, const uint8_t *payload,
        uint16_t payload_len)
{
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)frame;
    struct wolfIP_ll_dev *ll = wolfIP_getdev_ex(s, if_idx);
    static const uint8_t src_mac[6] = {0x90, 0x91, 0x92, 0x93, 0x94, 0x95};

    ck_assert_ptr_nonnull(ll);
    /* Not sizeof(frame): frame is a pointer here, so that would clear eight
     * bytes and leave the rest of the header holding whatever was on the
     * stack. Zero exactly the frame being built. */
    memset(frame, 0, (size_t)(ETH_HEADER_LEN + IP_HEADER_LEN +
                              UDP_HEADER_LEN) + payload_len);
    memcpy(udp->ip.eth.dst, ll->mac, 6);
    memcpy(udp->ip.eth.src, src_mac, 6);
    udp->ip.eth.type = ee16(ETH_TYPE_IP);
    udp->ip.ver_ihl = 0x45;
    /* Set explicitly rather than relying on the caller's buffer being
     * zeroed. A non-zero flags_fo in particular makes ip_recv() drop the
     * frame as a fragment, silently. */
    udp->ip.tos = 0;
    udp->ip.id = 0;
    udp->ip.flags_fo = 0;
    udp->ip.ttl = 64;
    udp->ip.proto = WI_IPPROTO_UDP;
    udp->ip.len = ee16(IP_HEADER_LEN + UDP_HEADER_LEN + payload_len);
    udp->ip.src = ee32(src_ip);
    udp->ip.dst = ee32(dst_ip);
    udp->ip.csum = 0;
    iphdr_set_checksum(&udp->ip);

    udp->src_port = ee16(src_port);
    udp->dst_port = ee16(dst_port);
    udp->len = ee16(UDP_HEADER_LEN + payload_len);
    udp->csum = 0;
    if (payload_len && payload) {
        memcpy(udp->data, payload, payload_len);
    }

    return (uint32_t)(ETH_HEADER_LEN + IP_HEADER_LEN + UDP_HEADER_LEN +
                      payload_len);
}

/* Hand a datagram straight to udp_try_recv, skipping the whole IP layer.
 *
 * Convenient for exercising the UDP socket demux in isolation, but it means
 * NONE of ip_recv's checks run: no header validation, no checksum, no
 * martian filtering. A test whose subject is ip_recv must use
 * recv_udp_datagram() instead, or it will pass no matter what ip_recv does. */
static void inject_udp_datagram(struct wolfIP *s, unsigned int if_idx, ip4 src_ip, ip4 dst_ip,
        uint16_t src_port, uint16_t dst_port, const uint8_t *payload, uint16_t payload_len)
{
    uint8_t frame[LINK_MTU];
    uint32_t len = build_udp_frame(frame, s, if_idx, src_ip, dst_ip,
                                   src_port, dst_port, payload, payload_len);

    udp_try_recv(s, if_idx, (struct wolfIP_udp_datagram *)frame, len);
}

/* Deliver a datagram through the real ingress path:
 * wolfIP_recv_ex -> wolfIP_recv_on -> ip_recv -> udp_try_recv. */
static void recv_udp_datagram(struct wolfIP *s, unsigned int if_idx, ip4 src_ip, ip4 dst_ip,
        uint16_t src_port, uint16_t dst_port, const uint8_t *payload, uint16_t payload_len)
{
    uint8_t frame[LINK_MTU];
    uint32_t len = build_udp_frame(frame, s, if_idx, src_ip, dst_ip,
                                   src_port, dst_port, payload, payload_len);

    wolfIP_recv_ex(s, if_idx, frame, len);
}

static int enqueue_tcp_tx(struct tsocket *ts, uint32_t payload_len, uint8_t flags)
{
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + 16];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    uint32_t total_len = IP_HEADER_LEN + TCP_HEADER_LEN + payload_len;
    uint32_t frame_len = ETH_HEADER_LEN + total_len;

    ck_assert_uint_le(payload_len, 16);
    memset(tcp, 0, sizeof(buf));
    tcp->ip.len = ee16((uint16_t)total_len);
    tcp->hlen = TCP_HEADER_LEN << 2;
    tcp->flags = flags;
    tcp->seq = ee32(ts->sock.tcp.seq);
    tcp->ack = ee32(ts->sock.tcp.ack);
    tcp->src_port = ee16(ts->src_port);
    tcp->dst_port = ee16(ts->dst_port);
    if (payload_len > 0) {
        uint8_t *payload = (uint8_t *)tcp->ip.data + TCP_HEADER_LEN;
        memset(payload, 0xAB, payload_len);
    }
    return fifo_push(&ts->sock.tcp.txbuf, tcp, frame_len);
}

static int enqueue_tcp_tx_with_payload(struct tsocket *ts, const uint8_t *payload_data,
        uint32_t payload_len, uint8_t flags)
{
    uint8_t buf[ETH_HEADER_LEN + IP_HEADER_LEN + TCP_HEADER_LEN + 16];
    struct wolfIP_tcp_seg *tcp = (struct wolfIP_tcp_seg *)buf;
    uint32_t total_len = IP_HEADER_LEN + TCP_HEADER_LEN + payload_len;
    uint32_t frame_len = ETH_HEADER_LEN + total_len;
    uint8_t *payload;

    ck_assert_uint_le(payload_len, 16);
    memset(tcp, 0, sizeof(buf));
    tcp->ip.len = ee16((uint16_t)total_len);
    tcp->hlen = TCP_HEADER_LEN << 2;
    tcp->flags = flags;
    tcp->seq = ee32(ts->sock.tcp.seq);
    tcp->ack = ee32(ts->sock.tcp.ack);
    tcp->src_port = ee16(ts->src_port);
    tcp->dst_port = ee16(ts->dst_port);
    if (payload_len > 0) {
        payload = (uint8_t *)tcp->ip.data + TCP_HEADER_LEN;
        memcpy(payload, payload_data, payload_len);
    }
    return fifo_push(&ts->sock.tcp.txbuf, tcp, frame_len);
}

/* Wire-format QNAMEs (length-prefixed labels + terminator) matching the
 * question sections the DNS tests build into their synthetic responses. */
static const uint8_t dns_qname_example_com[] =
        {7,'e','x','a','m','p','l','e',3,'c','o','m',0};
static const uint8_t dns_qname_a[] = {1,'a',0};
static const uint8_t dns_qname_a_com[] = {1,'a',3,'c','o','m',0};

/* Arm an outstanding DNS query the way dns_send_query() would, for tests that
 * synthesize a response directly instead of going through nslookup(). Since
 * dns_callback() verifies the response's question section against
 * s->dns_query_buf (RFC 1035 s7.3), a hand-set dns_id alone is no longer
 * enough to reach the answer section. qname is the wire-format name
 * (length-prefixed labels + terminator) the test builds into its response. */
static void arm_dns_query(struct wolfIP *s, uint16_t id, const uint8_t *qname,
                          int qname_len, uint16_t qtype)
{
    struct dns_header *hdr = (struct dns_header *)s->dns_query_buf;
    struct dns_question *q;
    int pos = (int)sizeof(struct dns_header);

    ck_assert_uint_le((size_t)(pos + qname_len + (int)sizeof(struct dns_question)),
            sizeof(s->dns_query_buf));
    memset(s->dns_query_buf, 0, sizeof(s->dns_query_buf));
    hdr->id = ee16(id);
    hdr->flags = ee16(DNS_QUERY | DNS_RD);
    hdr->qdcount = ee16(DNS_QUESTION_COUNT);
    memcpy(s->dns_query_buf + pos, qname, (size_t)qname_len);
    pos += qname_len;
    q = (struct dns_question *)(s->dns_query_buf + pos);
    q->qtype = ee16(qtype);
    q->qclass = ee16(DNS_CLASS_IN);
    pos += (int)sizeof(struct dns_question);

    s->dns_query_len = (uint16_t)pos;
    s->dns_id = id;
    s->dns_query_type = (qtype == DNS_PTR) ? DNS_QUERY_TYPE_PTR :
            DNS_QUERY_TYPE_A;
}

static void enqueue_udp_rx(struct tsocket *ts, const void *payload, uint16_t payload_len, uint16_t src_port)
{
    uint8_t buf[sizeof(struct wolfIP_udp_datagram) + 1024];
    struct wolfIP_udp_datagram *udp = (struct wolfIP_udp_datagram *)buf;
    uint16_t total = UDP_HEADER_LEN + payload_len;

    ck_assert_uint_le(payload_len, 1024);
    memset(udp, 0, sizeof(buf));
    udp->src_port = ee16(src_port);
    udp->dst_port = ee16(ts->src_port);
    udp->len = ee16(total);
    memcpy(udp->data, payload, payload_len);
    (void)fifo_push(&ts->sock.udp.rxbuf, udp, sizeof(struct wolfIP_udp_datagram) + payload_len);
}
