/* wolfcert_io.c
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
 * wolfIP <-> wolfCert glue: a WolfCertTransport over wolfIP sockets.
 * Carries TLS records and plain HTTP alike, so it holds no TLS code of its
 * own - wolfCert bridges wolfSSL's CBIO onto these same callbacks.
 */
#include "wolfip.h"
#include <wolfcert/types.h>
#include <wolfcert/errors.h>
#include <string.h>
#include <limits.h>

#ifndef MAX_WOLFCERT_CTX
    #define MAX_WOLFCERT_CTX 2
#endif

/* State shared by every connection made through one transport. */
struct wolfcert_io_ctx {
    struct wolfIP *stack;
    uint64_t (*now_ms)(void);
    int in_use;
};

static struct wolfcert_io_ctx io_ctxs[MAX_WOLFCERT_CTX];

/* Where dns_result_cb() delivers the answer. One slot serves every context:
 * only one resolution runs at a time. */
static uint32_t dns_result_ip;
static int dns_result_ready;

union wolfcert_sockaddr {
    struct wolfIP_sockaddr_in v4;
#if WOLFIP_IPV6
    struct wolfIP_sockaddr_in6 v6;
#endif
};

/* Claim a free slot; stack and now_ms are filled in by the caller. */
static struct wolfcert_io_ctx *io_ctx_alloc(void)
{
    int i;

    for (i = 0; i < MAX_WOLFCERT_CTX; i++) {
        if (io_ctxs[i].in_use == 0) {
            io_ctxs[i].in_use = 1;
            return &io_ctxs[i];
        }
    }
    return NULL;
}

static void io_ctx_free(struct wolfcert_io_ctx *c)
{
    if (c != NULL) {
        c->stack = NULL;
        c->now_ms = NULL;
        c->in_use = 0;
    }
}

static int deadline_expired(struct wolfcert_io_ctx *c, uint64_t start,
                            int timeout_ms)
{
    uint32_t elapsed = (uint32_t)c->now_ms() - (uint32_t)start;

    return (elapsed >= (uint32_t)timeout_ms);
}

/* Decide whether the host is a well-formed dotted quad or a name for the
 * resolver. */
static int is_ipv4_literal(const char *host)
{
    int octet = 0;
    int digits = 0;
    int dots = 0;
    int i;

    for (i = 0; host[i] != '\0'; i++) {
        if (host[i] == '.') {
            if (digits == 0)
                return 0;
            octet = 0;
            digits = 0;
            dots++;
        }
        else if ((host[i] >= '0') && (host[i] <= '9')) {
            octet = (octet * 10) + (host[i] - '0');
            digits++;
            if ((digits > 3) || (octet > 255))
                return 0;
        }
        else {
            return 0;
        }
    }
    return ((dots == 3) && (digits > 0));
}

#if WOLFIP_IPV6
/* An IPv4-mapped literal is dialled over IPv4. */
static int parse_ipv6_literal(const char *host, union wolfcert_sockaddr *out)
{
    ip6 a;
    ip4 v4;

    if (atoip6(host, &a) != 0)
        return WOLFCERT_ERR_BAD_ARG;
    if (ip6_is_v4mapped(&a)) {
        v4 = ip6_get_v4mapped(&a);
        if (v4 == 0)
            return WOLFCERT_ERR_BAD_ARG;
        out->v4.sin_family = AF_INET;
        out->v4.sin_addr.s_addr = ee32(v4);
        return WOLFCERT_OK;
    }
    if (ip6_is_unspecified(&a) || ip6_is_multicast(&a))
        return WOLFCERT_ERR_BAD_ARG;
    out->v6.sin6_family = AF_INET6;
    memcpy(&out->v6.sin6_addr, a.addr, sizeof(a.addr));
    return WOLFCERT_OK;
}
#endif

static void dns_result_cb(uint32_t ip)
{
    dns_result_ip = ip;
    dns_result_ready = 1;
}

static int resolve_host(struct wolfcert_io_ctx *c, const char *host,
                        uint64_t start, int timeout_ms,
                        union wolfcert_sockaddr *out)
{
    uint16_t id = 0;
    ip4 ip;
    int rc = -1;

    if (is_ipv4_literal(host)) {
        ip = atoip4(host);
        if (ip == 0)
            return WOLFCERT_ERR_BAD_ARG;
        out->v4.sin_family = AF_INET;
        out->v4.sin_addr.s_addr = ee32(ip);
        return WOLFCERT_OK;
    }
    if (strchr(host, ':') != NULL) {
#if WOLFIP_IPV6
        return parse_ipv6_literal(host, out);
#else
        return WOLFCERT_ERR_BAD_ARG;
#endif
    }

    for (;;) {
        rc = nslookup(c->stack, host, &id, dns_result_cb);
        if (rc == 0)
            break;
        if (rc == -WOLFIP_EINVAL)
            return WOLFCERT_ERR_BAD_ARG;
        if ((rc != -WOLFIP_EBUSY) && (rc != -WOLFIP_EAGAIN))
            return WOLFCERT_ERR_IO;
        if (deadline_expired(c, start, timeout_ms))
            return WOLFCERT_ERR_TIMEOUT;
        (void)wolfIP_poll(c->stack, c->now_ms());
    }

    /* Clear once our own query is armed */
    dns_result_ip = 0;
    dns_result_ready = 0;

    for (;;) {
        if (dns_result_ready != 0) {
            if (dns_result_ip == 0)
                return WOLFCERT_ERR_NOT_FOUND;
            out->v4.sin_family = AF_INET;
            out->v4.sin_addr.s_addr = ee32((ip4)dns_result_ip);
            return WOLFCERT_OK;
        }
        if (deadline_expired(c, start, timeout_ms))
            return WOLFCERT_ERR_TIMEOUT;
        (void)wolfIP_poll(c->stack, c->now_ms());
    }
}

/* Only -WOLFIP_EAGAIN is reported as would-block; everything else ends the
 * transfer. */
static int map_io_error(int rc, int want)
{
    if (rc == -WOLFIP_EAGAIN)
        return want;
    if (rc == -WOLFIP_EINVAL)
        return WOLFCERT_ERR_BAD_ARG;
    return WOLFCERT_ERR_IO;
}

/* Confirm the descriptor still names our connection before driving it. */
static int peer_is_ours(struct wolfcert_io_ctx *c, int fd,
                        const union wolfcert_sockaddr *want)
{
    union wolfcert_sockaddr peer;
    socklen_t len = sizeof(peer);

    memset(&peer, 0, sizeof(peer));
    if (wolfIP_sock_getpeername(c->stack, fd, (struct wolfIP_sockaddr *)&peer,
                                &len) != 0)
        return 0;
#if WOLFIP_IPV6
    if (want->v6.sin6_family == AF_INET6)
        return ((peer.v6.sin6_family == AF_INET6) &&
                (peer.v6.sin6_port == want->v6.sin6_port) &&
                (memcmp(&peer.v6.sin6_addr, &want->v6.sin6_addr,
                        sizeof(want->v6.sin6_addr)) == 0));
#endif
    return ((peer.v4.sin_family == AF_INET) &&
            (peer.v4.sin_port == want->v4.sin_port) &&
            (peer.v4.sin_addr.s_addr == want->v4.sin_addr.s_addr));
}

/* Close, or reset the connection when the close cannot start */
static int close_conn(struct wolfcert_io_ctx *c, int fd)
{
    int rc;

    rc = wolfIP_sock_close(c->stack, fd);
    if (rc == -WOLFIP_EAGAIN)
        rc = wolfIP_sock_abort(c->stack, fd);
    return rc;
}

static int wolfcert_wolfip_connect(void *ctx, const char *host, int port,
                                   int timeout_ms, void **conn)
{
    struct wolfcert_io_ctx *c = (struct wolfcert_io_ctx *)ctx;
    union wolfcert_sockaddr addr;
    socklen_t addrlen;
    uint64_t start;
    int family;
    int ret;
    int fd;
    int rc;

    if ((c == NULL) || (host == NULL) || (host[0] == '\0') || (conn == NULL))
        return WOLFCERT_ERR_BAD_ARG;
    if ((port <= 0) || (port > 65535) || (timeout_ms <= 0))
        return WOLFCERT_ERR_BAD_ARG;

    start = c->now_ms();

    memset(&addr, 0, sizeof(addr));
    ret = resolve_host(c, host, start, timeout_ms, &addr);
    if (ret != WOLFCERT_OK)
        return ret;
    family = AF_INET;
    addrlen = (socklen_t)sizeof(addr.v4);
#if WOLFIP_IPV6
    if (addr.v6.sin6_family == AF_INET6) {
        family = AF_INET6;
        addr.v6.sin6_port = ee16((uint16_t)port);
        addrlen = (socklen_t)sizeof(addr.v6);
    }
#endif
    if (family == AF_INET)
        addr.v4.sin_port = ee16((uint16_t)port);

    fd = wolfIP_sock_socket(c->stack, family, IPSTACK_SOCK_STREAM, 0);
    if (fd < 0)
        return WOLFCERT_ERR_IO;

    ret = WOLFCERT_ERR_IO;
    for (;;) {
        rc = wolfIP_sock_connect(c->stack, fd, (struct wolfIP_sockaddr *)&addr,
                                 addrlen);
        if (rc != -WOLFIP_EAGAIN)
            break;
        if (deadline_expired(c, start, timeout_ms)) {
            ret = WOLFCERT_ERR_TIMEOUT;
            break;
        }
        (void)wolfIP_poll(c->stack, c->now_ms());
        if (!peer_is_ours(c, fd, &addr))
            break;
    }
    if (rc == 0)
        ret = WOLFCERT_OK;

    if (ret != WOLFCERT_OK) {
        (void)close_conn(c, fd);
        return ret;
    }

    *conn = (void *)(intptr_t)fd;
    return WOLFCERT_OK;
}

static int wolfcert_wolfip_read(void *ctx, void *conn, uint8_t *buf,
                                size_t len, int timeout_ms)
{
    struct wolfcert_io_ctx *c = (struct wolfcert_io_ctx *)ctx;
    union wolfcert_sockaddr none;
    int fd = (int)(intptr_t)conn;
    uint64_t start;
    int mapped;
    int rc;

    if ((c == NULL) || (buf == NULL) || (len == 0) || (timeout_ms < 0))
        return WOLFCERT_ERR_BAD_ARG;
    if (len > (size_t)INT_MAX)
        len = (size_t)INT_MAX;

    start = c->now_ms();

    for (;;) {
        rc = wolfIP_sock_recv(c->stack, fd, buf, len, 0);
        if (rc > 0)
            return rc;
        if (rc == 0) {
            /* A reset zeroes the slot, which reads back as 0.0.0.0:0. */
            memset(&none, 0, sizeof(none));
            none.v4.sin_family = AF_INET;
            if (peer_is_ours(c, fd, &none))
                return WOLFCERT_ERR_IO;
            return WOLFCERT_ERR_CONN_CLOSED;
        }

        mapped = map_io_error(rc, WOLFCERT_ERR_WANT_READ);
        if (mapped != WOLFCERT_ERR_WANT_READ)
            return mapped;

        /* Only a zero timeout reports would-block; the rest pump. */
        if (timeout_ms == 0)
            return WOLFCERT_ERR_WANT_READ;
        if (deadline_expired(c, start, timeout_ms))
            return WOLFCERT_ERR_TIMEOUT;
        (void)wolfIP_poll(c->stack, c->now_ms());
    }
}

static int wolfcert_wolfip_write(void *ctx, void *conn, const uint8_t *buf,
                                 size_t len, int timeout_ms)
{
    struct wolfcert_io_ctx *c = (struct wolfcert_io_ctx *)ctx;
    int fd = (int)(intptr_t)conn;
    uint64_t start;
    int mapped;
    int rc;

    if ((c == NULL) || (buf == NULL) || (len == 0) || (timeout_ms < 0))
        return WOLFCERT_ERR_BAD_ARG;
    if (len > (size_t)INT_MAX)
        len = (size_t)INT_MAX;

    start = c->now_ms();

    for (;;) {
        rc = wolfIP_sock_send(c->stack, fd, buf, len, 0);
        if (rc > 0)
            return rc;
        mapped = map_io_error(rc, WOLFCERT_ERR_WANT_WRITE);
        if (mapped != WOLFCERT_ERR_WANT_WRITE)
            return mapped;

        if (timeout_ms == 0)
            return WOLFCERT_ERR_WANT_WRITE;
        if (deadline_expired(c, start, timeout_ms))
            return WOLFCERT_ERR_TIMEOUT;
        (void)wolfIP_poll(c->stack, c->now_ms());
    }
}

/* Start the close and leave the FIN handshake to the stack. */
static int wolfcert_wolfip_disconnect(void *ctx, void *conn)
{
    struct wolfcert_io_ctx *c = (struct wolfcert_io_ctx *)ctx;
    int fd = (int)(intptr_t)conn;
    int rc;

    if (c == NULL)
        return WOLFCERT_ERR_BAD_ARG;

    rc = close_conn(c, fd);
    if (rc == 0)
        return WOLFCERT_OK;
    return WOLFCERT_ERR_IO;
}

/* Opens nothing: fills t, and returns the context */
void *wolfCert_Init_wolfIP(WolfCertTransport *t, struct wolfIP *stack,
                           uint64_t (*now_ms)(void))
{
    struct wolfcert_io_ctx *c;

    if ((t == NULL) || (stack == NULL) || (now_ms == NULL))
        return NULL;

    c = io_ctx_alloc();
    if (c == NULL)
        return NULL;

    c->stack = stack;
    c->now_ms = now_ms;

    t->connect = wolfcert_wolfip_connect;
    t->read = wolfcert_wolfip_read;
    t->write = wolfcert_wolfip_write;
    t->disconnect = wolfcert_wolfip_disconnect;
    t->ctx = c;

    return c;
}

/* Releases the context slot; closes no socket. */
void wolfCert_Cleanup_wolfIP(void *context)
{
    io_ctx_free((struct wolfcert_io_ctx *)context);
}
