/* tls_echo.c - polled TLS 1.3 echo server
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
 * wolfIP socket callbacks are edge-triggered, so instead of reacting to
 * them the server is polled: each call moves the handshake or the echo as
 * far as the socket buffers allow, which also holds up when the client
 * streams faster than the echo can be sent back.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>

#include "wolfip.h"
#include "certs.h"
#include "tls_echo.h"

#define TLS_ECHO_BUF    1024
#define TLS_ECHO_CIPHERS "TLS13-CHACHA20-POLY1305-SHA256:" \
                         "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"

enum tls_echo_state {
    TLS_ECHO_IDLE,
    TLS_ECHO_HANDSHAKE,
    TLS_ECHO_DATA
};

int wolfSSL_SetIO_wolfIP_CTX(WOLFSSL_CTX *ctx, struct wolfIP *s);
int wolfSSL_SetIO_wolfIP(WOLFSSL *ssl, int fd);
void wolfSSL_CleanupIO_wolfIP(WOLFSSL *ssl);

static struct wolfIP *tls_stack;
static WOLFSSL_CTX *tls_ctx;
static WOLFSSL *tls_ssl;
static int tls_listen_fd = -1;
static int tls_fd = -1;
static enum tls_echo_state tls_state;
static uint8_t tls_buf[TLS_ECHO_BUF];
static int tls_buf_len;
static int tls_buf_off;

static void tls_echo_drop(const char *why)
{
    if (tls_ssl != NULL) {
        wolfSSL_CleanupIO_wolfIP(tls_ssl);
        wolfSSL_free(tls_ssl);
        tls_ssl = NULL;
    }
    if (tls_fd >= 0) {
        /* EAGAIN when the FIN cannot be queued: reset instead. */
        if (wolfIP_sock_close(tls_stack, tls_fd) < 0)
            (void)wolfIP_sock_abort(tls_stack, tls_fd);
        tls_fd = -1;
    }
    tls_state = TLS_ECHO_IDLE;
    tls_buf_len = 0;
    tls_buf_off = 0;
    printf("TLS: %s\n", why);
}

static int tls_would_block(int ret)
{
    int err = wolfSSL_get_error(tls_ssl, ret);

    return (err == WOLFSSL_ERROR_WANT_READ || err == WOLFSSL_ERROR_WANT_WRITE);
}

int tls_echo_init(struct wolfIP *stack, uint16_t port)
{
    struct wolfIP_sockaddr_in addr;

    tls_stack = stack;
    tls_ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (tls_ctx == NULL)
        return -1;
    if (wolfSSL_CTX_use_certificate_buffer(tls_ctx,
            (const unsigned char *)server_cert_pem, server_cert_pem_len - 1,
            WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_use_PrivateKey_buffer(tls_ctx,
            (const unsigned char *)server_key_pem, server_key_pem_len - 1,
            WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(tls_ctx);
        tls_ctx = NULL;
        return -1;
    }
    /* Without AES hardware ChaCha20-Poly1305 is the fastest suite here. */
    if (wolfSSL_CTX_set_cipher_list(tls_ctx, TLS_ECHO_CIPHERS) !=
            WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(tls_ctx);
        tls_ctx = NULL;
        return -1;
    }
    (void)wolfSSL_SetIO_wolfIP_CTX(tls_ctx, stack);

    tls_listen_fd = wolfIP_sock_socket(stack, AF_INET, IPSTACK_SOCK_STREAM,
        0);
    if (tls_listen_fd < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(port);
    if (wolfIP_sock_bind(stack, tls_listen_fd,
            (struct wolfIP_sockaddr *)&addr, sizeof(addr)) != 0 ||
            wolfIP_sock_listen(stack, tls_listen_fd, 1) != 0) {
        (void)wolfIP_sock_close(stack, tls_listen_fd);
        tls_listen_fd = -1;
        return -1;
    }
    return 0;
}

void tls_echo_poll(void)
{
    int ret;
    int progress;

    if (tls_listen_fd < 0)
        return;
    if (tls_state == TLS_ECHO_IDLE) {
        ret = wolfIP_sock_accept(tls_stack, tls_listen_fd, NULL, NULL);
        if (ret < 0)
            return;
        tls_fd = ret;
        tls_ssl = wolfSSL_new(tls_ctx);
        if (tls_ssl == NULL) {
            tls_echo_drop("out of memory");
            return;
        }
        (void)wolfSSL_SetIO_wolfIP(tls_ssl, tls_fd);
        tls_state = TLS_ECHO_HANDSHAKE;
    }
    if (tls_state == TLS_ECHO_HANDSHAKE) {
        ret = wolfSSL_accept(tls_ssl);
        if (ret != WOLFSSL_SUCCESS) {
            if (!tls_would_block(ret))
                tls_echo_drop("handshake failed");
            return;
        }
        printf("TLS: %s %s\n", wolfSSL_get_version(tls_ssl),
            wolfSSL_get_cipher(tls_ssl));
        tls_state = TLS_ECHO_DATA;
    }
    do {
        progress = 0;
        if (tls_buf_len == 0) {
            ret = wolfSSL_read(tls_ssl, tls_buf, sizeof(tls_buf));
            if (ret > 0) {
                tls_buf_len = ret;
                tls_buf_off = 0;
                progress = 1;
            }
            else if (!tls_would_block(ret)) {
                tls_echo_drop("client closed");
                return;
            }
        }
        if (tls_buf_len > 0) {
            ret = wolfSSL_write(tls_ssl, tls_buf + tls_buf_off,
                tls_buf_len - tls_buf_off);
            if (ret > 0) {
                tls_buf_off += ret;
                if (tls_buf_off >= tls_buf_len)
                    tls_buf_len = 0;
                progress = 1;
            }
            else if (!tls_would_block(ret)) {
                tls_echo_drop("write failed");
                return;
            }
        }
    } while (progress);
}
