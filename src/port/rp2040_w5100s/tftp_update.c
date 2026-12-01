/* tftp_update.c - firmware download into the wolfBoot UPDATE partition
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
 * The image is never held in RAM: each TFTP block goes straight to flash,
 * erasing one sector ahead as needed. Nothing here checks the image;
 * wolfBoot verifies its signature before installing it.
 */
#include <stdint.h>
#include <string.h>

#include "config.h"
#include "wolfip.h"
#include "wolftftp.h"
#include "target.h"
#include "hal.h"
#include "wolfboot/wolfboot.h"
#include "tftp_update.h"

#define TFTP_LOCAL_PORT     20100U
#define TFTP_BLKSIZE        1428U
/* A sector erase stalls the main loop for tens of milliseconds, so keep
 * one window of blocks within the W5100S 8 KB receive memory. */
#define TFTP_WINDOWSIZE     4U
#define TFTP_TIMEOUT_S      1U
#define TFTP_RETRIES        5U

static struct wolfIP *tftp_stack;
static struct wolftftp_client tftp_client;
static int tftp_fd = -1;
static int tftp_state = TFTP_UPDATE_IDLE;
static uint32_t tftp_bytes;
static uint32_t tftp_erased_to;
static uint8_t tftp_rx[LINK_MTU];

static int update_open(void *arg, const char *name, int is_write,
    uint32_t *size_hint, void **handle)
{
    (void)arg;
    (void)name;
    (void)size_hint;
    if (!is_write)
        return WOLFTFTP_ERR_UNSUPPORTED;
    tftp_bytes = 0;
    tftp_erased_to = WOLFBOOT_PARTITION_UPDATE_ADDRESS;
    *handle = &tftp_bytes;
    return 0;
}

static int update_write(void *arg, void *handle, uint32_t offset,
    const uint8_t *buf, uint16_t len)
{
    uint32_t addr = WOLFBOOT_PARTITION_UPDATE_ADDRESS + offset;
    uint32_t end = addr + len;

    (void)arg;
    (void)handle;
    /* The last sector holds the wolfBoot partition flags. */
    if (offset != tftp_bytes ||
            offset + len > WOLFBOOT_PARTITION_SIZE - WOLFBOOT_SECTOR_SIZE)
        return WOLFTFTP_ERR_SIZE;
    while (tftp_erased_to < end) {
        if (hal_flash_erase(tftp_erased_to, WOLFBOOT_SECTOR_SIZE) != 0)
            return WOLFTFTP_ERR_IO;
        tftp_erased_to += WOLFBOOT_SECTOR_SIZE;
    }
    if (hal_flash_write(addr, buf, len) != 0)
        return WOLFTFTP_ERR_IO;
    if (memcmp((const void *)(uintptr_t)addr, buf, len) != 0)
        return WOLFTFTP_ERR_VERIFY;
    tftp_bytes += len;
    return 0;
}

static int update_hash(void *arg, void *handle, const uint8_t *buf,
    uint16_t len)
{
    (void)arg;
    (void)handle;
    (void)buf;
    (void)len;
    return 0;
}

static int update_verify(void *arg, void *handle, uint32_t total_size)
{
    (void)arg;
    (void)handle;
    (void)total_size;
    if (tftp_bytes == 0)
        return WOLFTFTP_ERR_VERIFY;
    /* Flags left by an earlier update would be read as this one's. */
    if (hal_flash_erase(WOLFBOOT_PARTITION_UPDATE_ADDRESS +
            WOLFBOOT_PARTITION_SIZE - WOLFBOOT_SECTOR_SIZE,
            WOLFBOOT_SECTOR_SIZE) != 0)
        return WOLFTFTP_ERR_IO;
    wolfBoot_update_trigger();
    return 0;
}

static void update_close(void *arg, void *handle, int status)
{
    (void)arg;
    (void)handle;
    (void)status;
}

static int update_send(void *arg, uint16_t local_port,
    const struct wolftftp_endpoint *remote, const uint8_t *buf, uint16_t len)
{
    struct wolfIP_sockaddr_in dst;
    int ret;

    (void)arg;
    (void)local_port;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = ee16(remote->port);
    dst.sin_addr.s_addr = ee32(remote->ip);
    ret = wolfIP_sock_sendto(tftp_stack, tftp_fd, buf, len, 0,
        (struct wolfIP_sockaddr *)&dst, sizeof(dst));
    if (ret == (int)len)
        return 0;
    return (ret < 0) ? ret : -1;
}

int tftp_update_start(struct wolfIP *stack, ip4 local_ip, ip4 server,
        const char *filename)
{
    struct wolfIP_sockaddr_in addr;
    struct wolftftp_endpoint ep;
    struct wolftftp_transport_ops tx;
    struct wolftftp_io_ops io;
    struct wolftftp_transfer_cfg cfg;
    int ret;

    if (stack == NULL || filename == NULL || tftp_state == TFTP_UPDATE_BUSY)
        return -1;
    /* A fresh socket each time: the address may have changed since the
     * last attempt (static fallback, then a DHCP lease). */
    if (tftp_fd >= 0) {
        (void)wolfIP_sock_close(tftp_stack, tftp_fd);
        tftp_fd = -1;
    }
    tftp_stack = stack;
    tftp_fd = wolfIP_sock_socket(stack, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    if (tftp_fd < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(TFTP_LOCAL_PORT);
    addr.sin_addr.s_addr = ee32(local_ip);
    if (wolfIP_sock_bind(stack, tftp_fd, (struct wolfIP_sockaddr *)&addr,
            sizeof(addr)) != 0) {
        (void)wolfIP_sock_close(stack, tftp_fd);
        tftp_fd = -1;
        return -1;
    }

    memset(&tx, 0, sizeof(tx));
    tx.send = update_send;
    memset(&io, 0, sizeof(io));
    io.open = update_open;
    io.write = update_write;
    io.hash_update = update_hash;
    io.verify = update_verify;
    io.close = update_close;
    memset(&cfg, 0, sizeof(cfg));
    cfg.local_port = TFTP_LOCAL_PORT;
    cfg.blksize = TFTP_BLKSIZE;
    cfg.timeout_s = TFTP_TIMEOUT_S;
    cfg.windowsize = TFTP_WINDOWSIZE;
    cfg.max_retries = TFTP_RETRIES;
    cfg.max_image_size = WOLFBOOT_PARTITION_SIZE - WOLFBOOT_SECTOR_SIZE;
    wolftftp_client_init(&tftp_client, &tx, &io, &cfg);

    ep.ip = server;
    ep.port = WOLFTFTP_PORT;
    ret = wolftftp_client_start_rrq(&tftp_client, &ep, filename);
    if (ret != 0)
        return ret;
    tftp_state = TFTP_UPDATE_BUSY;
    return 0;
}

void tftp_update_poll(uint32_t now_ms)
{
    struct wolfIP_sockaddr_in remote;
    struct wolftftp_endpoint ep;
    socklen_t rlen;
    int n;

    if (tftp_state != TFTP_UPDATE_BUSY)
        return;
    for (;;) {
        rlen = sizeof(remote);
        n = wolfIP_sock_recvfrom(tftp_stack, tftp_fd, tftp_rx,
            sizeof(tftp_rx), 0, (struct wolfIP_sockaddr *)&remote, &rlen);
        if (n <= 0)
            break;
        ep.ip = ee32(remote.sin_addr.s_addr);
        ep.port = ee16(remote.sin_port);
        (void)wolftftp_client_receive(&tftp_client, TFTP_LOCAL_PORT, &ep,
            tftp_rx, (uint16_t)n);
    }
    (void)wolftftp_client_poll(&tftp_client, now_ms);
    if (tftp_client.state == WOLFTFTP_CLIENT_COMPLETE) {
        tftp_state = TFTP_UPDATE_DONE;
    }
    else if (tftp_client.state == WOLFTFTP_CLIENT_ERROR) {
        n = wolftftp_client_status(&tftp_client);
        tftp_state = (n < 0) ? n : -1;
    }
}

int tftp_update_status(void)
{
    return tftp_state;
}

uint32_t tftp_update_bytes(void)
{
    return tftp_bytes;
}
