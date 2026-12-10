/* tftp_update.h - firmware download into the wolfBoot UPDATE partition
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
#ifndef TFTP_UPDATE_H
#define TFTP_UPDATE_H

#include <stdint.h>
#include "wolfip.h"

#define TFTP_UPDATE_IDLE    2
#define TFTP_UPDATE_BUSY    1
#define TFTP_UPDATE_DONE    0

/* Start a TFTP read of filename from server (host byte order), bound to
 * local_ip. Blocks are programmed into the UPDATE partition as they
 * arrive. Returns 0 once the request is sent. */
int tftp_update_start(struct wolfIP *stack, ip4 local_ip, ip4 server,
        const char *filename);

void tftp_update_poll(uint32_t now_ms);

/* TFTP_UPDATE_IDLE, TFTP_UPDATE_BUSY, TFTP_UPDATE_DONE (image stored and
 * wolfBoot told to install it on the next reset) or a negative
 * WOLFTFTP_ERR_ code. */
int tftp_update_status(void);

uint32_t tftp_update_bytes(void);

#endif /* TFTP_UPDATE_H */
