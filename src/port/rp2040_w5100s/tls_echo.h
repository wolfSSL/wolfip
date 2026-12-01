/* tls_echo.h - polled TLS 1.3 echo server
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
#ifndef TLS_ECHO_H
#define TLS_ECHO_H

#include <stdint.h>
#include "wolfip.h"

/* One client at a time. Returns 0 when listening. */
int tls_echo_init(struct wolfIP *stack, uint16_t port);

/* Call from the main loop. */
void tls_echo_poll(void);

#endif /* TLS_ECHO_H */
