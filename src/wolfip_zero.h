/* wolfip_zero.h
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

#ifndef WOLFIP_ZERO_H
#define WOLFIP_ZERO_H

#include <stddef.h>

/* wc_ForceZero() is missing from older wolfSSL releases such as 5.6.6. */
static inline void wolfIP_force_zero(void *mem, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)mem;

    while (len-- > 0U)
        *p++ = 0;
}

#endif /* WOLFIP_ZERO_H */
