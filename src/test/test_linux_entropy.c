/* test_linux_entropy.c
 *
 * Copyright (C) 2027 wolfSSL Inc.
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

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "wolfip.h"

/* Exercise the linked network adapter without opening a device. */
static const uint32_t sample = 0x12345678;
static int inject_error;
static int error_injected;

int __wrap_getentropy(void *buf, size_t len)
{
    if (len != sizeof(sample) || error_injected) {
        fprintf(stderr, "Unexpected entropy request\n");
        exit(EXIT_FAILURE);
    }
    if (inject_error) {
        error_injected = 1;
        errno = EIO;
        return -1;
    }
    memcpy(buf, &sample, len);
    return 0;
}

/* Only an abort following the injected error is a pass. */
void __wrap_abort(void)
{
    exit(error_injected ? EXIT_SUCCESS : EXIT_FAILURE);
}

int main(void)
{
    if (wolfIP_getrandom() != sample) {
        fprintf(stderr, "Incorrect random word\n");
        return EXIT_FAILURE;
    }
    inject_error = 1;
    (void)wolfIP_getrandom();
    fprintf(stderr, "wolfIP_getrandom returned after an entropy error\n");
    return EXIT_FAILURE;
}
