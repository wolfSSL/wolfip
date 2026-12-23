/* syscalls.c
 *
 * newlib system calls for the NXP MCXN947 port: the heap, and stubs. The
 * console output is in main.c.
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
#include <sys/stat.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

/* From the SDK linker script */
extern char __HeapBase[];
extern char __HeapLimit[];

void *_sbrk(ptrdiff_t incr)
{
    static uint32_t used;
    const uint32_t size = (uint32_t)__HeapLimit - (uint32_t)__HeapBase;
    char *prev = &__HeapBase[used];

    if ((incr >= 0 && (uint32_t)incr > size - used) ||
            (incr < 0 && 0U - (uint32_t)incr > used)) {
        errno = ENOMEM;
        return (void *)-1;
    }
    used += (uint32_t)incr;
    return prev;
}

int _close(int fd)
{
    (void)fd;
    return -1;
}

int _fstat(int fd, struct stat *st)
{
    (void)fd;
    st->st_mode = S_IFCHR;
    return 0;
}

int _isatty(int fd)
{
    (void)fd;
    return 1;
}

int _lseek(int fd, int offset, int whence)
{
    (void)fd;
    (void)offset;
    (void)whence;
    return 0;
}

int _read(int fd, char *buf, int len)
{
    (void)fd;
    (void)buf;
    (void)len;
    return 0;
}

int _getpid(void)
{
    return 1;
}

int _kill(int pid, int sig)
{
    (void)pid;
    (void)sig;
    errno = EINVAL;
    return -1;
}
