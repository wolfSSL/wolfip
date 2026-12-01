/* syscalls.c - newlib stubs for the W5100S-EVB-Pico port
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfIP TCP/IP stack.
 *
 * wolfIP is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 */
#include <sys/stat.h>
#include <sys/time.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include <string.h>

#include "rp2040.h"

extern char _heap_start;
extern char _heap_limit;

static char *heap_end;

#ifdef NET_CONSOLE
/* Console text is also kept here, for a board with no UART adapter; the
 * network console returns it. The oldest text is dropped when full. */
char console_log[CONSOLE_LOG_SIZE];
unsigned int console_log_len;
#endif

int _write(int file, const char *ptr, int len)
{
#ifdef NET_CONSOLE
    unsigned int n = (unsigned int)len;

    if (n > sizeof(console_log)) {
        ptr += n - sizeof(console_log);
        n = sizeof(console_log);
    }
    if (console_log_len + n > sizeof(console_log)) {
        unsigned int drop = console_log_len + n - sizeof(console_log);

        memmove(console_log, console_log + drop, console_log_len - drop);
        console_log_len -= drop;
    }
    memcpy(console_log + console_log_len, ptr, n);
    console_log_len += n;
    ptr -= (unsigned int)len - n;
#endif
    (void)file;
    rp2040_uart_tx(ptr, len);
    return len;
}

int _close(int file)
{
    (void)file;
    return -1;
}

int _fstat(int file, struct stat *st)
{
    (void)file;
    if (st == NULL) {
        errno = EINVAL;
        return -1;
    }
    st->st_mode = S_IFCHR;
    return 0;
}

int _isatty(int file)
{
    (void)file;
    return 1;
}

int _lseek(int file, int ptr, int dir)
{
    (void)file;
    (void)ptr;
    (void)dir;
    return 0;
}

int _read(int file, char *ptr, int len)
{
    (void)file;
    (void)ptr;
    (void)len;
    return 0;
}

void *_sbrk(ptrdiff_t incr)
{
    char *prev;

    if (heap_end == NULL)
        heap_end = &_heap_start;
    prev = heap_end;
    if ((heap_end + incr) >= &_heap_limit ||
            (incr < 0 && (heap_end + incr) < &_heap_start)) {
        errno = ENOMEM;
        return (void *)-1;
    }
    heap_end += incr;
    return prev;
}

int _gettimeofday(struct timeval *tv, void *tzvp)
{
    uint64_t us;

    (void)tzvp;
    if (tv == NULL) {
        errno = EINVAL;
        return -1;
    }
    us = rp2040_time_us();
    tv->tv_sec = (time_t)(us / 1000000ULL);
    tv->tv_usec = (suseconds_t)(us % 1000000ULL);
    return 0;
}

void _exit(int status)
{
    (void)status;
    while (1) {
    }
}

int _kill(int pid, int sig)
{
    (void)pid;
    (void)sig;
    errno = EINVAL;
    return -1;
}

int _getpid(void)
{
    return 1;
}

void _init(void)
{
}

void _fini(void)
{
}
