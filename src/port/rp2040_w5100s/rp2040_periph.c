/* rp2040_periph.c - RP2040 console, time, boot ROM and fast memcpy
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
#include <stdint.h>
#include <stddef.h>

#include "wolfHAL_board.h"
#include "rp2040.h"

#define TIMER_TIMERAWH          (RP2040_TIMER_BASE + 0x24UL)
#define TIMER_TIMERAWL          (RP2040_TIMER_BASE + 0x28UL)
#define WATCHDOG_CTRL           (RP2040_WATCHDOG_BASE + 0x00UL)
#define WATCHDOG_LOAD           (RP2040_WATCHDOG_BASE + 0x04UL)
#define WATCHDOG_SCRATCH0       (RP2040_WATCHDOG_BASE + 0x0CUL)
#define WATCHDOG_CTRL_ENABLE    (1UL << 30)
#define WATCHDOG_LOAD_MAX       0x00FFFFFFUL

/* Boot ROM: 16-bit pointers to the function table and its lookup routine. */
#define ROM_FUNC_TABLE_PTR      0x14UL
#define ROM_LOOKUP_PTR          0x18UL
#define ROM_CODE(a, b)          ((uint32_t)(a) | ((uint32_t)(b) << 8))

typedef void *(*rom_lookup_fn)(uint16_t *table, uint32_t code);
typedef void (*rom_usb_boot_fn)(uint32_t gpio_mask, uint32_t disable_mask);

uint64_t rp2040_time_us(void)
{
    uint32_t hi;
    uint32_t lo;
    uint32_t hi2;

    hi = RP2040_REG(TIMER_TIMERAWH);
    for (;;) {
        lo = RP2040_REG(TIMER_TIMERAWL);
        hi2 = RP2040_REG(TIMER_TIMERAWH);
        if (hi == hi2)
            break;
        hi = hi2;
    }
    return ((uint64_t)hi << 32) | lo;
}

uint32_t rp2040_time_us32(void)
{
    return RP2040_REG(TIMER_TIMERAWL);
}

uint64_t rp2040_time_ms(void)
{
    return rp2040_time_us() / 1000ULL;
}

void rp2040_delay_ms(uint32_t ms)
{
    uint64_t end = rp2040_time_us() + (uint64_t)ms * 1000ULL;

    while (rp2040_time_us() < end) {
    }
}

void rp2040_uart_tx(const char *buf, int len)
{
    if (buf == NULL || len <= 0)
        return;
    (void)whal_Uart_Send(&g_whalUart, buf, (size_t)len);
}

int rp2040_uart_getc(void)
{
    uint8_t c;

    if (whal_Uart_Recv(&g_whalUartPoll, &c, 1) != WHAL_SUCCESS)
        return -1;
    return (int)c;
}

int rp2040_rosc_random32(uint32_t *out)
{
    return (whal_Rng_Generate(BOARD_RNG_DEV, out, sizeof(*out)) ==
        WHAL_SUCCESS) ? 0 : -1;
}

/* The C library memcpy and memset for ARMv6-M are byte loops, and copies
 * are a third of the CPU time of a TCP transfer. These work a word at a
 * time; memcpy also does so when source and destination are not aligned
 * alike, which is the usual case for a payload behind a 14-byte Ethernet
 * header (the Cortex-M0+ cannot do unaligned word access). */
typedef uint32_t __attribute__((may_alias)) word_t;
#define WORD_COPY_MIN   16U
#define NO_LIBCALL      __attribute__((optimize("no-tree-loop-distribute-patterns")))

NO_LIBCALL void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    word_t *dw;
    const word_t *sw;
    uint32_t cur;
    uint32_t next;
    unsigned int shift;

    if (n >= WORD_COPY_MIN) {
        while (((uintptr_t)d & 3U) != 0U) {
            *d++ = *s++;
            n--;
        }
        dw = (word_t *)d;
        shift = (unsigned int)((uintptr_t)s & 3U) * 8U;
        if (shift == 0U) {
            sw = (const word_t *)s;
            while (n >= sizeof(word_t)) {
                *dw++ = *sw++;
                n -= sizeof(word_t);
            }
            s = (const uint8_t *)sw;
        }
        else {
            /* Whole aligned source words, shifted into place. A word is
             * only read when at least one of its bytes is wanted. */
            sw = (const word_t *)((uintptr_t)s & ~(uintptr_t)3U);
            cur = *sw++;
            while (n >= sizeof(word_t)) {
                next = *sw++;
                *dw++ = (cur >> shift) | (next << (32U - shift));
                cur = next;
                s += sizeof(word_t);
                n -= sizeof(word_t);
            }
        }
        d = (uint8_t *)dw;
    }
    while (n != 0U) {
        *d++ = *s++;
        n--;
    }
    return dst;
}

NO_LIBCALL void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    word_t *dw;
    uint32_t fill = (uint8_t)c;

    if (n >= WORD_COPY_MIN) {
        fill |= fill << 8;
        fill |= fill << 16;
        while (((uintptr_t)d & 3U) != 0U) {
            *d++ = (uint8_t)c;
            n--;
        }
        dw = (word_t *)d;
        while (n >= sizeof(word_t)) {
            *dw++ = fill;
            n -= sizeof(word_t);
        }
        d = (uint8_t *)dw;
    }
    while (n != 0U) {
        *d++ = (uint8_t)c;
        n--;
    }
    return dst;
}

void *rp2040_rom_func(uint32_t code)
{
    volatile uintptr_t table_ptr = ROM_FUNC_TABLE_PTR;
    volatile uintptr_t lookup_ptr = ROM_LOOKUP_PTR;
    uint16_t *table;
    rom_lookup_fn lookup;

    table = (uint16_t *)(uintptr_t)(*(const uint16_t *)table_ptr);
    lookup = (rom_lookup_fn)(uintptr_t)(*(const uint16_t *)lookup_ptr);
    return lookup(table, code);
}

/* The boot guard in startup.c (NET_CONSOLE builds) arms the watchdog and
 * flags the boot in SCRATCH0; a deliberate reset has to disarm both. */
static void rp2040_watchdog_disarm(void)
{
    RP2040_REG_CLR(WATCHDOG_CTRL) = WATCHDOG_CTRL_ENABLE;
    RP2040_REG(WATCHDOG_SCRATCH0) = 0;
}

void rp2040_watchdog_feed(void)
{
    RP2040_REG(WATCHDOG_LOAD) = WATCHDOG_LOAD_MAX;
}

/* Re-enter the ROM USB mass-storage loader (BOOTSEL) without the button. */
void rp2040_reset_to_usb_boot(void)
{
    rom_usb_boot_fn fn = (rom_usb_boot_fn)rp2040_rom_func(ROM_CODE('U', 'B'));

    rp2040_watchdog_disarm();
    if (fn != NULL)
        fn(0, 0);
}

void rp2040_system_reset(void)
{
    rp2040_watchdog_disarm();
    RP2040_AIRCR = RP2040_AIRCR_SYSRESET;
    for (;;) {
    }
}
