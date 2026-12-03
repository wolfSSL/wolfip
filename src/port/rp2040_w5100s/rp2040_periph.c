/* rp2040_periph.c - RP2040 UART0 console, SPI0 master, ROSC and boot ROM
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

#include "board.h"
#include "rp2040.h"

/* PL011 UART. */
#define UART_DR                 (RP2040_UART0_BASE + 0x00UL)
#define UART_FR                 (RP2040_UART0_BASE + 0x18UL)
#define UART_IBRD               (RP2040_UART0_BASE + 0x24UL)
#define UART_FBRD               (RP2040_UART0_BASE + 0x28UL)
#define UART_LCR_H              (RP2040_UART0_BASE + 0x2CUL)
#define UART_CR                 (RP2040_UART0_BASE + 0x30UL)
#define UART_FR_RXFE            (1UL << 4)
#define UART_FR_TXFF            (1UL << 5)
#define UART_LCR_H_8N1_FIFO     ((3UL << 5) | (1UL << 4))
#define UART_CR_ENABLE          ((1UL << 0) | (1UL << 8) | (1UL << 9))

/* PL022 SPI. */
#define SPI_CR0                 (RP2040_SPI0_BASE + 0x00UL)
#define SPI_CR1                 (RP2040_SPI0_BASE + 0x04UL)
#define SPI_DR                  (RP2040_SPI0_BASE + 0x08UL)
#define SPI_SR                  (RP2040_SPI0_BASE + 0x0CUL)
#define SPI_CPSR                (RP2040_SPI0_BASE + 0x10UL)
#define SPI_CR0_8BIT            7UL
#define SPI_CR0_SCR_SHIFT       8
#define SPI_CR1_SSE             (1UL << 1)
#define SPI_ICR                 (RP2040_SPI0_BASE + 0x20UL)
#define SPI_SR_TNF              (1UL << 1)
#define SPI_SR_RNE              (1UL << 2)
#define SPI_SR_BSY              (1UL << 4)
#define SPI_ICR_RORIC           (1UL << 0)
#define SPI_FIFO_DEPTH          8U
#define SPI_CPSR_MAX            254UL
#define SPI_SCR_MAX             256UL

#define ROSC_RANDOMBIT          (RP2040_ROSC_BASE + 0x1CUL)

#define WATCHDOG_CTRL           (RP2040_WATCHDOG_BASE + 0x00UL)
#define WATCHDOG_LOAD           (RP2040_WATCHDOG_BASE + 0x04UL)
#define WATCHDOG_SCRATCH0       (RP2040_WATCHDOG_BASE + 0x0CUL)
#define WATCHDOG_CTRL_ENABLE    (1UL << 30)
#define WATCHDOG_LOAD_MAX       0x00FFFFFFUL

/* Boot ROM: 16-bit pointers to the function table and to the lookup
 * routine, and the two-character code of reset_to_usb_boot(). */
#define ROM_FUNC_TABLE_PTR      0x14UL
#define ROM_LOOKUP_PTR          0x18UL
#define ROM_CODE(a, b)          ((uint32_t)(a) | ((uint32_t)(b) << 8))

typedef void *(*rom_lookup_fn)(uint16_t *table, uint32_t code);
typedef void (*rom_usb_boot_fn)(uint32_t gpio_mask, uint32_t disable_mask);

void rp2040_uart_init(void)
{
    uint32_t div;

    rp2040_reset_hold(RP2040_RESET_UART0);
    rp2040_reset_release(RP2040_RESET_UART0);
    rp2040_gpio_function(BOARD_UART_TX_PIN, RP2040_GPIO_FUNC_UART);
    rp2040_gpio_function(BOARD_UART_RX_PIN, RP2040_GPIO_FUNC_UART);

    /* Divisor in 1/128 steps, rounded to the 6-bit fraction. */
    div = (uint32_t)(((uint64_t)BOARD_SYS_HZ * 8U) / BOARD_UART_BAUD);
    RP2040_REG(UART_CR) = 0;
    RP2040_REG(UART_IBRD) = div >> 7;
    RP2040_REG(UART_FBRD) = ((div & 0x7FUL) + 1UL) >> 1;
    RP2040_REG(UART_LCR_H) = UART_LCR_H_8N1_FIFO;
    RP2040_REG(UART_CR) = UART_CR_ENABLE;
}

void rp2040_uart_tx(const char *buf, int len)
{
    int i;

    if (buf == NULL)
        return;
    for (i = 0; i < len; i++) {
        while ((RP2040_REG(UART_FR) & UART_FR_TXFF) != 0UL) {
        }
        RP2040_REG(UART_DR) = (uint8_t)buf[i];
    }
}

int rp2040_uart_getc(void)
{
    if ((RP2040_REG(UART_FR) & UART_FR_RXFE) != 0UL)
        return -1;
    return (int)(RP2040_REG(UART_DR) & 0xFFUL);
}

/* SPI mode 0, 8-bit, CS driven by the caller as a GPIO. Returns the bit
 * rate actually selected, which never exceeds hz. */
uint32_t rp2040_spi_init(uint32_t hz)
{
    uint32_t cps;
    uint32_t scr = SPI_SCR_MAX;

    rp2040_reset_hold(RP2040_RESET_SPI0);
    rp2040_reset_release(RP2040_RESET_SPI0);

    /* bit rate = clk_peri / (CPSR * SCR), CPSR even. */
    for (cps = 2; cps <= SPI_CPSR_MAX; cps += 2) {
        scr = (uint32_t)((BOARD_SYS_HZ + (uint64_t)cps * hz - 1U) /
            ((uint64_t)cps * hz));
        if (scr == 0U)
            scr = 1;
        if (scr <= SPI_SCR_MAX)
            break;
    }
    if (cps > SPI_CPSR_MAX) {
        cps = SPI_CPSR_MAX;
        scr = SPI_SCR_MAX;
    }
    RP2040_REG(SPI_CPSR) = cps;
    RP2040_REG(SPI_CR0) = SPI_CR0_8BIT | ((scr - 1U) << SPI_CR0_SCR_SHIFT);
    RP2040_REG(SPI_CR1) = SPI_CR1_SSE;

    rp2040_gpio_function(BOARD_ETH_MISO_PIN, RP2040_GPIO_FUNC_SPI);
    rp2040_gpio_function(BOARD_ETH_SCK_PIN, RP2040_GPIO_FUNC_SPI);
    rp2040_gpio_function(BOARD_ETH_MOSI_PIN, RP2040_GPIO_FUNC_SPI);
    return (uint32_t)(BOARD_SYS_HZ / (cps * scr));
}

void rp2040_spi_xfer(const uint8_t *tx, uint8_t *rx, uint32_t len)
{
    volatile uint32_t *dr = &RP2040_REG(SPI_DR);
    volatile uint32_t *sr = &RP2040_REG(SPI_SR);
    uint32_t sent = 0;
    uint32_t got = 0;

    if (rx == NULL) {
        /* Write only: fill the FIFO as fast as it drains, then throw away
         * what was clocked in (a receive overrun here is harmless). */
        for (sent = 0; sent < len; sent++) {
            while ((*sr & SPI_SR_TNF) == 0UL) {
            }
            *dr = (tx != NULL) ? tx[sent] : 0U;
        }
        while ((*sr & SPI_SR_BSY) != 0UL) {
        }
        while ((*sr & SPI_SR_RNE) != 0UL)
            (void)*dr;
        RP2040_REG(SPI_ICR) = SPI_ICR_RORIC;
        return;
    }
    while (got < len) {
        /* With fewer than a FIFO of replies outstanding the TX FIFO has
         * room and the RX FIFO cannot overrun. */
        if (sent < len && (sent - got) < SPI_FIFO_DEPTH) {
            *dr = (tx != NULL) ? tx[sent] : 0U;
            sent++;
        }
        if ((*sr & SPI_SR_RNE) != 0UL)
            rx[got++] = (uint8_t)*dr;
    }
}

/* Ring oscillator jitter, one bit per read. Good enough for TCP sequence
 * numbers and DHCP transaction IDs; not a certified entropy source. */
uint32_t rp2040_rosc_random32(void)
{
    uint32_t v = 0;
    int i;

    for (i = 0; i < 32; i++)
        v = (v << 1) | (RP2040_REG(ROSC_RANDOMBIT) & 1UL);
    return v;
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
