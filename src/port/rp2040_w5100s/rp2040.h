/* rp2040.h - RP2040 registers and bare-metal helpers used by this port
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
#ifndef WOLFIP_RP2040_H
#define WOLFIP_RP2040_H

#include <stdint.h>

#define RP2040_REG(addr)        (*(volatile uint32_t *)(addr))
/* Every APB register has atomic set and clear aliases. */
#define RP2040_REG_CLR(addr)    RP2040_REG((addr) + 0x3000UL)

#define RP2040_TIMER_BASE       0x40054000UL
#define RP2040_WATCHDOG_BASE    0x40058000UL
#define RP2040_PPB_BASE         0xE0000000UL

#define RP2040_AIRCR            RP2040_REG(RP2040_PPB_BASE + 0xED0CUL)
#define RP2040_AIRCR_SYSRESET   0x05FA0004UL

uint64_t rp2040_time_us(void);
/* Low word of the 1 MHz TIMER: one register read, wraps every 71 min. */
uint32_t rp2040_time_us32(void);
uint64_t rp2040_time_ms(void);
void rp2040_delay_ms(uint32_t ms);

/* NET_CONSOLE builds keep the last console text in RAM (syscalls.c). */
#define CONSOLE_LOG_SIZE        4096U
extern char console_log[CONSOLE_LOG_SIZE];
extern unsigned int console_log_len;
void rp2040_uart_tx(const char *buf, int len);
int rp2040_uart_getc(void);

/* 32 ring oscillator bits; 0, or -1 if the bit stream is stuck. */
int rp2040_rosc_random32(uint32_t *out);
/* Boot ROM function lookup by two-character code; NULL if absent. */
void *rp2040_rom_func(uint32_t code);
void rp2040_reset_to_usb_boot(void);
void rp2040_system_reset(void);
void rp2040_watchdog_feed(void);

#endif /* WOLFIP_RP2040_H */
