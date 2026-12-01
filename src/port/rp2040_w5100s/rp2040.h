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
#define RP2040_REG_SET(addr)    RP2040_REG((addr) + 0x2000UL)
#define RP2040_REG_CLR(addr)    RP2040_REG((addr) + 0x3000UL)

#define RP2040_XIP_BASE         0x10000000UL
#define RP2040_CLOCKS_BASE      0x40008000UL
#define RP2040_RESETS_BASE      0x4000C000UL
#define RP2040_IO_BANK0_BASE    0x40014000UL
#define RP2040_PADS_BANK0_BASE  0x4001C000UL
#define RP2040_XOSC_BASE        0x40024000UL
#define RP2040_PLL_SYS_BASE     0x40028000UL
#define RP2040_UART0_BASE       0x40034000UL
#define RP2040_SPI0_BASE        0x4003C000UL
#define RP2040_TIMER_BASE       0x40054000UL
#define RP2040_WATCHDOG_BASE    0x40058000UL
#define RP2040_ROSC_BASE        0x40060000UL
#define RP2040_SIO_BASE         0xD0000000UL
#define RP2040_PPB_BASE         0xE0000000UL

#define RP2040_RESET_IO_BANK0   (1UL << 5)
#define RP2040_RESET_PADS_BANK0 (1UL << 8)
#define RP2040_RESET_PLL_SYS    (1UL << 12)
#define RP2040_RESET_SPI0       (1UL << 16)
#define RP2040_RESET_TIMER      (1UL << 21)
#define RP2040_RESET_UART0      (1UL << 22)

#define RP2040_GPIO_FUNC_SPI    1U
#define RP2040_GPIO_FUNC_UART   2U
#define RP2040_GPIO_FUNC_SIO    5U

#define RP2040_AIRCR            RP2040_REG(RP2040_PPB_BASE + 0xED0CUL)
#define RP2040_AIRCR_SYSRESET   0x05FA0004UL

void rp2040_reset_hold(uint32_t bits);
void rp2040_reset_release(uint32_t bits);

void rp2040_clocks_init(void);
uint64_t rp2040_time_us(void);
uint64_t rp2040_time_ms(void);
void rp2040_delay_ms(uint32_t ms);

void rp2040_gpio_function(unsigned int pin, unsigned int func);
void rp2040_gpio_output(unsigned int pin, int level);
void rp2040_gpio_input(unsigned int pin);
void rp2040_gpio_set(unsigned int pin, int level);
int rp2040_gpio_get(unsigned int pin);

void rp2040_uart_init(void);
/* NET_CONSOLE builds keep the last console text in RAM (syscalls.c). */
#define CONSOLE_LOG_SIZE        4096U
extern char console_log[CONSOLE_LOG_SIZE];
extern unsigned int console_log_len;
void rp2040_uart_tx(const char *buf, int len);
int rp2040_uart_getc(void);

uint32_t rp2040_spi_init(uint32_t hz);
void rp2040_spi_xfer(const uint8_t *tx, uint8_t *rx, uint32_t len);

uint32_t rp2040_rosc_random32(void);
/* Boot ROM function lookup by two-character code; NULL if absent. */
void *rp2040_rom_func(uint32_t code);
/* XIP flash to quad continuous read at clk_sys / baud_div; 0 on success. */
int rp2040_xip_quad(uint32_t baud_div);
void rp2040_reset_to_usb_boot(void);
void rp2040_system_reset(void);
void rp2040_watchdog_feed(void);

#endif /* WOLFIP_RP2040_H */
