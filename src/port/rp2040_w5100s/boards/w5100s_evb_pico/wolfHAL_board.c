/* wolfHAL_board.c
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * wolfHAL board bring-up for the WIZnet W5100S-EVB-Pico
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

#include <stdint.h>
#include <stddef.h>
#include "wolfHAL_board.h"
#include "rp2040.h"

#define BOARD_PERIPHS (WHAL_RP2040_RESET_IO_BANK0 | \
                       WHAL_RP2040_RESET_PADS_BANK0 | \
                       WHAL_RP2040_RESET_UART0 | \
                       WHAL_RP2040_RESET_SPI0 | \
                       WHAL_RP2040_RESET_TIMER)

/* About 1 ms of crystal startup at 12 MHz, in units of 256 cycles. */
#define XOSC_STARTUP_DELAY  47
/* W5100S RSTn low pulse, then the time before it answers on SPI. */
#define ETH_RESET_PULSE_MS  2
#define ETH_RESET_WAIT_MS   70
/* PL022 divider limits (DDI 0194): CPSR even 2..254, SCR 1..256. */
#define SPI_CPSR_MAX        254UL
#define SPI_SCR_MAX         256UL

/* wolfHAL ticks in microseconds from one register read: every SPI
 * transaction starts a timeout. 32-bit ticks wrap; the timeout arithmetic
 * is modulo 2^32, so a wrap does not end a wait early. */
whal_Timeout g_whalTimeout = {
    .timeoutTicks = 1000000, /* 1 s */
    .GetTick = rp2040_time_us32,
};

/* The Ethernet driver polls through SPI, which restarts its own timeout on
 * every transfer, so the two cannot share one. */
whal_Timeout g_whalEthTimeout = {
    .timeoutTicks = 1000000, /* 1 s */
    .GetTick = rp2040_time_us32,
};

/* Console key polling must not wait: the main loop calls it every pass. */
static whal_Timeout g_noWait = {
    .timeoutTicks = 0,
    .GetTick = rp2040_time_us32,
};

static whal_Pl011_Uart_Cfg g_uartCfg = {
    .ibrd = WHAL_PL011_UART_IBRD(BOARD_SYS_HZ, BOARD_UART_BAUD),
    .fbrd = WHAL_PL011_UART_FBRD(BOARD_SYS_HZ, BOARD_UART_BAUD),
    .lcrH = WHAL_PL011_UART_LCRH_8N1_FIFO,
    .timeout = &g_whalTimeout,
};

static whal_Pl011_Uart_Cfg g_uartPollCfg = {
    .ibrd = WHAL_PL011_UART_IBRD(BOARD_SYS_HZ, BOARD_UART_BAUD),
    .fbrd = WHAL_PL011_UART_FBRD(BOARD_SYS_HZ, BOARD_UART_BAUD),
    .lcrH = WHAL_PL011_UART_LCRH_8N1_FIFO,
    .timeout = &g_noWait,
};

whal_Uart g_whalUart = {
    .base = WHAL_RP2040_UART0_BASE,
    /* .driver: direct API mapping */
    .cfg = &g_uartCfg,
};

/* Same UART0, for whal_Uart_Recv only. */
whal_Uart g_whalUartPoll = {
    .base = WHAL_RP2040_UART0_BASE,
    .cfg = &g_uartPollCfg,
};

whal_Spi g_whalSpi = {
    .base = WHAL_RP2040_SPI0_BASE,
    /* .driver: direct API mapping */
    .cfg = &(whal_Pl022_Spi_Cfg){
        .pclk = BOARD_SYS_HZ,
        .timeout = &g_whalTimeout,
    },
};

/* The W5100S takes SPI mode 0 or 3. */
whal_Spi_ComCfg g_whalEthSpiComCfg = {
    .freq = BOARD_ETH_SPI_HZ,
    .mode = WHAL_SPI_MODE_0,
    .wordSz = 8,
    .dataLines = 1,
};

uint64_t board_get_tick(void)
{
    return rp2040_time_ms();
}

uint32_t board_spi_hz(void)
{
    uint32_t cps;
    uint32_t div = SPI_SCR_MAX;

    for (cps = 2; cps <= SPI_CPSR_MAX; cps += 2) {
        div = (uint32_t)(((uint64_t)BOARD_SYS_HZ +
            (uint64_t)cps * BOARD_ETH_SPI_HZ - 1) /
            ((uint64_t)cps * BOARD_ETH_SPI_HZ));
        if (div == 0)
            div = 1;
        if (div <= SPI_SCR_MAX)
            break;
    }
    if (cps > SPI_CPSR_MAX) {
        cps = SPI_CPSR_MAX;
        div = SPI_SCR_MAX;
    }
    return (uint32_t)(BOARD_SYS_HZ / (cps * div));
}

static whal_Error clocks_init(void)
{
#if BOARD_SYS_MHZ != 12
    /* VCO = 12 MHz * BOARD_SYS_MHZ, then /6 /2. */
    static const whal_Rp2040_Clock_PllCfg pll = {
        .refdiv = 1,
        .fbdiv = BOARD_SYS_MHZ,
        .postdiv1 = 6,
        .postdiv2 = 2,
    };
#endif
    whal_Error err;

    err = whal_Rp2040_Clock_EnableXosc(XOSC_STARTUP_DELAY);
    if (err == WHAL_SUCCESS)
        err = whal_Rp2040_Clock_SetRefClock(WHAL_RP2040_CLOCK_REF_SRC_XOSC);
    /* Off the PLL while it is reprogrammed; wolfBoot may have left clk_sys
     * on it. */
    if (err == WHAL_SUCCESS)
        err = whal_Rp2040_Clock_SetSysClock(WHAL_RP2040_CLOCK_SYS_SRC_REF);
#if BOARD_SYS_MHZ != 12
    if (err == WHAL_SUCCESS)
        err = whal_Rp2040_Clock_EnablePllSys(&pll);
    if (err == WHAL_SUCCESS)
        err = whal_Rp2040_Clock_SetSysClock(WHAL_RP2040_CLOCK_SYS_SRC_PLL_SYS);
#endif
    if (err == WHAL_SUCCESS)
        err = whal_Rp2040_Clock_EnablePeriClock(WHAL_RP2040_CLOCK_PERI_SRC_SYS);
    /* TIMER counts the 1 MHz tick. */
    if (err == WHAL_SUCCESS)
        err = whal_Rp2040_Watchdog_Ext_EnableTick(WHAL_INTERNAL_DEV,
                                                   BOARD_XOSC_HZ);
    if (err == WHAL_SUCCESS)
        err = whal_Rp2040_Clock_EnablePeriph(BOARD_PERIPHS);
    return err;
}

int board_init(void)
{
    whal_Error err;

    err = clocks_init();
    if (err == WHAL_SUCCESS)
        err = whal_Gpio_Init(BOARD_GPIO_DEV);
    if (err == WHAL_SUCCESS)
        err = whal_Uart_Init(BOARD_UART_DEV);
    if (err == WHAL_SUCCESS)
        err = whal_Spi_Init(&g_whalSpi);
    if (err == WHAL_SUCCESS)
        err = whal_Flash_Init(BOARD_FLASH_DEV);
    if (err == WHAL_SUCCESS)
        err = whal_Rng_Init(BOARD_RNG_DEV);
    if (err != WHAL_SUCCESS)
        return (int)err;

    (void)whal_Gpio_Set(BOARD_GPIO_DEV, ETH_RST_PIN, 0);
    rp2040_delay_ms(ETH_RESET_PULSE_MS);
    (void)whal_Gpio_Set(BOARD_GPIO_DEV, ETH_RST_PIN, 1);
    rp2040_delay_ms(ETH_RESET_WAIT_MS);
    err = whal_Eth_Init(BOARD_ETH_DEV);
    if (err == WHAL_SUCCESS)
        err = whal_EthPhy_Init(BOARD_ETH_PHY_DEV);
    return (int)err;
}

#ifdef WOLFBOOT_APP
/* wolfBoot application flash API (libwolfboot.c, TFTP update). */
int hal_flash_write(uint32_t address, const uint8_t *data, int len)
{
    if (len < 0)
        return -1;
    return (whal_Flash_Write(BOARD_FLASH_DEV, address, data, (size_t)len) ==
        WHAL_SUCCESS) ? 0 : -1;
}

int hal_flash_erase(uint32_t address, int len)
{
    if (len <= 0)
        return -1;
    return (whal_Flash_Erase(BOARD_FLASH_DEV, address, (size_t)len) ==
        WHAL_SUCCESS) ? 0 : -1;
}

void hal_flash_unlock(void)
{
}

void hal_flash_lock(void)
{
}
#endif /* WOLFBOOT_APP */
