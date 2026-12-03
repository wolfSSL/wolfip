/* rp2040_clocks.c - RP2040 resets, clock tree, microsecond timer and GPIO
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

#include "board.h"
#include "rp2040.h"

#define RESETS_RESET            (RP2040_RESETS_BASE + 0x00UL)
#define RESETS_RESET_DONE       (RP2040_RESETS_BASE + 0x08UL)

#define CLK_REF_CTRL            (RP2040_CLOCKS_BASE + 0x30UL)
#define CLK_REF_SELECTED        (RP2040_CLOCKS_BASE + 0x38UL)
#define CLK_SYS_CTRL            (RP2040_CLOCKS_BASE + 0x3CUL)
#define CLK_SYS_SELECTED        (RP2040_CLOCKS_BASE + 0x44UL)
#define CLK_PERI_CTRL           (RP2040_CLOCKS_BASE + 0x48UL)
#define CLK_REF_SRC_XOSC        2UL
#define CLK_SYS_SRC_AUX         1UL
#define CLK_PERI_ENABLE         (1UL << 11)

#define XOSC_CTRL               (RP2040_XOSC_BASE + 0x00UL)
#define XOSC_STATUS             (RP2040_XOSC_BASE + 0x04UL)
#define XOSC_STARTUP            (RP2040_XOSC_BASE + 0x0CUL)
#define XOSC_CTRL_ENABLE        (0xFABUL << 12)
#define XOSC_CTRL_1_15MHZ       0xAA0UL
#define XOSC_STATUS_STABLE      (1UL << 31)
/* Startup delay in units of 256 crystal cycles: about 1 ms at 12 MHz. */
#define XOSC_STARTUP_DELAY      47UL

#define PLL_CS                  (RP2040_PLL_SYS_BASE + 0x00UL)
#define PLL_PWR                 (RP2040_PLL_SYS_BASE + 0x04UL)
#define PLL_FBDIV_INT           (RP2040_PLL_SYS_BASE + 0x08UL)
#define PLL_PRIM                (RP2040_PLL_SYS_BASE + 0x0CUL)
#define PLL_CS_LOCK             (1UL << 31)
#define PLL_PWR_PD              (1UL << 0)
#define PLL_PWR_POSTDIVPD       (1UL << 3)
#define PLL_PWR_VCOPD           (1UL << 5)
/* VCO = 12 MHz * BOARD_SYS_MHZ, then /6 /2, so clk_sys = BOARD_SYS_MHZ. */
#define PLL_POSTDIV1            6UL
#define PLL_POSTDIV2            2UL

#define WATCHDOG_TICK           (RP2040_WATCHDOG_BASE + 0x2CUL)
#define WATCHDOG_TICK_ENABLE    (1UL << 9)

#define TIMER_TIMERAWH          (RP2040_TIMER_BASE + 0x24UL)
#define TIMER_TIMERAWL          (RP2040_TIMER_BASE + 0x28UL)

#define SIO_GPIO_IN             (RP2040_SIO_BASE + 0x04UL)
#define SIO_GPIO_OUT_SET        (RP2040_SIO_BASE + 0x14UL)
#define SIO_GPIO_OUT_CLR        (RP2040_SIO_BASE + 0x18UL)
#define SIO_GPIO_OE_SET         (RP2040_SIO_BASE + 0x24UL)
#define SIO_GPIO_OE_CLR         (RP2040_SIO_BASE + 0x28UL)
#define IO_BANK0_GPIO_CTRL(n)   (RP2040_IO_BANK0_BASE + 0x04UL + (n) * 8UL)
#define PADS_BANK0_GPIO(n)      (RP2040_PADS_BANK0_BASE + 0x04UL + (n) * 4UL)
#define PAD_OD                  (1UL << 7)
#define PAD_IE                  (1UL << 6)

#define CLOCK_WAIT_SPINS        2000000UL

#if (BOARD_SYS_MHZ != 12) && ((BOARD_SYS_MHZ < 63) || (BOARD_SYS_MHZ > 133))
#error "BOARD_SYS_MHZ must be 12 or 63..133 (PLL VCO range 750..1600 MHz)"
#endif

/* Bounded so a bad clock setting leaves a slow but running core. */
static int wait_bits(uint32_t addr, uint32_t mask)
{
    uint32_t spins;

    for (spins = 0; spins < CLOCK_WAIT_SPINS; spins++) {
        if ((RP2040_REG(addr) & mask) == mask)
            return 1;
    }
    return 0;
}

void rp2040_reset_hold(uint32_t bits)
{
    RP2040_REG_SET(RESETS_RESET) = bits;
}

void rp2040_reset_release(uint32_t bits)
{
    RP2040_REG_CLR(RESETS_RESET) = bits;
    (void)wait_bits(RESETS_RESET_DONE, bits);
}

void rp2040_clocks_init(void)
{
    RP2040_REG(XOSC_STARTUP) = XOSC_STARTUP_DELAY;
    RP2040_REG(XOSC_CTRL) = XOSC_CTRL_ENABLE | XOSC_CTRL_1_15MHZ;
    if (!wait_bits(XOSC_STATUS, XOSC_STATUS_STABLE))
        return;

    /* Park clk_sys on clk_ref (crystal) before the PLL is touched; a
     * bootloader may have left it on the PLL. */
    RP2040_REG(CLK_REF_CTRL) = CLK_REF_SRC_XOSC;
    (void)wait_bits(CLK_REF_SELECTED, 1UL << CLK_REF_SRC_XOSC);
    RP2040_REG_CLR(CLK_SYS_CTRL) = CLK_SYS_SRC_AUX;
    (void)wait_bits(CLK_SYS_SELECTED, 1UL << 0);

#if BOARD_SYS_MHZ != 12
    rp2040_reset_hold(RP2040_RESET_PLL_SYS);
    rp2040_reset_release(RP2040_RESET_PLL_SYS);
    RP2040_REG(PLL_CS) = 1UL;
    RP2040_REG(PLL_FBDIV_INT) = (uint32_t)BOARD_SYS_MHZ;
    RP2040_REG_CLR(PLL_PWR) = PLL_PWR_PD | PLL_PWR_VCOPD;
    if (wait_bits(PLL_CS, PLL_CS_LOCK)) {
        RP2040_REG(PLL_PRIM) = (PLL_POSTDIV1 << 16) | (PLL_POSTDIV2 << 12);
        RP2040_REG_CLR(PLL_PWR) = PLL_PWR_POSTDIVPD;
        /* AUXSRC 0 = PLL_SYS, then switch the glitchless mux to it. */
        RP2040_REG(CLK_SYS_CTRL) = 0UL;
        RP2040_REG(CLK_SYS_CTRL) = CLK_SYS_SRC_AUX;
        (void)wait_bits(CLK_SYS_SELECTED, 1UL << CLK_SYS_SRC_AUX);
    }
#endif

    /* clk_peri follows clk_sys (AUXSRC 0). */
    RP2040_REG(CLK_PERI_CTRL) = 0UL;
    RP2040_REG(CLK_PERI_CTRL) = CLK_PERI_ENABLE;

    /* TIMER counts the watchdog tick: clk_ref / 12 = 1 MHz. */
    RP2040_REG(WATCHDOG_TICK) = WATCHDOG_TICK_ENABLE |
        (uint32_t)(BOARD_XOSC_HZ / 1000000UL);
    rp2040_reset_release(RP2040_RESET_TIMER | RP2040_RESET_IO_BANK0 |
        RP2040_RESET_PADS_BANK0);
}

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

void rp2040_gpio_function(unsigned int pin, unsigned int func)
{
    /* Input enabled, output driver not disabled. */
    RP2040_REG_SET(PADS_BANK0_GPIO(pin)) = PAD_IE;
    RP2040_REG_CLR(PADS_BANK0_GPIO(pin)) = PAD_OD;
    RP2040_REG(IO_BANK0_GPIO_CTRL(pin)) = func;
}

void rp2040_gpio_set(unsigned int pin, int level)
{
    if (level)
        RP2040_REG(SIO_GPIO_OUT_SET) = 1UL << pin;
    else
        RP2040_REG(SIO_GPIO_OUT_CLR) = 1UL << pin;
}

void rp2040_gpio_output(unsigned int pin, int level)
{
    rp2040_gpio_set(pin, level);
    RP2040_REG(SIO_GPIO_OE_SET) = 1UL << pin;
    rp2040_gpio_function(pin, RP2040_GPIO_FUNC_SIO);
}

void rp2040_gpio_input(unsigned int pin)
{
    RP2040_REG(SIO_GPIO_OE_CLR) = 1UL << pin;
    rp2040_gpio_function(pin, RP2040_GPIO_FUNC_SIO);
}

int rp2040_gpio_get(unsigned int pin)
{
    return (RP2040_REG(SIO_GPIO_IN) & (1UL << pin)) != 0UL;
}
