/* startup.c - RP2040 Cortex-M0+ reset handler and vector table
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

extern uint32_t _sidata;
extern uint32_t _sdata;
extern uint32_t _edata;
extern uint32_t _sbss;
extern uint32_t _ebss;
extern unsigned long _estack;
extern void __libc_init_array(void);

int main(void);

#ifdef NET_CONSOLE
/* Boot guard for bring-up on a board with no console. A flag in a watchdog
 * scratch register is set here and only cleared by a deliberate reset, and
 * the watchdog is armed. A crash or hang therefore ends in a watchdog
 * reset, the flag is still set on the way back up, and the image hands
 * over to the boot ROM USB loader instead of running again. It runs before
 * .data is copied, so it uses no variables and no code outside this file.
 */
#define GUARD_REG(addr)         (*(volatile uint32_t *)(addr))
#define GUARD_WATCHDOG_CTRL     0x40058000UL
#define GUARD_WATCHDOG_LOAD     0x40058004UL
#define GUARD_WATCHDOG_SCRATCH0 0x4005800CUL
#define GUARD_WATCHDOG_TICK     0x4005802CUL
#define GUARD_PSM_WDSEL         0x40010008UL
#define GUARD_MAGIC             0x774F4C46UL
#define GUARD_CTRL_ENABLE       (1UL << 30)
#define GUARD_CTRL_PAUSE_DBG    (7UL << 24)
/* Everything except the oscillators is reset by the watchdog. */
#define GUARD_PSM_ALL           0x0001FFFCUL
#define GUARD_TICK_12MHZ        ((1UL << 9) | 12UL)
#define GUARD_LOAD_MAX          0x00FFFFFFUL

typedef void *(*guard_lookup_fn)(uint16_t *table, uint32_t code);
typedef void (*guard_usb_boot_fn)(uint32_t gpio_mask, uint32_t disable_mask);

static void boot_guard(void)
{
    volatile uintptr_t table_ptr = 0x14UL;
    volatile uintptr_t lookup_ptr = 0x18UL;
    guard_lookup_fn lookup;
    guard_usb_boot_fn usb_boot;

    if (GUARD_REG(GUARD_WATCHDOG_SCRATCH0) == GUARD_MAGIC) {
        GUARD_REG(GUARD_WATCHDOG_SCRATCH0) = 0;
        lookup = (guard_lookup_fn)(uintptr_t)(*(const uint16_t *)lookup_ptr);
        usb_boot = (guard_usb_boot_fn)lookup(
            (uint16_t *)(uintptr_t)(*(const uint16_t *)table_ptr),
            (uint32_t)'U' | ((uint32_t)'B' << 8));
        usb_boot(0, 0);
    }
    GUARD_REG(GUARD_WATCHDOG_SCRATCH0) = GUARD_MAGIC;
    GUARD_REG(GUARD_PSM_WDSEL) = GUARD_PSM_ALL;
    GUARD_REG(GUARD_WATCHDOG_TICK) = GUARD_TICK_12MHZ;
    GUARD_REG(GUARD_WATCHDOG_LOAD) = GUARD_LOAD_MAX;
    GUARD_REG(GUARD_WATCHDOG_CTRL) = GUARD_CTRL_ENABLE | GUARD_CTRL_PAUSE_DBG;
}
#endif /* NET_CONSOLE */

/* The copy loops must stay loops: turned into memcpy/memset calls they
 * could run code that lives in the RAM being initialized. */
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void Reset_Handler(void)
{
    uint32_t *src;
    uint32_t *dst;

#ifdef NET_CONSOLE
    boot_guard();
#endif
    src = &_sidata;
    for (dst = &_sdata; dst < &_edata; )
        *dst++ = *src++;
    for (dst = &_sbss; dst < &_ebss; )
        *dst++ = 0U;
    __libc_init_array();
    (void)main();
    while (1) {
    }
}

static void default_handler(void)
{
    while (1) {
    }
}

void NMI_Handler(void)       __attribute__((weak, alias("default_handler")));
void HardFault_Handler(void) __attribute__((weak, alias("default_handler")));
void SVC_Handler(void)       __attribute__((weak, alias("default_handler")));
void PendSV_Handler(void)    __attribute__((weak, alias("default_handler")));
void SysTick_Handler(void)   __attribute__((weak, alias("default_handler")));

/* RP2040 has 26 interrupt lines; the M0+ NVIC provides 32. */
__attribute__((section(".isr_vector"), used))
const uint32_t vector_table[16 + 32] = {
    [0]  = (uint32_t)&_estack,
    [1]  = (uint32_t)&Reset_Handler,
    [2]  = (uint32_t)&NMI_Handler,
    [3]  = (uint32_t)&HardFault_Handler,
    [11] = (uint32_t)&SVC_Handler,
    [14] = (uint32_t)&PendSV_Handler,
    [15] = (uint32_t)&SysTick_Handler,
    [16 ... 47] = (uint32_t)&default_handler
};
