/* rp2040_flash.c - RP2040 QSPI flash erase and program for wolfBoot updates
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
 *
 * The flash the code runs from is the flash being written, so the one
 * routine that takes it out of XIP mode lives in RAM and calls only boot
 * ROM routines and a RAM copy of the second-stage boot.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "rp2040.h"

#define FLASH_PAGE_SIZE     0x100UL
#define FLASH_SECTOR_SIZE   0x1000UL
#define FLASH_BLOCK_SIZE    0x10000UL
#define FLASH_BLOCK_ERASE   0xD8U
#define BOOT2_SIZE          0x100UL
#define ROM_CODE(a, b)      ((uint32_t)(a) | ((uint32_t)(b) << 8))

#define RAMCODE __attribute__((used, noinline, section(".ramcode"), long_call))

typedef void (*rom_void_fn)(void);
typedef void (*rom_erase_fn)(uint32_t off, uint32_t count,
    uint32_t block_size, uint8_t block_cmd);
typedef void (*rom_program_fn)(uint32_t off, const uint8_t *data,
    uint32_t count);

static rom_void_fn rom_connect_internal_flash;
static rom_void_fn rom_flash_exit_xip;
static rom_erase_fn rom_flash_range_erase;
static rom_program_fn rom_flash_range_program;
static rom_void_fn rom_flash_flush_cache;
static uint32_t boot2_copy[BOOT2_SIZE / sizeof(uint32_t)];
static uint8_t flash_buf[FLASH_SECTOR_SIZE];
static int flash_ready;

static int flash_setup(void)
{
    if (flash_ready)
        return 0;
    rom_connect_internal_flash =
        (rom_void_fn)rp2040_rom_func(ROM_CODE('I', 'F'));
    rom_flash_exit_xip = (rom_void_fn)rp2040_rom_func(ROM_CODE('E', 'X'));
    rom_flash_range_erase =
        (rom_erase_fn)rp2040_rom_func(ROM_CODE('R', 'E'));
    rom_flash_range_program =
        (rom_program_fn)rp2040_rom_func(ROM_CODE('R', 'P'));
    rom_flash_flush_cache = (rom_void_fn)rp2040_rom_func(ROM_CODE('F', 'C'));
    if (rom_connect_internal_flash == NULL || rom_flash_exit_xip == NULL ||
            rom_flash_range_erase == NULL ||
            rom_flash_range_program == NULL ||
            rom_flash_flush_cache == NULL)
        return -1;
    /* The second-stage boot at the start of flash (wolfBoot's, under
     * wolfBoot) puts the flash back into XIP mode when called. */
    memcpy(boot2_copy, (const void *)RP2040_XIP_BASE, sizeof(boot2_copy));
    flash_ready = 1;
    return 0;
}

/* data == NULL erases [off, off + len), otherwise programs len bytes.
 * Nothing in flash may be touched between exit_xip and the boot2 call. */
static void RAMCODE flash_op(uint32_t off, const uint8_t *data, uint32_t len)
{
    rom_void_fn enter_xip = (rom_void_fn)((uintptr_t)boot2_copy | 1U);
    uint32_t primask;

    __asm__ volatile("mrs %0, primask" : "=r"(primask));
    __asm__ volatile("cpsid i");
    rom_connect_internal_flash();
    rom_flash_exit_xip();
    if (data == NULL)
        rom_flash_range_erase(off, len, FLASH_BLOCK_SIZE, FLASH_BLOCK_ERASE);
    else
        rom_flash_range_program(off, data, len);
    rom_flash_flush_cache();
    enter_xip();
#ifdef XIP_QUAD
    (void)rp2040_xip_quad(XIP_QUAD);
#endif
    __asm__ volatile("msr primask, %0" : : "r"(primask));
}

int hal_flash_write(uint32_t address, const uint8_t *data, int len)
{
    uint32_t off;
    uint32_t pad;
    uint32_t chunk;
    uint32_t total;

    if (len < 0 || address < RP2040_XIP_BASE || flash_setup() != 0)
        return -1;
    off = address - RP2040_XIP_BASE;
    while (len > 0) {
        /* The source may be in flash, so stage it in RAM first. Bytes of
         * the page outside the request stay 0xFF, which programs nothing. */
        pad = off & (FLASH_PAGE_SIZE - 1UL);
        chunk = sizeof(flash_buf) - pad;
        if (chunk > (uint32_t)len)
            chunk = (uint32_t)len;
        total = (pad + chunk + FLASH_PAGE_SIZE - 1UL) &
            ~(FLASH_PAGE_SIZE - 1UL);
        memset(flash_buf, 0xFF, total);
        memcpy(flash_buf + pad, data, chunk);
        flash_op(off - pad, flash_buf, total);
        off += chunk;
        data += chunk;
        len -= (int)chunk;
    }
    return 0;
}

int hal_flash_erase(uint32_t address, int len)
{
    uint32_t off;
    uint32_t end;

    if (len <= 0 || address < RP2040_XIP_BASE || flash_setup() != 0)
        return -1;
    off = (address - RP2040_XIP_BASE) & ~(FLASH_SECTOR_SIZE - 1UL);
    end = (address - RP2040_XIP_BASE + (uint32_t)len +
        FLASH_SECTOR_SIZE - 1UL) & ~(FLASH_SECTOR_SIZE - 1UL);
    flash_op(off, NULL, end - off);
    return 0;
}

void hal_flash_unlock(void)
{
}

void hal_flash_lock(void)
{
}
