/* boot2.S - RP2040 second-stage boot for a serial-read (03h) QSPI flash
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
 * The boot ROM copies the first 256 bytes of flash to SRAM, checks the
 * CRC32 in the last four (added by tools/boot2_pad.py) and calls it. The
 * code is therefore position independent and at most 252 bytes.
 *
 * It programs the XIP SSI controller to fetch with the plain 03h read
 * command (24-bit address, no dummy cycles), which every SPI NOR flash
 * supports, then either returns to its caller (LR != 0, used to restore
 * XIP after a flash erase or program) or, when entered from the ROM
 * (LR == 0), starts the image whose vector table follows at +0x100.
 */
    .syntax unified
    .cpu cortex-m0plus
    .thumb

    .equ SSI_BASE,          0x18000000
    .equ SSI_CTRLR0,        0x00
    .equ SSI_CTRLR1,        0x04
    .equ SSI_SSIENR,        0x08
    .equ SSI_SER,           0x10
    .equ SSI_BAUDR,         0x14
    .equ SSI_SPI_CTRLR0,    0xF4

    /* clk_sys / 4: 31 MHz at 125 MHz, inside the 50 MHz limit of 03h. */
    .equ FLASH_CLKDIV,      4
    /* Standard SPI frames, 32 clocks of data per frame, EEPROM-read mode
     * (send instruction + address, then receive). */
    .equ CTRLR0_XIP,        (0 << 21) | (31 << 16) | (3 << 8)
    /* 03h as an 8-bit instruction, 24-bit address (6 nibbles), both sent
     * on a single data line. */
    .equ SPI_CTRLR0_XIP,    (0x03 << 24) | (2 << 8) | (6 << 2) | 0

    .equ VTOR,              0xE000ED08
    .equ IMAGE_VECTORS,     0x10000100

    .section .boot2, "ax"
    .global boot2_entry
    .type boot2_entry, %function
    .thumb_func
boot2_entry:
    push    {lr}
    ldr     r3, =SSI_BASE
    movs    r0, #0
    str     r0, [r3, #SSI_SSIENR]
    movs    r1, #FLASH_CLKDIV
    str     r1, [r3, #SSI_BAUDR]
    ldr     r1, =CTRLR0_XIP
    str     r1, [r3, #SSI_CTRLR0]
    str     r0, [r3, #SSI_CTRLR1]
    ldr     r1, =SPI_CTRLR0_XIP
    ldr     r2, =(SSI_BASE + SSI_SPI_CTRLR0)
    str     r1, [r2]
    movs    r1, #1
    str     r1, [r3, #SSI_SER]
    str     r1, [r3, #SSI_SSIENR]

    pop     {r0}
    cmp     r0, #0
    beq     1f
    bx      r0
1:
    ldr     r0, =IMAGE_VECTORS
    ldr     r1, =VTOR
    str     r0, [r1]
    ldr     r1, [r0, #0]
    ldr     r2, [r0, #4]
    msr     msp, r1
    bx      r2

    .ltorg
    .size boot2_entry, . - boot2_entry
