/* ota_fdt.c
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
 * Device tree property lookup for the Versal update demo: wolfBoot reports
 * the slot it booted in /chosen/wolfboot,boot-part.
 */
#include <stdint.h>
#include <string.h>

#include "ota_fdt.h"

#define OTA_FDT_MAGIC       0xD00DFEEDU
#define OTA_FDT_BEGIN_NODE  1U
#define OTA_FDT_END_NODE    2U
#define OTA_FDT_PROP        3U
#define OTA_FDT_NOP         4U
#define OTA_FDT_END         9U
#define OTA_FDT_MAX_SIZE    0x100000U

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

int ota_fdt_find_u32(const uint8_t *fdt, const char *name, uint32_t *val)
{
    uint32_t total, off_struct, off_str, size_str, size_struct, pos, tok, len;
    uint32_t nameoff;
    uint32_t name_len;
    const char *pname;

    if (fdt == NULL || name == NULL || be32(fdt) != OTA_FDT_MAGIC)
        return -1;
    name_len = (uint32_t)strlen(name) + 1;
    total = be32(fdt + 4);
    off_struct = be32(fdt + 8);
    off_str = be32(fdt + 12);
    size_str = be32(fdt + 32);
    size_struct = be32(fdt + 36);
    if (total > OTA_FDT_MAX_SIZE || off_struct >= total || off_str >= total ||
            size_str > total - off_str || size_struct > total - off_struct)
        return -1;
    pos = 0;
    while (pos + 4 <= size_struct) {
        tok = be32(fdt + off_struct + pos);
        pos += 4;
        if (tok == OTA_FDT_BEGIN_NODE) {
            while (pos < size_struct && fdt[off_struct + pos] != 0)
                pos++;
            pos = (pos + 4) & ~3U;
        }
        else if (tok == OTA_FDT_PROP) {
            if (pos + 8 > size_struct)
                return -1;
            len = be32(fdt + off_struct + pos);
            nameoff = be32(fdt + off_struct + pos + 4);
            pos += 8;
            if (len > size_struct - pos || nameoff >= size_str)
                return -1;
            pname = (const char *)(fdt + off_str + nameoff);
            if (len == 4 && name_len <= size_str - nameoff &&
                    memcmp(pname, name, name_len) == 0) {
                *val = be32(fdt + off_struct + pos);
                return 0;
            }
            pos = (pos + len + 3) & ~3U;
        }
        else if (tok == OTA_FDT_END) {
            break;
        }
        else if (tok != OTA_FDT_END_NODE && tok != OTA_FDT_NOP) {
            return -1;
        }
    }
    return -1;
}
