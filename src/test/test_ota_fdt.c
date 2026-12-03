/* test_ota_fdt.c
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
 * Host unit test for the Versal update demo's device tree property lookup:
 * well-formed trees built in memory, then truncated or corrupted ones.
 */
#include <stdio.h>
#include <string.h>
#include "ota_fdt.h"

#define PROP "wolfboot,boot-part"

static int failures;

#define CHECK(expr) do { \
        if (!(expr)) { \
            printf("FAIL line %d: %s\n", __LINE__, #expr); \
            failures++; \
        } \
    } while (0)

struct fdt_build {
    uint8_t st[256];
    uint32_t st_len;
    uint8_t str[128];
    uint32_t str_len;
};

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void st32(struct fdt_build *b, uint32_t v)
{
    put32(b->st + b->st_len, v);
    b->st_len += 4;
}

static void node(struct fdt_build *b, const char *name)
{
    uint32_t n = (uint32_t)strlen(name) + 1;

    st32(b, 1);
    memcpy(b->st + b->st_len, name, n);
    b->st_len += (n + 3) & ~3U;
}

static void prop(struct fdt_build *b, const char *name, const uint8_t *val,
    uint32_t len)
{
    uint32_t n = (uint32_t)strlen(name) + 1;

    st32(b, 3);
    st32(b, len);
    st32(b, b->str_len);
    memcpy(b->str + b->str_len, name, n);
    b->str_len += n;
    memcpy(b->st + b->st_len, val, len);
    b->st_len += (len + 3) & ~3U;
}

static void prop_u32(struct fdt_build *b, const char *name, uint32_t v)
{
    uint8_t val[4];

    put32(val, v);
    prop(b, name, val, 4);
}

/* Header, structure block, then strings. Returns the total size. */
static uint32_t finish(struct fdt_build *b, uint8_t *out)
{
    uint32_t total = 40 + b->st_len + b->str_len;

    memset(out, 0, 40);
    put32(out, 0xD00DFEEDU);
    put32(out + 4, total);
    put32(out + 8, 40);
    put32(out + 12, 40 + b->st_len);
    put32(out + 20, 17);
    put32(out + 32, b->str_len);
    put32(out + 36, b->st_len);
    memcpy(out + 40, b->st, b->st_len);
    memcpy(out + 40 + b->st_len, b->str, b->str_len);
    return total;
}

/* A root node with a /chosen child holding the property. */
static uint32_t build_good(uint8_t *out, uint32_t part)
{
    struct fdt_build b;

    memset(&b, 0, sizeof(b));
    node(&b, "");
    prop_u32(&b, "#address-cells", 2);
    node(&b, "chosen");
    prop(&b, "bootargs", (const uint8_t *)"console=ttyAMA0", 16);
    prop_u32(&b, PROP, part);
    st32(&b, 2);
    st32(&b, 2);
    st32(&b, 9);
    return finish(&b, out);
}

int main(void)
{
    uint8_t blob[512] __attribute__((aligned(4)));
    struct fdt_build b;
    uint32_t total;
    uint32_t v;

    /* Found in a child node, for both slots. */
    total = build_good(blob, 1);
    v = 0xAA;
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == 0 && v == 1);
    build_good(blob, 0);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == 0 && v == 0);
    CHECK(ota_fdt_find_u32(blob, "#address-cells", &v) == 0 && v == 2);
    CHECK(ota_fdt_find_u32(blob, "missing", &v) == -1);

    /* Bad header. */
    CHECK(ota_fdt_find_u32(NULL, PROP, &v) == -1);
    CHECK(ota_fdt_find_u32(blob, NULL, &v) == -1);
    build_good(blob, 1);
    blob[0] ^= 0xFF;
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);
    build_good(blob, 1);
    put32(blob + 4, 0x200000);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);
    build_good(blob, 1);
    put32(blob + 8, total);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);
    build_good(blob, 1);
    put32(blob + 12, total);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);
    build_good(blob, 1);
    put32(blob + 36, total);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);

    /* Only an exact name with a 4-byte value matches. */
    memset(&b, 0, sizeof(b));
    node(&b, "");
    prop_u32(&b, "wolfboot,boot", 1);
    prop_u32(&b, PROP "-x", 1);
    prop(&b, PROP, (const uint8_t *)"\0\0\0\1\0\0\0\1", 8);
    st32(&b, 2);
    st32(&b, 9);
    finish(&b, blob);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);

    /* The string table ends inside the property name. */
    memset(&b, 0, sizeof(b));
    node(&b, "");
    prop_u32(&b, PROP, 1);
    st32(&b, 2);
    st32(&b, 9);
    total = finish(&b, blob);
    put32(blob + 4, total - 3);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);

    /* size_dt_strings ends inside the name while totalsize still covers it. */
    finish(&b, blob);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == 0);
    put32(blob + 32, b.str_len - 1);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);

    /* size_dt_strings runs past the end of the blob. */
    finish(&b, blob);
    put32(blob + 32, b.str_len + 1);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);

    /* Property name offset and value length out of range. */
    build_good(blob, 1);
    memset(&b, 0, sizeof(b));
    node(&b, "");
    prop_u32(&b, PROP, 1);
    st32(&b, 2);
    st32(&b, 9);
    finish(&b, blob);
    put32(blob + 40 + 12, 0x1000);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);
    finish(&b, blob);
    put32(blob + 40 + 8, 0x1000);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);

    /* Unknown token. */
    finish(&b, blob);
    put32(blob + 40, 7);
    CHECK(ota_fdt_find_u32(blob, PROP, &v) == -1);

    if (failures != 0) {
        printf("test_ota_fdt: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_ota_fdt: all tests passed\n");
    return 0;
}
