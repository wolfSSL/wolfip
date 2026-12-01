/* main.c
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
 */
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "config.h"
#include "wolfip.h"
#ifdef ENABLE_WOLFHAL
#include "wolfHAL_board.h"
#include "wolfhal_eth.h"
#include <wolfHAL/uart/uart.h>
#include <wolfHAL/rng/rng.h>
#else
#include "stm32_eth.h"
#endif

#ifdef WOLFIP_USE_FREERTOS
#include "FreeRTOS.h"
#include "portable.h"
#include "task.h"
#include "bsd_socket.h"
#include "echo_server_freertos.h"
#endif

#ifdef ENABLE_TLS
#include "tls_server.h"
#include "tls_client.h"
#define TLS_PORT 8443
#endif

#ifdef ENABLE_HTTPS
#ifdef WOLFIP_USE_FREERTOS
#include "https_server_freertos.h"
#else
#include "http/httpd.h"
#include "certs.h"
#endif
#define HTTPS_WEB_PORT 443
#endif

#ifdef ENABLE_SSH
#include "ssh_server.h"
#define SSH_PORT 22
#endif

#ifdef ENABLE_MQTT
#include "mqtt_client.h"
#endif

#ifdef ENABLE_MQTT_BROKER
#include "mqtt_broker.h"
/* Defined in mqtt_broker.c, updated from main loop tick */
extern volatile unsigned long broker_uptime_sec;
#endif

#ifdef ENABLE_TFTP
#include "tftp_client_demo.h"
#endif

#ifdef ENABLE_DOT1X
#include "dot1x_client.h"
#endif

#ifdef ENABLE_TLS_CLIENT

/* Google IP for TLS client test (run: dig +short google.com) */
#define GOOGLE_IP "142.250.189.174"
#define GOOGLE_HTTPS_PORT 443

/* TLS client test state */
static int tls_client_test_started = 0;
static int tls_client_test_done = 0;
#endif

/* Forward declarations */
void uart_puts(const char *s);
static void delay(uint32_t count);

/* =========================================================================
 * HardFault Handler - prints crash info via UART
 * ========================================================================= */
#define SCB_HFSR   (*(volatile uint32_t *)0xE000ED2CUL)
#define SCB_CFSR   (*(volatile uint32_t *)0xE000ED28UL)
#define SCB_BFAR   (*(volatile uint32_t *)0xE000ED38UL)
#define SCB_MMFAR  (*(volatile uint32_t *)0xE000ED34UL)

/* Debug console: ST-Link VCP. USART1 on the STM32H573I-DK, USART3 on the
 * NUCLEO-H563ZI. */
#ifdef BOARD_STM32H573I_DK
#define DBG_UART_BASE 0x40013800u
#else
#define DBG_UART_BASE 0x40004800u
#endif
#define FAULT_UART_ISR (*(volatile uint32_t *)(DBG_UART_BASE + 0x1Cu))
#define FAULT_UART_TDR (*(volatile uint32_t *)(DBG_UART_BASE + 0x28u))

static void fault_uart_putc(char c)
{
    while ((FAULT_UART_ISR & (1u << 7)) == 0) { }
    FAULT_UART_TDR = (uint32_t)c;
}
static void fault_uart_puts(const char *s)
{
    while (*s) {
        if (*s == '\n') fault_uart_putc('\r');
        fault_uart_putc(*s++);
    }
}
static void fault_uart_puthex(uint32_t val)
{
    const char hex[] = "0123456789ABCDEF";
    fault_uart_puts("0x");
    for (int i = 28; i >= 0; i -= 4)
        fault_uart_putc(hex[(val >> i) & 0xF]);
}

void hard_fault_handler_c(uint32_t *frame)
{
    fault_uart_puts("\n\n*** HARD FAULT ***\n");
    fault_uart_puts("  PC:   "); fault_uart_puthex(frame[6]); fault_uart_puts("\n");
    fault_uart_puts("  LR:   "); fault_uart_puthex(frame[5]); fault_uart_puts("\n");
    fault_uart_puts("  R0:   "); fault_uart_puthex(frame[0]); fault_uart_puts("\n");
    fault_uart_puts("  R1:   "); fault_uart_puthex(frame[1]); fault_uart_puts("\n");
    fault_uart_puts("  R2:   "); fault_uart_puthex(frame[2]); fault_uart_puts("\n");
    fault_uart_puts("  R3:   "); fault_uart_puthex(frame[3]); fault_uart_puts("\n");
    fault_uart_puts("  R12:  "); fault_uart_puthex(frame[4]); fault_uart_puts("\n");
    fault_uart_puts("  xPSR: "); fault_uart_puthex(frame[7]); fault_uart_puts("\n");
    fault_uart_puts("  HFSR: "); fault_uart_puthex(SCB_HFSR); fault_uart_puts("\n");
    fault_uart_puts("  CFSR: "); fault_uart_puthex(SCB_CFSR); fault_uart_puts("\n");
    if (SCB_CFSR & 0x00008200u) {
        fault_uart_puts("  BFAR: "); fault_uart_puthex(SCB_BFAR); fault_uart_puts("\n");
    }
    if (SCB_CFSR & 0x00000082u) {
        fault_uart_puts("  MMFAR:"); fault_uart_puthex(SCB_MMFAR); fault_uart_puts("\n");
    }
    /* Turn off LED2 (PF4) as fault indicator */
    (*(volatile uint32_t *)(0x42021400u + 0x18u)) = (1u << (4u + 16u));
    while (1) { }
}

void HardFault_Handler(void) __attribute__((naked));
void HardFault_Handler(void)
{
    __asm volatile(
        "tst lr, #4       \n"
        "ite eq            \n"
        "mrseq r0, msp     \n"
        "mrsne r0, psp     \n"
        "b hard_fault_handler_c \n"
    );
}

#if defined(ENABLE_HTTPS) && !defined(WOLFIP_USE_FREERTOS)
/* HTTPS server using wolfIP httpd */
static struct httpd https_server;
static WOLFSSL_CTX *https_ssl_ctx;
static uint32_t https_uptime_sec;
static ip4 https_device_ip;

/* Status page handler */
static int https_status_handler(struct httpd *httpd, struct http_client *hc,
    struct http_request *req)
{
    char response[512];
    char ip_str[16];
    char uptime_str[12];
    int len;

    (void)httpd;

    uart_puts("HTTPS: ");
    uart_puts(req->method);
    uart_puts(" ");
    uart_puts(req->path);
    uart_puts("\n");

    /* Format IP address (stored in network byte order) */
    {
        uint8_t *b = (uint8_t *)&https_device_ip;
        char *p = ip_str;
        for (int i = 3; i >= 0; i--) {  /* Reverse order for network byte order */
            int val = b[i];
            if (val >= 100) { *p++ = '0' + val / 100; val %= 100; }
            if (val >= 10 || b[i] >= 100) { *p++ = '0' + val / 10; val %= 10; }
            *p++ = '0' + val;
            if (i > 0) *p++ = '.';
        }
        *p = '\0';
    }

    /* Format uptime */
    {
        uint32_t val = https_uptime_sec;
        char tmp[12];
        int i = 0, j = 0;
        if (val == 0) { uptime_str[0] = '0'; uptime_str[1] = '\0'; }
        else {
            while (val > 0) { tmp[i++] = '0' + (val % 10); val /= 10; }
            while (i > 0) { uptime_str[j++] = tmp[--i]; }
            uptime_str[j] = '\0';
        }
    }

    /* Build HTML response */
    len = snprintf(response, sizeof(response),
        "<!DOCTYPE html><html><head><title>wolfIP STM32H563</title>"
        "<style>body{font-family:sans-serif;margin:40px;}"
        "h1{color:#333;}table{border-collapse:collapse;}"
        "td{padding:8px 16px;border:1px solid #ddd;}</style></head>"
        "<body><h1>wolfIP Status</h1><table>"
        "<tr><td>Device</td><td>STM32H563</td></tr>"
        "<tr><td>IP Address</td><td>%s</td></tr>"
        "<tr><td>Uptime</td><td>%s sec</td></tr>"
        "<tr><td>TLS</td><td>TLS 1.3</td></tr>"
        "</table></body></html>",
        ip_str, uptime_str);

    http_send_response_headers(hc, HTTP_STATUS_OK, "OK", "text/html", len);
    http_send_response_body(hc, response, len);
    return 0;
}
#endif

#define ECHO_PORT 7
#define RX_BUF_SIZE 1024

/* Non-secure peripheral aliases. wolfIP runs in NS world in both modes:
 *   TZEN=0: TrustZone disabled, only NS aliases exist.
 *   TZEN=1: wolfBoot is the secure stub and BLXNSs into this app, which
 *           runs entirely in NS. Plain LDR/STR carry HNONSEC=1 and must
 *           target the NS aliases (0x4xxxxxxx). */
#define RCC_BASE 0x44020C00u
#define ETH_BASE_DBG 0x40028000u
#define RCC_AHB1ENR  (*(volatile uint32_t *)(RCC_BASE + 0x88u))
#define RCC_AHB2ENR  (*(volatile uint32_t *)(RCC_BASE + 0x8Cu))
#define RCC_APB3ENR  (*(volatile uint32_t *)(RCC_BASE + 0xA8u))
#define RCC_CR       (*(volatile uint32_t *)(RCC_BASE + 0x00u))
#define RCC_CCIPR5   (*(volatile uint32_t *)(RCC_BASE + 0xE8u))
#define RCC_AHB1RSTR (*(volatile uint32_t *)(RCC_BASE + 0x60u))
#define RCC_AHB1RSTR_ETHRST (1u << 19)
#define RCC_AHB2ENR_RNGEN   (1u << 18)
#define RCC_CR_HSI48ON      (1u << 12)
#define RCC_CR_HSI48RDY     (1u << 13)
#define RCC_CCIPR5_RNGSEL_Msk (3u << 4)

/* GPIO base addresses (NS aliases; see RCC_BASE comment above). */
#define GPIOA_BASE 0x42020000u
#define GPIOB_BASE 0x42020400u
#define GPIOC_BASE 0x42020800u
#define GPIOG_BASE 0x42021800u

/* GPIO register offsets */
#define GPIO_MODER(base)   (*(volatile uint32_t *)((base) + 0x00u))
#define GPIO_OSPEEDR(base) (*(volatile uint32_t *)((base) + 0x08u))
#define GPIO_PUPDR(base)   (*(volatile uint32_t *)((base) + 0x0Cu))
#define GPIO_AFRL(base)    (*(volatile uint32_t *)((base) + 0x20u))
#define GPIO_AFRH(base)    (*(volatile uint32_t *)((base) + 0x24u))

/* SBS (System Bus Security) for RMII selection.
 * PMCR is at offset 0x100 in SBS structure. SBS is NS-default in TZSC
 * and is used unconditionally from NS world here. */
#define SBS_BASE        0x44000400u
#define SBS_PMCR        (*(volatile uint32_t *)(SBS_BASE + 0x100u))
#define SBS_PMCR_ETH_SEL_RMII (4u << 21)

/* Debug UART (ST-Link VCP): see DBG_UART_BASE */
#define GPIOD_BASE 0x42020C00u
#define GPIOF_BASE 0x42021400u
#define RCC_APB1ENR (*(volatile uint32_t *)(RCC_BASE + 0x9Cu))
#define RCC_APB2ENR (*(volatile uint32_t *)(RCC_BASE + 0xA4u))
#define DBG_UART_CR1 (*(volatile uint32_t *)(DBG_UART_BASE + 0x00u))
#define DBG_UART_BRR (*(volatile uint32_t *)(DBG_UART_BASE + 0x0Cu))
#define DBG_UART_ISR (*(volatile uint32_t *)(DBG_UART_BASE + 0x1Cu))
#define DBG_UART_TDR (*(volatile uint32_t *)(DBG_UART_BASE + 0x28u))

/* LED2 on PF4 */
#define GPIO_ODR(base)     (*(volatile uint32_t *)((base) + 0x14u))
#define GPIO_BSRR(base)    (*(volatile uint32_t *)((base) + 0x18u))
#define LED2_PIN 4u

#define RNG_BASE 0x420C0800u
#define RNG_CR   (*(volatile uint32_t *)(RNG_BASE + 0x00u))
#define RNG_SR   (*(volatile uint32_t *)(RNG_BASE + 0x04u))
#define RNG_DR   (*(volatile uint32_t *)(RNG_BASE + 0x08u))
#define RNG_CR_RNGEN          (1u << 2)
#define RNG_CR_CONDRST        (1u << 30)
#define RNG_CR_CONFIG3_SHIFT  8u
#define RNG_CR_CONFIG2_SHIFT  13u
#define RNG_CR_CLKDIV_SHIFT   16u
#define RNG_CR_CONFIG1_SHIFT  20u
#define RNG_SR_DRDY           (1u << 0)
#define RNG_SR_CECS           (1u << 1)
#define RNG_SR_SECS           (1u << 2)
#define RNG_SR_CEIS           (1u << 5)
#define RNG_SR_SEIS           (1u << 6)

static struct wolfIP *IPStack;
#ifdef ENABLE_WOLFHAL
static struct wolfhal_eth_ctx eth_ctx;
#endif
#ifndef WOLFIP_USE_FREERTOS
static int listen_fd = -1;
static int client_fd = -1;
static uint8_t rx_buf[RX_BUF_SIZE];
#endif

#ifndef ENABLE_WOLFHAL
static void rng_init(void)
{
    uint32_t rng_cr;
    uint32_t timeout;

    RCC_CR |= RCC_CR_HSI48ON;
    /* Bounded waits throughout so emulators that do not model the
     * HSI48 / RNG status bits (m33mu) cannot deadlock here. The RNG
     * may not produce data on the emulator, but boot completes and
     * higher-level code can fall back. */
    timeout = 100000u;
    while (((RCC_CR & RCC_CR_HSI48RDY) == 0u) && (timeout != 0u)) {
        timeout--;
    }

    /* Select HSI48 as the RNG kernel clock. */
    RCC_CCIPR5 &= ~RCC_CCIPR5_RNGSEL_Msk;
    RCC_AHB2ENR |= RCC_AHB2ENR_RNGEN;
    delay(100);

    rng_cr = RNG_CR;
    rng_cr &= ~(0x1Fu << RNG_CR_CONFIG1_SHIFT);
    rng_cr &= ~(0x7u << RNG_CR_CLKDIV_SHIFT);
    rng_cr &= ~(0x3u << RNG_CR_CONFIG2_SHIFT);
    rng_cr &= ~(0x7u << RNG_CR_CONFIG3_SHIFT);
    rng_cr |= 0x0Fu << RNG_CR_CONFIG1_SHIFT;
    rng_cr |= 0x0Du << RNG_CR_CONFIG3_SHIFT;

    RNG_CR = RNG_CR_CONDRST | rng_cr;
    timeout = 100000u;
    while (((RNG_CR & RNG_CR_CONDRST) == 0u) && (timeout != 0u)) {
        timeout--;
    }
    RNG_CR = rng_cr | RNG_CR_RNGEN;
    timeout = 100000u;
    while (((RNG_SR & RNG_SR_DRDY) == 0u) && (timeout != 0u)) {
        timeout--;
    }
}

static int rng_get_word(uint32_t *out)
{
    uint32_t timeout = 100000u;

    while ((RNG_SR & RNG_SR_DRDY) == 0u) {
        if ((RNG_SR & (RNG_SR_CECS | RNG_SR_SECS | RNG_SR_CEIS | RNG_SR_SEIS)) != 0u) {
            rng_init();
            timeout = 100000u;
            continue;
        }
        if (--timeout == 0u) {
            return -1;
        }
    }

    *out = RNG_DR;
    return 0;
}
#endif /* !ENABLE_WOLFHAL */

int custom_rand_gen_block(unsigned char *output, unsigned int sz)
{
#ifdef ENABLE_WOLFHAL
    if (whal_Rng_Generate(&g_whalRng, output, (size_t)sz) != WHAL_SUCCESS)
        return -1;
    return 0;
#else
    uint32_t word;

    while (sz >= 4u) {
        if (rng_get_word(&word) != 0) {
            return -1;
        }
        output[0] = (unsigned char)word;
        output[1] = (unsigned char)(word >> 8);
        output[2] = (unsigned char)(word >> 16);
        output[3] = (unsigned char)(word >> 24);
        output += 4;
        sz -= 4;
    }

    if (sz > 0u) {
        if (rng_get_word(&word) != 0) {
            return -1;
        }
        while (sz-- > 0u) {
            *output++ = (unsigned char)word;
            word >>= 8;
        }
    }

    return 0;
#endif /* ENABLE_WOLFHAL */
}

uint32_t wolfIP_getrandom(void)
{
#ifdef ENABLE_WOLFHAL
    uint32_t word = 0u;

    (void)whal_Rng_Generate(&g_whalRng, &word, sizeof(word));
    return word;
#else
    uint32_t word = 0u;

    (void)rng_get_word(&word);
    return word;
#endif
}

/* Simple delay */
static void delay(uint32_t count)
{
    for (volatile uint32_t i = 0; i < count; i++) { }
}

/* Initialize LED2 on PF4 */
static void led_init(void)
{
    uint32_t moder;

    /* Enable GPIOF clock */
    RCC_AHB2ENR |= (1u << 5);
    delay(100);

    /* Set PF4 as output */
    moder = GPIO_MODER(GPIOF_BASE);
    moder &= ~(3u << (LED2_PIN * 2u));
    moder |= (1u << (LED2_PIN * 2u));  /* Output mode */
    GPIO_MODER(GPIOF_BASE) = moder;
}

static void led_on(void)
{
    GPIO_BSRR(GPIOF_BASE) = (1u << LED2_PIN);
}

static void led_off(void)
{
    GPIO_BSRR(GPIOF_BASE) = (1u << (LED2_PIN + 16u));
}

#ifndef WOLFIP_USE_FREERTOS
static void led_toggle(void)
{
    GPIO_ODR(GPIOF_BASE) ^= (1u << LED2_PIN);
}
#endif

/* Debug UART additional registers */
#define DBG_UART_CR2 (*(volatile uint32_t *)(DBG_UART_BASE + 0x04u))
#define DBG_UART_CR3 (*(volatile uint32_t *)(DBG_UART_BASE + 0x08u))
#define DBG_UART_PRESC (*(volatile uint32_t *)(DBG_UART_BASE + 0x2Cu))

#ifndef ENABLE_WOLFHAL
/* Initialize the debug UART (115200 baud @ 64MHz HSI) */
static void uart_init(void)
{
    uint32_t moder, afr;

#ifdef BOARD_STM32H573I_DK
    /* Enable GPIOA clock */
    RCC_AHB2ENR |= (1u << 0);
    /* Enable USART1 clock (APB2ENR bit 14) */
    RCC_APB2ENR |= (1u << 14);

    delay(100);

    /* Configure PA9 (TX) as AF7, push-pull, high speed */
    moder = GPIO_MODER(GPIOA_BASE);
    moder &= ~(3u << 18);  /* Clear PA9 mode */
    moder |= (2u << 18);   /* Alternate function */
    GPIO_MODER(GPIOA_BASE) = moder;

    GPIO_OSPEEDR(GPIOA_BASE) |= (3u << 18);  /* High speed for PA9 */

    afr = GPIO_AFRH(GPIOA_BASE);
    afr &= ~(0xFu << 4);   /* PA9 is AFRH bit 4-7 */
    afr |= (7u << 4);      /* AF7 = USART1 */
    GPIO_AFRH(GPIOA_BASE) = afr;
#else
    /* Enable GPIOD clock */
    RCC_AHB2ENR |= (1u << 3);
    /* Enable USART3 clock (APB1LENR bit 18) */
    RCC_APB1ENR |= (1u << 18);

    delay(100);

    /* Configure PD8 (TX) as AF7, push-pull, high speed */
    moder = GPIO_MODER(GPIOD_BASE);
    moder &= ~(3u << 16);  /* Clear PD8 mode */
    moder |= (2u << 16);   /* Alternate function */
    GPIO_MODER(GPIOD_BASE) = moder;

    GPIO_OSPEEDR(GPIOD_BASE) |= (3u << 16);  /* High speed for PD8 */

    afr = GPIO_AFRH(GPIOD_BASE);
    afr &= ~(0xFu << 0);   /* PD8 is AFRH bit 0-3 */
    afr |= (7u << 0);      /* AF7 = USART3 */
    GPIO_AFRH(GPIOD_BASE) = afr;
#endif

    /* Disable USART before configuration */
    DBG_UART_CR1 = 0;

    /* 115200 baud, assuming PCLK1 = PCLK2 = 32MHz */
    DBG_UART_CR2 = 0;  /* 1 stop bit */
    DBG_UART_CR3 = 0;  /* No flow control, disable FIFO */
    DBG_UART_PRESC = 0;  /* No prescaler */
    DBG_UART_BRR = 32000000u / 115200u;  /* 277 */

    /* Enable transmitter, then enable USART */
    DBG_UART_CR1 = (1u << 3);  /* TE */
    delay(10);
    DBG_UART_CR1 |= (1u << 0);  /* UE */
    delay(100);
}
#endif /* !ENABLE_WOLFHAL */

static void uart_putc(char c)
{
#ifdef ENABLE_WOLFHAL
    (void)whal_Uart_Send(&g_whalUart, &c, 1);
#else
    while ((DBG_UART_ISR & (1u << 7)) == 0) { }  /* Wait for TXE */
    DBG_UART_TDR = (uint32_t)c;
#endif
}

void uart_puts(const char *s)
{
#ifdef ENABLE_WOLFHAL
    /* Send whole runs between newlines in a single wolfHAL call, translating
     * LF -> CRLF at run boundaries (matching the per-char path below). */
    while (*s) {
        size_t len = 0;
        while (s[len] && s[len] != '\n')
            len++;
        if (len)
            (void)whal_Uart_Send(&g_whalUart, s, len);
        if (s[len] == '\n') {
            (void)whal_Uart_Send(&g_whalUart, "\r\n", 2);
            len++;
        }
        s += len;
    }
#else
    while (*s) {
        if (*s == '\n') uart_putc('\r');
        uart_putc(*s++);
    }
#endif
}

void wolfssl_tls13_dbg_hex(const char *tag, const unsigned char *buf,
    unsigned len)
{
    static const char hex[] = "0123456789abcdef";
    char line[96];
    unsigned i = 0;
    unsigned pos;

    if (tag != NULL) {
        uart_puts(tag);
    }
    if (buf == NULL) {
        uart_puts("<null>\n");
        return;
    }

    while (i < len) {
        pos = 0;
        while (i < len && pos + 2 < sizeof(line) - 2) {
            line[pos++] = hex[(buf[i] >> 4) & 0x0Fu];
            line[pos++] = hex[buf[i] & 0x0Fu];
            i++;
        }
        line[pos++] = '\n';
        line[pos] = '\0';
        uart_puts(line);
    }
}

#ifdef WOLFIP_USE_FREERTOS
static void freertos_diag_print_u32(const char *prefix, uint32_t value)
{
    char buf[32];

    (void)snprintf(buf, sizeof(buf), "%lu", (unsigned long)value);
    uart_puts(prefix);
    uart_puts(buf);
    uart_puts("\n");
}

void vApplicationMallocFailedHook(void)
{
    uart_puts("FreeRTOS: malloc failed\n");
    freertos_diag_print_u32("  free heap: ",
        (uint32_t)xPortGetFreeHeapSize());
    freertos_diag_print_u32("  min ever free heap: ",
        (uint32_t)xPortGetMinimumEverFreeHeapSize());
    for (;;) { }
}

void vApplicationStackOverflowHook(TaskHandle_t xTask, char *pcTaskName)
{
    (void)xTask;
    uart_puts("FreeRTOS: stack overflow\n");
    if (pcTaskName != NULL) {
        uart_puts("  task: ");
        uart_puts(pcTaskName);
        uart_puts("\n");
    }
    for (;;) { }
}
#endif

/* Printf-style UART output for wolfMQTT broker logging (WBLOG macros).
 * Uses vsnprintf from newlib-nano + uart_puts. */
void wolfmqtt_log(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        uart_puts("<wolfmqtt_log: encoding error>\n");
        return;
    }
    uart_puts(buf);
    if (n >= (int)sizeof(buf))
        uart_puts("...[truncated]\n");
}

void uart_puthex(uint32_t val)
{
    const char hex[] = "0123456789ABCDEF";
    uart_puts("0x");
    for (int i = 28; i >= 0; i -= 4) {
        uart_putc(hex[(val >> i) & 0xF]);
    }
}

static void uart_puthex8(uint8_t val)
{
    const char hex[] = "0123456789ABCDEF";
    uart_putc(hex[(val >> 4) & 0xF]);
    uart_putc(hex[val & 0xF]);
}

static void uart_putdec(uint32_t val)
{
    char buf[12];
    int i = 0;
    if (val == 0) {
        uart_putc('0');
        return;
    }
    while (val > 0 && i < 11) {
        buf[i++] = '0' + (val % 10);
        val /= 10;
    }
    while (i > 0) {
        uart_putc(buf[--i]);
    }
}

static void uart_putip4(ip4 ip)
{
    uart_putdec((ip >> 24) & 0xFF);
    uart_putc('.');
    uart_putdec((ip >> 16) & 0xFF);
    uart_putc('.');
    uart_putdec((ip >> 8) & 0xFF);
    uart_putc('.');
    uart_putdec(ip & 0xFF);
}

#ifndef ENABLE_WOLFHAL
/* Configure GPIO pin for Ethernet alternate function (AF11) */
static void gpio_eth_pin(uint32_t base, uint32_t pin)
{
    uint32_t moder, ospeedr, afr;
    uint32_t pos2 = pin * 2u;

    /* Set mode to alternate function (0b10) */
    moder = GPIO_MODER(base);
    moder &= ~(3u << pos2);
    moder |= (2u << pos2);
    GPIO_MODER(base) = moder;

    /* Set high speed */
    ospeedr = GPIO_OSPEEDR(base);
    ospeedr |= (3u << pos2);
    GPIO_OSPEEDR(base) = ospeedr;

    /* Set AF11 for Ethernet */
    if (pin < 8u) {
        afr = GPIO_AFRL(base);
        afr &= ~(0xFu << (pin * 4u));
        afr |= (11u << (pin * 4u));
        GPIO_AFRL(base) = afr;
    } else {
        afr = GPIO_AFRH(base);
        afr &= ~(0xFu << ((pin - 8u) * 4u));
        afr |= (11u << ((pin - 8u) * 4u));
        GPIO_AFRH(base) = afr;
    }
}

/* Initialize GPIO pins for RMII Ethernet */
static void eth_gpio_init(void)
{
    /* SBS->PMCR is at SBS_BASE + 0x100 = 0x44000400 + 0x100 = 0x44000500 */
    volatile uint32_t *sbs_pmcr = (volatile uint32_t *)(0x44000500u);
    uint32_t val;

    /* Enable GPIO clocks: A, B, C, G */
    RCC_AHB2ENR |= (1u << 0) | (1u << 1) | (1u << 2) | (1u << 6);

    /* Enable SBS clock for RMII selection - bit 1 in APB3ENR (RCC_APB3ENR_SBSEN) */
    RCC_APB3ENR |= (1u << 1);

    /* Delay for clock to stabilize */
    for (volatile int i = 0; i < 10000; i++) { }

    /* Set RMII mode: read-modify-write to preserve other bits */
    val = *sbs_pmcr;
    val &= ~(0x7u << 21);  /* Clear ETH_SEL bits */
    val |= (0x4u << 21);   /* Set ETH_SEL = 100 for RMII */
    *sbs_pmcr = val;
    for (volatile int i = 0; i < 1000; i++) { }

    /* Configure RMII pins (NUCLEO-H563ZI, from ST HAL):
     * PA1  - ETH_REF_CLK (AF11)
     * PA2  - ETH_MDIO (AF11)
     * PA7  - ETH_CRS_DV (AF11)
     * PC1  - ETH_MDC (AF11)
     * PC4  - ETH_RXD0 (AF11)
     * PC5  - ETH_RXD1 (AF11)
     * PB15 - ETH_TXD1 (AF11), PG12 on the STM32H573I-DK
     * PG11 - ETH_TX_EN (AF11)
     * PG13 - ETH_TXD0 (AF11)
     */
    gpio_eth_pin(GPIOA_BASE, 1);   /* REF_CLK */
    gpio_eth_pin(GPIOA_BASE, 2);   /* MDIO */
    gpio_eth_pin(GPIOA_BASE, 7);   /* CRS_DV */
    gpio_eth_pin(GPIOC_BASE, 1);   /* MDC */
    gpio_eth_pin(GPIOC_BASE, 4);   /* RXD0 */
    gpio_eth_pin(GPIOC_BASE, 5);   /* RXD1 */
#ifdef BOARD_STM32H573I_DK
    gpio_eth_pin(GPIOG_BASE, 12);  /* TXD1 */
#else
    gpio_eth_pin(GPIOB_BASE, 15);  /* TXD1 */
#endif
    gpio_eth_pin(GPIOG_BASE, 11);  /* TX_EN */
    gpio_eth_pin(GPIOG_BASE, 13);  /* TXD0 */
}
#endif /* !ENABLE_WOLFHAL */

#ifdef ENABLE_TLS_CLIENT
/* Callback for TLS client responses */
static void tls_response_cb(const char *data, int len, void *ctx)
{
    (void)ctx;
    uart_puts("TLS Client received ");
    uart_putdec((uint32_t)len);
    uart_puts(" bytes:\n");
    /* Print first 200 chars of response */
    for (int i = 0; i < len && i < 200; i++) {
        uart_putc(data[i]);
    }
    if (len > 200) {
        uart_puts("\n... (truncated)\n");
    }
    uart_puts("\n");
    tls_client_test_done = 1;
}
#endif

#ifndef WOLFIP_USE_FREERTOS
static void echo_cb(int fd, uint16_t event, void *arg)
{
    struct wolfIP *s = (struct wolfIP *)arg;
    int ret;

    if ((fd == listen_fd) && (event & CB_EVENT_READABLE) && (client_fd == -1)) {
        client_fd = wolfIP_sock_accept(s, listen_fd, NULL, NULL);
        if (client_fd < 0)
            client_fd = -1;
        if (client_fd > 0) {
            wolfIP_register_callback(s, client_fd, echo_cb, s);
        }
        return;
    }

    if ((fd == client_fd) && (event & CB_EVENT_READABLE)) {
        ret = wolfIP_sock_recvfrom(s, client_fd, rx_buf, sizeof(rx_buf), 0, NULL, NULL);
        if (ret > 0) {
            (void)wolfIP_sock_sendto(s, client_fd, rx_buf, (uint32_t)ret, 0, NULL, 0);
        } else if (ret == 0) {
            wolfIP_sock_close(s, client_fd);
            client_fd = -1;
        }
    }

    if ((fd == client_fd) && (event & CB_EVENT_CLOSED)) {
        wolfIP_sock_close(s, client_fd);
        client_fd = -1;
    }
}
#endif

#if TZEN_ENABLED
/* When the NS app is launched by wolfBoot, the chip arrives here with
 * the PLL programmed for 250 MHz SYSCLK / 250 MHz PCLK1
 * (hal/stm32h5.c:clock_pll_on, plln=62 pllp=2). wolfIP's USART3 BRR
 * and SysTick math assume HSI 64 MHz / HSIDIV=/2 / PCLK1 32 MHz (the
 * H5 reset default). Rather than recompute every peripheral divisor,
 * we revert clocks to that reset state before any peripheral init so
 * the rest of the port behaves identically to the TZEN=0 path. */
static void revert_sysclk_to_hsi(void)
{
    volatile uint32_t *rcc_cr     = (volatile uint32_t *)(RCC_BASE + 0x00u);
    volatile uint32_t *rcc_cfgr1  = (volatile uint32_t *)(RCC_BASE + 0x1Cu);
    volatile uint32_t *rcc_cfgr2  = (volatile uint32_t *)(RCC_BASE + 0x20u);
    uint32_t reg;
    uint32_t timeout;

    /* CFGR1.SW: 0=HSI, 1=CSI, 2=HSE, 3=PLL1. Select HSI and wait for
     * SWS (bits [3:5]) to confirm. Bounded retry so emulators that
     * do not toggle the SWS feedback bits (m33mu) cannot deadlock. */
    reg = *rcc_cfgr1;
    reg &= ~0x7u;
    *rcc_cfgr1 = reg;
    timeout = 100000u;
    while (((*rcc_cfgr1 & (0x7u << 3)) != 0u) && (timeout != 0u)) {
        timeout--;
    }

    /* CR.HSIDIV (bits 4:3, shift 3): 0=/1 (64M), 1=/2 (32M), 2=/4, 3=/8.
     * Per RM0481 Table 108. Force /2 to match the H5 reset default.
     * Wait for HSIDIVF (bit 5) to confirm propagation. Same bounded
     * retry so emulators without HSIDIVF feedback cannot deadlock. */
    reg = *rcc_cr;
    reg &= ~(0x3u << 3);
    reg |= (0x1u << 3);
    *rcc_cr = reg;
    timeout = 100000u;
    while (((*rcc_cr & (1u << 5)) == 0u) && (timeout != 0u)) {
        timeout--;
    }

    /* AHB and APB prescalers back to /1. */
    *rcc_cfgr2 = 0u;
}
#endif

int main(void)
{
    struct wolfIP_ll_dev *ll;
#ifndef WOLFIP_USE_FREERTOS
    struct wolfIP_sockaddr_in addr;
#endif
    uint64_t tick = 0;
    int ret;

#ifdef ENABLE_WOLFHAL
    /* wolfHAL BSP owns all clock + peripheral bringup: clocks, GPIO, UART,
     * RNG, system timer, Ethernet MAC + PHY. */
    if (board_init() != WHAL_SUCCESS) {
        while (1) { }
    }

    /* PF4 debug LED stays a driver-independent register poke. */
    led_init();
    led_on();  /* LED ON = Reset_Handler ran, main() started */
#else
#if TZEN_ENABLED
    revert_sysclk_to_hsi();
#endif

    /* Initialize LED first for debug - keep ON to confirm code is running */
    led_init();
    led_on();  /* LED ON = Reset_Handler ran, main() started */

    /* Initialize UART for debug output */
    uart_init();
    rng_init();
#endif

    /* Blink to show UART init done */
    led_off();
    delay(200000);
    led_on();
    delay(200000);
    led_off();
    delay(200000);
    led_on();

#ifdef WOLFIP_USE_FREERTOS
#ifdef ENABLE_HTTPS
    uart_puts("\n\n=== wolfIP STM32H563 FreeRTOS HTTPS Server ===\n");
#else
    uart_puts("\n\n=== wolfIP STM32H563 FreeRTOS Echo Server ===\n");
#endif
#else
    uart_puts("\n\n=== wolfIP STM32H563 Echo Server ===\n");
#endif

    /* Under TZEN=1 the application is launched by wolfBoot in NS world
     * (BLXNS from the secure stub). wolfBoot's hal_gtzc_init /
     * hal_tz_sau_init / periph_unsecure already programmed SAU, GTZC
     * MPCBB, and TZSC; this app does not (and cannot, from NS) touch
     * those. ETH, RCC, GPIO, RNG, and SBS are NS-default in TZSC and
     * accessible directly via the NS aliases used above. */

    uart_puts("Initializing wolfIP stack...\n");
    wolfIP_init_static(&IPStack);

#ifdef ENABLE_WOLFHAL
    /* MAC + PHY are already brought up by board_init(). Wait for link,
     * start the MAC at the negotiated speed/duplex, and bind the wolfIP
     * device to the wolfHAL Ethernet bridge. */
    uart_puts("Initializing Ethernet (wolfHAL, waiting for link)...\n");
    ll = wolfIP_getdev(IPStack);
    eth_ctx.eth = &g_whalEth;
    eth_ctx.phy = &g_whalEthPhy;
    ret = wolfhal_eth_init(ll, &eth_ctx);
    if (ret < 0) {
        uart_puts("  ERROR: wolfhal_eth_init failed (");
        uart_puthex((uint32_t)ret);
        uart_puts(")\n");
    } else {
        int mi;
        uart_puts("  MAC: ");
        for (mi = 0; mi < 6; mi++) {
            if (mi > 0) uart_puts(":");
            uart_puthex8(ll->mac[mi]);
        }
        uart_puts("\n");
    }
#else
    /* Initialize GPIO pins for RMII - MUST happen before Ethernet clocks! */
    uart_puts("Configuring GPIO for RMII...\n");
    eth_gpio_init();

    /* Enable Ethernet MAC, TX, RX clocks AFTER RMII mode is selected */
    uart_puts("Enabling Ethernet clocks...\n");
    RCC_AHB1ENR |= (1u << 19) | (1u << 20) | (1u << 21);
    delay(10000);  /* Allow clocks to stabilize */

    /* Reset Ethernet MAC via RCC - this is CRITICAL! (from FrostZone) */
    uart_puts("Resetting Ethernet MAC...\n");
    RCC_AHB1RSTR |= RCC_AHB1RSTR_ETHRST;
    __asm volatile ("dsb sy" ::: "memory");
    delay(1000);
    RCC_AHB1RSTR &= ~RCC_AHB1RSTR_ETHRST;
    __asm volatile ("dsb sy" ::: "memory");
    delay(10000);

#if TZEN_ENABLED
    /* The LAN8742A on NUCLEO-H563ZI is held in reset via NRST while
     * wolfBoot's SYSRESETREQ asserts it; the PHY needs up to 167 ms
     * after deassert to deliver REF_CLK on PA1. Without REF_CLK the
     * subsequent ETH DMA software reset (DMAMR.SWR) hangs and
     * stm32_eth_init returns -2. The TZEN=0 path inherits a much
     * longer board-power-on settle, so this only matters for the
     * wolfBoot-launched flow. ~200 ms at 32 MHz is enough headroom. */
    delay(2000000);
#endif

    uart_puts("Initializing Ethernet MAC...\n");
    ll = wolfIP_getdev(IPStack);
    ret = stm32_eth_init(ll, NULL);
    if (ret < 0) {
        uart_puts("  ERROR: stm32_eth_init failed (");
        uart_puthex((uint32_t)ret);
        uart_puts(")\n");
    } else {
        uart_puts("  PHY link: ");
        uart_puts((ret & 0x100) ? "UP" : "DOWN");
        uart_puts(", PHY addr: ");
        uart_puthex(ret & 0xFF);
        uart_puts("\n  MAC: ");
        {
            int mi;
            for (mi = 0; mi < 6; mi++) {
                if (mi > 0) uart_puts(":");
                uart_puthex8(ll->mac[mi]);
            }
        }
        uart_puts("\n");
    }
#endif /* ENABLE_WOLFHAL */

#ifdef ENABLE_DOT1X
    /* Wired IEEE 802.1X EAP-TLS: authenticate at layer 2 (EAPOL/0x888E)
     * before any IP setup. Self-contained one-shot against an 802.1X
     * authenticator such as hostapd driver=wired; needs no IP address. */
    uart_puts("\n=== Wired 802.1X EAP-TLS (wolfSupplicant) ===\n");
    if (dot1x_eaptls_run(IPStack, uart_puts) == 0) {
        uart_puts("=== 802.1X: AUTHENTICATED ===\n\n");
    } else {
        uart_puts("=== 802.1X: authentication FAILED ===\n\n");
    }
#endif

#ifdef ENABLE_VLAN
    /* 802.1Q VLAN sub-interface: create a logical interface on top of the
     * physical (untagged) interface and run all traffic through it. The
     * physical interface stays without an IP; sockets bound on the VLAN
     * IP will automatically tag outgoing frames and accept incoming frames
     * matching the configured VID. */
    {
        unsigned int vlan_idx = 0;
        ip4 vip = atoip4(VLAN_IP);
        ip4 vnm = atoip4(VLAN_MASK);
        ip4 vgw = atoip4(VLAN_GW);
        int v_ret;

        uart_puts("Creating VLAN sub-interface VID=");
        uart_putdec((uint32_t)(VLAN_VID));
        uart_puts(" PCP=");
        uart_putdec((uint32_t)(VLAN_PCP));
        uart_puts(" on physical if 0\n");
        v_ret = wolfIP_vlan_create(IPStack, 0, (uint16_t)(VLAN_VID),
                                   (uint8_t)(VLAN_PCP), 0, &vlan_idx);
        if (v_ret < 0) {
            uart_puts("  ERROR: wolfIP_vlan_create failed (-");
            uart_putdec((uint32_t)(-v_ret));
            uart_puts(")\n");
        } else {
            uart_puts("  VLAN sub-iface at idx ");
            uart_putdec((uint32_t)vlan_idx);
            uart_puts("\n  IP: ");
            uart_putip4(vip);
            uart_puts("\n  Mask: ");
            uart_putip4(vnm);
            uart_puts("\n  GW: ");
            uart_putip4(vgw);
            uart_puts("\n");
            wolfIP_ipconfig_set_ex(IPStack, vlan_idx, vip, vnm, vgw);
        }
    }
#else /* ENABLE_VLAN */
#ifdef DHCP
    {
        uint32_t dhcp_start_tick;
        uint32_t dhcp_timeout;
        int dhcp_ret;

        /* Safety-net tick timeout. Must cover the worst case: server
         * OFFER delivery delay (host ARP chicken-and-egg, up to ~3s) +
         * RFC 4331 DAD (3 probes, ~3s after the ACK). 5000 was too
         * tight once DAD landed and the device fell back to the static
         * IP while the test still pinged the leased one. */
        dhcp_timeout = 10000;

        uart_puts("Starting DHCP client...\n");
        dhcp_ret = dhcp_client_init(IPStack);
        if (dhcp_ret < 0) {
            uart_puts("  DHCP init failed (-");
            uart_putdec((uint32_t)(-dhcp_ret));
            uart_puts(")\n");
        } else {
            uart_puts("  DHCP discover sent, waiting for lease...\n");
            /* Wait for DHCP to complete - poll frequently */
#ifdef ENABLE_WOLFHAL
            dhcp_start_tick = board_get_tick();
#else
            dhcp_start_tick = tick;
#endif
#if defined(DEBUG_H5_ETH) && !defined(ENABLE_WOLFHAL)
            {
                uint32_t dbg_polls = 0, dbg_pkts = 0;
                volatile uint32_t *probe_ns = (volatile uint32_t *)0x2009aa40u;
                volatile uint32_t *probe_s  = (volatile uint32_t *)0x3009aa40u;
                uint32_t before_ns, after_ns, after_s;
                /* CPU write to NS alias, read back via NS and S */
                before_ns = *probe_ns;
                *probe_ns = 0xC1A55B17u;  /* known pattern */
                __asm volatile ("dsb sy" ::: "memory");
                after_ns = *probe_ns;
                after_s  = *probe_s;
                uart_puts("  PROBE 0x2009aa40 before=0x"); uart_puthex(before_ns);
                uart_puts(" after_ns=0x"); uart_puthex(after_ns);
                uart_puts(" after_s=0x"); uart_puthex(after_s);
                uart_puts("\n");
                stm32_eth_get_stats(&dbg_polls, &dbg_pkts);
                uart_puts("  ETH t0: polls=");
                uart_putdec(dbg_polls);
                uart_puts(" rx_pkts=");
                uart_putdec(dbg_pkts);
                uart_puts(" tx_pkts=");
                uart_putdec(stm32_eth_get_tx_count());
                uart_puts(" mac_tx=");
                uart_putdec(stm32_eth_get_mac_tx_frames());
                uart_puts(" mac_rx=");
                uart_putdec(stm32_eth_get_mac_rx_frames());
                uart_puts(" dmacsr=0x");
                uart_puthex(stm32_eth_get_dmacsr());
                uart_puts("\n");
            }
#endif
            while (!dhcp_bound(IPStack) && dhcp_client_is_running(IPStack)) {
#ifdef ENABLE_WOLFHAL
                /* Real millisecond tick from the SysTick BSP. */
                tick = board_get_tick();
                (void)wolfIP_poll(IPStack, tick);
#else
                /* Poll the stack - this processes received packets and sends pending data */
                (void)wolfIP_poll(IPStack, tick);
                /* Increment tick counter (approximate 1ms per iteration at 64MHz HSI)
                 * volatile loop ~8 cycles/iter: 8000 * 8 / 64MHz = 1ms */
                tick++;
                delay(8000);
#endif
#if defined(DEBUG_H5_ETH) && !defined(ENABLE_WOLFHAL)
                if ((tick - dhcp_start_tick) % 500 == 0) {
                    uint32_t dbg_polls = 0, dbg_pkts = 0;
                    stm32_eth_get_stats(&dbg_polls, &dbg_pkts);
                    uart_puts("  ETH t=");
                    uart_putdec(tick - dhcp_start_tick);
                    uart_puts(" rx_pkts=");
                    uart_putdec(dbg_pkts);
                    uart_puts(" tx_pkts=");
                    uart_putdec(stm32_eth_get_tx_count());
                    uart_puts(" mac_tx=");
                    uart_putdec(stm32_eth_get_mac_tx_frames());
                    uart_puts(" mac_rx=");
                    uart_putdec(stm32_eth_get_mac_rx_frames());
                    uart_puts(" rx_crc_err=");
                    uart_putdec(stm32_eth_get_mac_rx_errors());
                    uart_puts(" dmacsr=0x");
                    uart_puthex(stm32_eth_get_dmacsr());
                    uart_puts(" rx_des3=0x");
                    uart_puthex(stm32_eth_get_rx_des3());
                    uart_puts(" tx0_des3=0x");
                    uart_puthex(stm32_eth_get_tx_des3(0));
                    uart_puts("\n");
                }
#endif
                /* Check for timeout */
                if ((tick - dhcp_start_tick) > dhcp_timeout)
                    break;
            }
            if (dhcp_bound(IPStack)) {
                ip4 ip = 0, nm = 0, gw = 0;
                wolfIP_ipconfig_get(IPStack, &ip, &nm, &gw);
                uart_puts("DHCP configuration received:\n");
                uart_puts("  IP: ");
                uart_putip4(ip);
                uart_puts("\n  Mask: ");
                uart_putip4(nm);
                uart_puts("\n  GW: ");
                uart_putip4(gw);
                uart_puts("\n");
            } else {
                ip4 ip = atoip4(WOLFIP_IP);
                ip4 nm = atoip4(WOLFIP_NETMASK);
                ip4 gw = atoip4(WOLFIP_GW);
                uart_puts("  DHCP timeout - falling back to static IP\n");
                uart_puts("  IP: ");
                uart_putip4(ip);
                uart_puts("\n  Mask: ");
                uart_putip4(nm);
                uart_puts("\n  GW: ");
                uart_putip4(gw);
                uart_puts("\n");
                wolfIP_ipconfig_set(IPStack, ip, nm, gw);
            }
        }
    }
#else
    {
        ip4 ip = atoip4(WOLFIP_IP);
        ip4 nm = atoip4(WOLFIP_NETMASK);
        ip4 gw = atoip4(WOLFIP_GW);
        uart_puts("Setting IP configuration:\n");
        uart_puts("  IP: ");
        uart_putip4(ip);
        uart_puts("\n  Mask: ");
        uart_putip4(nm);
        uart_puts("\n  GW: ");
        uart_putip4(gw);
        uart_puts("\n");
        wolfIP_ipconfig_set(IPStack, ip, nm, gw);
    }
#endif
#endif /* ENABLE_VLAN */

#ifdef WOLFIP_USE_FREERTOS
    uart_puts("Starting FreeRTOS BSD socket layer...\n");
    ret = wolfip_freertos_socket_init(IPStack, 4, 1024);
    if (ret < 0) {
        uart_puts("ERROR: FreeRTOS socket init failed\n");
        return 1;
    }

#ifdef ENABLE_HTTPS
    uart_puts("Creating FreeRTOS HTTPS task on port 443...\n");
    ret = https_server_freertos_start(IPStack, HTTPS_WEB_PORT, uart_puts);
    if (ret < 0) {
        uart_puts("ERROR: FreeRTOS HTTPS task init failed\n");
        return 1;
    }
#else
    uart_puts("Creating FreeRTOS TCP echo task on port 7...\n");
    ret = echo_server_freertos_start(IPStack, ECHO_PORT, uart_puts);
    if (ret < 0) {
        uart_puts("ERROR: FreeRTOS echo task init failed\n");
        return 1;
    }
#endif

    uart_puts("Starting FreeRTOS scheduler...\n");
#ifdef ENABLE_HTTPS
    uart_puts("  HTTPS Server: port 443\n");
#else
    uart_puts("  TCP Echo: port 7\n");
#endif
    vTaskStartScheduler();
    uart_puts("ERROR: vTaskStartScheduler returned\n");
    return 1;
#else
    uart_puts("Creating TCP socket on port 7...\n");
    listen_fd = wolfIP_sock_socket(IPStack, AF_INET, IPSTACK_SOCK_STREAM, 0);
    wolfIP_register_callback(IPStack, listen_fd, echo_cb, IPStack);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(ECHO_PORT);
    addr.sin_addr.s_addr = 0;
    (void)wolfIP_sock_bind(IPStack, listen_fd, (struct wolfIP_sockaddr *)&addr, sizeof(addr));
    (void)wolfIP_sock_listen(IPStack, listen_fd, 1);

#ifdef ENABLE_TLS
    uart_puts("Initializing TLS server on port 8443...\n");
    if (tls_server_init(IPStack, TLS_PORT, uart_puts) < 0) {
        uart_puts("ERROR: TLS server init failed\n");
    }

#ifdef ENABLE_TLS_CLIENT
    uart_puts("Initializing TLS client...\n");
    if (tls_client_init(IPStack, uart_puts) < 0) {
        uart_puts("ERROR: TLS client init failed\n");
    }
#endif
#endif

#ifdef ENABLE_HTTPS
    uart_puts("Initializing HTTPS server on port 443...\n");

    /* Create SSL context for HTTPS */
    https_ssl_ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (https_ssl_ctx) {
        wolfSSL_CTX_use_certificate_buffer(https_ssl_ctx,
            (const unsigned char *)server_cert_pem, strlen(server_cert_pem),
            SSL_FILETYPE_PEM);
        wolfSSL_CTX_use_PrivateKey_buffer(https_ssl_ctx,
            (const unsigned char *)server_key_pem, strlen(server_key_pem),
            SSL_FILETYPE_PEM);

        if (httpd_init(&https_server, IPStack, HTTPS_WEB_PORT, https_ssl_ctx) == 0) {
            httpd_register_handler(&https_server, "/", https_status_handler);
            uart_puts("HTTPS: Server ready on port 443\n");
        } else {
            uart_puts("ERROR: HTTPS server init failed\n");
        }
    } else {
        uart_puts("ERROR: HTTPS SSL context failed\n");
    }
#endif

#ifdef ENABLE_SSH
    uart_puts("Initializing SSH server on port 22...\n");
    if (ssh_server_init(IPStack, SSH_PORT, uart_puts) < 0) {
        uart_puts("ERROR: SSH server init failed\n");
    }
#endif

#ifdef ENABLE_MQTT
    uart_puts("Initializing MQTT client...\n");
    {
        mqtt_client_config_t mqtt_config = {
            .broker_ip = "54.36.178.49",  /* test.mosquitto.org IP (updated) */
            .broker_port = 8883,           /* TLS port */
            .client_id = "wolfip-stm32h563",
            .publish_topic = "wolfip/status",
            .keep_alive_sec = 60
        };
        if (mqtt_client_init(IPStack, &mqtt_config, uart_puts) < 0) {
            uart_puts("ERROR: MQTT client init failed\n");
        }
    }
#endif

#ifdef ENABLE_MQTT_BROKER
    uart_puts("Initializing MQTT broker...\n");
    {
        mqtt_broker_config_t broker_config = {
            .port = 8883,
            .use_tls = 1
        };
        if (mqtt_broker_init(IPStack, &broker_config, uart_puts) < 0) {
            uart_puts("ERROR: MQTT broker init failed\n");
        }
    }
#endif

#ifdef ENABLE_TFTP
    uart_puts("Initializing TFTP client demo...\n");
    {
        ip4 srv = atoip4(TFTP_SERVER_IP);
        uart_puts("  TFTP server: ");
        uart_putip4(srv);
        uart_puts("\n  TFTP file: ");
        uart_puts(TFTP_FETCH_FILENAME);
        uart_puts("\n");
        if (tftp_client_demo_start(IPStack, srv, TFTP_FETCH_FILENAME,
                uart_puts) < 0) {
            uart_puts("ERROR: TFTP client init failed\n");
        }
    }
#endif

    uart_puts("Entering main loop. Ready for connections!\n");
    uart_puts("  TCP Echo: port 7\n");
#ifdef ENABLE_TLS_CLIENT
    uart_puts("  TLS Client: will connect to Google after ~2s\n");
#endif
#ifdef ENABLE_HTTPS
    uart_puts("  HTTPS Server: port 443\n");
#endif
#ifdef ENABLE_SSH
    uart_puts("  SSH Server: port 22\n");
#endif
#ifdef ENABLE_MQTT
    uart_puts("  MQTT Client: connecting to broker\n");
#endif

    for (;;) {
#ifdef ENABLE_WOLFHAL
        tick = board_get_tick();
        (void)wolfIP_poll(IPStack, tick);
#else
        (void)wolfIP_poll(IPStack, tick++);
#endif

#ifdef ENABLE_HTTPS
        /* Update HTTPS server status info for handler */
        wolfIP_ipconfig_get(IPStack, &https_device_ip, NULL, NULL);
        https_uptime_sec = (uint32_t)(tick / 1000);
#endif

#ifdef ENABLE_SSH
        /* Poll SSH server */
        ssh_server_poll();
#endif

#ifdef ENABLE_TFTP
        tftp_client_demo_poll(tick);
#endif

#ifdef ENABLE_MQTT
        /* Poll MQTT client */
        mqtt_client_poll();

        /* Publish status periodically (every ~60 seconds) */
        {
            static uint64_t last_publish_tick = 0;
            if (mqtt_client_is_connected() &&
                (tick - last_publish_tick) > 60000) {
                char status_msg[64];
                ip4 ip = 0;
                wolfIP_ipconfig_get(IPStack, &ip, NULL, NULL);

                /* Format: "STM32H563 online, IP: x.x.x.x, uptime: XXXXX" */
                strcpy(status_msg, "STM32H563 online, uptime: ");
                {
                    char num_buf[12];
                    uint32_t uptime = (uint32_t)(tick / 1000);
                    int i = 0, j;
                    char tmp[12];

                    if (uptime == 0) {
                        num_buf[0] = '0';
                        num_buf[1] = '\0';
                    } else {
                        while (uptime > 0 && i < 11) {
                            tmp[i++] = '0' + (uptime % 10);
                            uptime /= 10;
                        }
                        j = 0;
                        while (i > 0) {
                            num_buf[j++] = tmp[--i];
                        }
                        num_buf[j] = '\0';
                    }
                    strcat(status_msg, num_buf);
                }
                strcat(status_msg, "s");

                mqtt_client_publish(status_msg);
                last_publish_tick = tick;
            }
        }
#endif

#ifdef ENABLE_MQTT_BROKER
        /* Poll MQTT broker */
        mqtt_broker_poll();

        /* Update broker uptime counter (approximate seconds from tick) */
        broker_uptime_sec = (unsigned long)(tick / 1000);
#endif

#ifdef ENABLE_TLS_CLIENT
        /* TLS client test: connect to Google after network settles */
        if (!tls_client_test_started && tick > 5000) {
            uart_puts("\n--- TLS Client Test: Connecting to Google ---\n");
            uart_puts("Target: ");
            uart_puts(GOOGLE_IP);
            uart_puts(":");
            uart_putdec(GOOGLE_HTTPS_PORT);
            uart_puts("\n");

            if (tls_client_connect(GOOGLE_IP, GOOGLE_HTTPS_PORT, tls_response_cb, NULL) == 0) {
                uart_puts("TLS Client: Connection initiated\n");
            } else {
                uart_puts("TLS Client: Failed to start connection\n");
            }
            tls_client_test_started = 1;
        }

        /* Poll TLS client state machine */
        tls_client_poll();

        /* Send HTTP request once TLS handshake completes */
        if (tls_client_is_connected() && !tls_client_test_done) {
            static int request_sent = 0;
            if (!request_sent) {
                const char *http_req = "GET / HTTP/1.1\r\n"
                                       "Host: google.com\r\n"
                                       "Connection: close\r\n\r\n";
                uart_puts("TLS Client: Sending HTTP GET request...\n");
                if (tls_client_send(http_req, (int)strlen(http_req)) > 0) {
                    uart_puts("TLS Client: Request sent\n");
                } else {
                    uart_puts("TLS Client: Send failed\n");
                }
                request_sent = 1;
            }
        }
#endif

        /* Toggle LED every ~256K iterations as heartbeat */
        if ((tick & 0x3FFFF) == 0) {
            led_toggle();
        }
    }
    return 0;
#endif
}
