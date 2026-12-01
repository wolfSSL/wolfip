# WIZnet W5100S-EVB-Pico (RP2040 + W5100S) port Makefile
#
# Bare metal, no pico-sdk. Clocks, pins, UART, SPI, flash, RNG and the
# W5100S come from the wolfHAL drivers in lib/wolfHAL (WOLFHAL_ROOT).
#
#   make                    DHCP + TCP/UDP echo on port 7
#   make SPEED_TEST=1       TCP throughput: discard on port 9, chargen on 19
#   make SYS_MHZ=12         clk_sys from the crystal, PLL off (default 125)
#   make SPI_HZ=8000000     W5100S SPI clock limit (default 33300000)
#   make RAM_CODE=1         run the stack, driver and SPI code from SRAM
#                           (about 17 KB more RAM, 1.6x the TCP throughput)
#   make OPT=-O2            optimization level (default -Os)
#   make XIP_QUAD=4         quad flash read at clk_sys / 4 (2 = clk_sys / 2)
#   make NET_CONSOLE=1      unauthenticated UDP status/reset port 9999,
#                           for bring-up without a UART (not for products)
#   make WOLFBOOT=1 factory.uf2
#                           image for the wolfBoot BOOT partition, signed and
#                           joined with wolfBoot (build wolfBoot first, from
#                           config/examples/rp2040.config in WOLFBOOT_ROOT)
#   make WOLFBOOT=1 ENABLE_TFTP=1 TFTP_SERVER=192.168.12.1
#                           console key 't' fetches TFTP_FILE (update.bin)
#                           from TFTP_SERVER into the UPDATE partition and
#                           resets for wolfBoot to install it
#   make ENABLE_TLS=1       TLS 1.3 echo server on port 8443 (wolfSSL from
#                           WOLFSSL_ROOT, default ../wolfssl beside wolfip)
#   make WOLFCRYPT_BENCH=1  as ENABLE_TLS=1, plus console key 'c' to run the
#                           wolfCrypt benchmark
#
# Output: app.elf, app.bin, app.uf2. Copy app.uf2 (or factory.uf2) to the
# RPI-RP2 drive the board presents in BOOTSEL mode.

CROSS_PREFIX ?= arm-none-eabi-
CC      := $(CROSS_PREFIX)gcc
OBJCOPY := $(CROSS_PREFIX)objcopy
SIZE    := $(CROSS_PREFIX)size
PYTHON  ?= python3

ROOT := ../../..
WOLFHAL_ROOT ?= $(ROOT)/lib/wolfHAL
BOARD_DIR := boards/w5100s_evb_pico

ifeq ($(wildcard $(WOLFHAL_ROOT)/wolfHAL/wolfHAL.h),)
$(error wolfHAL not found at $(WOLFHAL_ROOT). Initialize the submodule: git -C $(abspath $(ROOT)) submodule update --init lib/wolfHAL (or set WOLFHAL_ROOT))
endif

SYS_MHZ    ?= 125
SPI_HZ     ?= 33300000
SPEED_TEST ?= 0
NET_CONSOLE ?= 0
RAM_CODE   ?= 0
XIP_QUAD   ?= 0
OPT        ?= -Os

ENABLE_TLS ?= 0
WOLFCRYPT_BENCH ?= 0
ifeq ($(WOLFCRYPT_BENCH),1)
ENABLE_TLS := 1
endif
WOLFSSL_ROOT ?= $(ROOT)/../wolfssl
TLS_PORT   ?= 8443
WOLFBOOT   ?= 0
ENABLE_TFTP ?= 0
TFTP_SERVER ?= 192.168.12.1
TFTP_FILE   ?= update.bin
TFTP_PORT   ?= 69
APP_VERSION ?= 1

WOLFBOOT_ROOT ?= $(ROOT)/../wolfboot
WOLFBOOT_SIGN_KEY ?= $(WOLFBOOT_ROOT)/wolfboot_signing_private_key.der
# Must match the wolfBoot configuration (config/examples/rp2040.config).
WOLFBOOT_BOOT_OFFSET       ?= 0x10000
WOLFBOOT_PARTITION_SIZE    ?= 0xF0000
WOLFBOOT_IMAGE_HEADER_SIZE ?= 256
WOLFBOOT_HASH              ?= SHA256
WOLFBOOT_SIGN_ARGS         ?= --ecc256 --sha256

LDDEFS :=
ifeq ($(ENABLE_TLS),1)
LDDEFS += -DSTACK_SIZE=0x4000
endif
ifeq ($(RAM_CODE),1)
LDDEFS += -DRAM_CODE
endif

CFLAGS := -mcpu=cortex-m0plus -mthumb $(OPT) -ffreestanding
CFLAGS += -fdata-sections -ffunction-sections
CFLAGS += -g -ggdb -Wall -Wextra -Werror
CFLAGS += -I. -I$(ROOT) -I$(ROOT)/src
CFLAGS += -I$(WOLFHAL_ROOT) -I$(BOARD_DIR) -I$(ROOT)/src/port/wolfHAL
CFLAGS += -DWHAL_CFG_RP2040_GPIO_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_PL011_UART_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_PL022_SPI_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_RP2040_FLASH_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_RP2040_RNG_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_W5100S_ETH_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_W5100S_ETH_PHY_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_RP2040_WATCHDOG_DIRECT_API_MAPPING
# Short, so the console keeps answering while there is no cable.
CFLAGS += -DWOLFHAL_ETH_LINK_TIMEOUT_MS=1000
CFLAGS += -DBOARD_SYS_MHZ=$(SYS_MHZ) -DBOARD_ETH_SPI_HZ=$(SPI_HZ)UL
ifeq ($(SPEED_TEST),1)
CFLAGS += -DSPEED_TEST
endif
ifneq ($(XIP_QUAD),0)
CFLAGS += -DXIP_QUAD=$(XIP_QUAD)
endif
UDP_SOCKETS := 2
ifeq ($(NET_CONSOLE),1)
CFLAGS += -DNET_CONSOLE
UDP_SOCKETS := 3
endif
ifeq ($(ENABLE_TFTP),1)
ifneq ($(WOLFBOOT),1)
$(error ENABLE_TFTP=1 needs WOLFBOOT=1)
endif
CFLAGS += -DENABLE_TFTP -DWOLFIP_ENABLE_TFTP=1 -I$(ROOT)/src/tftp
CFLAGS += -DTFTP_SERVER_IP=\"$(TFTP_SERVER)\" -DTFTP_FILENAME=\"$(TFTP_FILE)\"
CFLAGS += -DWOLFTFTP_PORT=$(TFTP_PORT)U
UDP_SOCKETS := 4
endif
ifeq ($(findstring MAX_UDPSOCKETS,$(EXTRA_CFLAGS)),)
CFLAGS += -DMAX_UDPSOCKETS=$(UDP_SOCKETS)
endif
ifeq ($(ENABLE_TLS),1)
ifeq ($(wildcard $(WOLFSSL_ROOT)/wolfssl/ssl.h),)
$(error wolfSSL not found at $(WOLFSSL_ROOT); set WOLFSSL_ROOT)
endif
CFLAGS += -DENABLE_TLS -DTLS_PORT=$(TLS_PORT)U -DWOLFSSL_USER_SETTINGS
CFLAGS += -DWOLFSSL_WOLFIP -I$(WOLFSSL_ROOT) -I$(ROOT)/src/port
ifeq ($(WOLFCRYPT_BENCH),1)
CFLAGS += -DWOLFCRYPT_BENCH
endif
endif
ifeq ($(WOLFBOOT),1)
CFLAGS += -DWOLFBOOT_APP -I$(WOLFBOOT_ROOT)/include
CFLAGS += -DWOLFBOOT_HASH_$(WOLFBOOT_HASH) -DIMAGE_HEADER_SIZE=$(WOLFBOOT_IMAGE_HEADER_SIZE)
LDDEFS += -DWOLFBOOT_APP
LDDEFS += -DWOLFBOOT_APP_ORIGIN="0x10000000 + $(WOLFBOOT_BOOT_OFFSET) + $(WOLFBOOT_IMAGE_HEADER_SIZE)"
LDDEFS += -DWOLFBOOT_APP_LENGTH="$(WOLFBOOT_PARTITION_SIZE) - $(WOLFBOOT_IMAGE_HEADER_SIZE)"
endif
CFLAGS += $(EXTRA_CFLAGS)

LDFLAGS ?= -nostdlib -T target.ld -Wl,-gc-sections

WHAL_OBJS := reg.o rp2040_gpio.o pl011_uart.o pl022_spi.o rp2040_flash.o \
    rp2040_rng.o rp2040_watchdog.o w5100s_eth.o w5100s_eth_phy.o
APP_OBJS := startup.o syscalls.o main.o rp2040_periph.o wolfHAL_board.o \
    wolfhal_eth.o $(WHAL_OBJS)
ifeq ($(WOLFBOOT),1)
ALL_OBJS := $(APP_OBJS) libwolfboot.o wolfip.o
ifeq ($(ENABLE_TFTP),1)
ALL_OBJS += tftp_update.o wolftftp.o
endif
else
# The second-stage boot the ROM loads from the first 256 bytes of flash.
ALL_OBJS := boot2.o $(APP_OBJS) wolfip.o
endif

vpath %.c $(BOARD_DIR) $(ROOT)/src/port/wolfHAL $(WOLFHAL_ROOT)/src \
    $(WOLFHAL_ROOT)/src/gpio $(WOLFHAL_ROOT)/src/uart $(WOLFHAL_ROOT)/src/spi \
    $(WOLFHAL_ROOT)/src/flash $(WOLFHAL_ROOT)/src/rng $(WOLFHAL_ROOT)/src/eth \
    $(WOLFHAL_ROOT)/src/watchdog $(WOLFHAL_ROOT)/src/eth_phy

ifeq ($(ENABLE_TLS),1)
WOLFSSL_NAMES := aes sha sha256 sha512 hmac hash kdf random ecc asn coding \
    wc_port memory wolfmath sp_int sp_armthumb chacha chacha20_poly1305 \
    poly1305 signature logging error wc_encrypt \
    ssl tls tls13 internal keys wolfio
ifeq ($(WOLFCRYPT_BENCH),1)
WOLFSSL_NAMES += benchmark
endif
ALL_OBJS += $(addprefix wolfssl_,$(addsuffix .o,$(WOLFSSL_NAMES)))
ALL_OBJS += wolfssl_io.o tls_echo.o
endif

all: app.uf2 app.bin
	@$(SIZE) app.elf

# Rebuild everything when the build options change.
build.cfg: FORCE
	$(file >$@.tmp,$(CC) $(CFLAGS) $(LDDEFS))
	@cmp -s $@.tmp $@ || cp $@.tmp $@
	@rm -f $@.tmp

target.ld: target.ld.in FORCE
	$(CC) -E -P -x c $(LDDEFS) $< -o $@.tmp
	@cmp -s $@.tmp $@ || cp $@.tmp $@
	@rm -f $@.tmp

app.elf: $(ALL_OBJS) target.ld
	$(CC) $(CFLAGS) $(ALL_OBJS) $(LDFLAGS) \
	    -Wl,--start-group -lc -lm -lgcc -lnosys -Wl,--end-group -o $@

app.bin: app.elf
	$(OBJCOPY) -O binary $< $@

app.uf2: app.elf
	$(PYTHON) $(ROOT)/src/port/rp2350_cyw43439/tools/elf2uf2.py $< $@ \
	    --family rp2040

%.o: %.c board.h config.h rp2040.h $(BOARD_DIR)/wolfHAL_board.h build.cfg
	$(CC) $(CFLAGS) -c $< -o $@

# wolfHAL drivers: built with wolfHAL's own warning level, not -Wextra.
$(WHAL_OBJS) boot2.o: %.o: %.c $(BOARD_DIR)/wolfHAL_board.h build.cfg
	$(CC) $(CFLAGS) -Wno-extra -Wno-error -c $< -o $@

# wolfSSL sources live in three directories; build them here, with relaxed
# warnings.
wolfssl_%.o: $(WOLFSSL_ROOT)/wolfcrypt/src/%.c user_settings.h build.cfg
	$(CC) $(CFLAGS) -Wno-error -w -c $< -o $@

wolfssl_%.o: $(WOLFSSL_ROOT)/src/%.c user_settings.h build.cfg
	$(CC) $(CFLAGS) -Wno-error -w -c $< -o $@

wolfssl_%.o: $(WOLFSSL_ROOT)/wolfcrypt/benchmark/%.c user_settings.h build.cfg
	$(CC) $(CFLAGS) -Wno-error -w -c $< -o $@

wolfssl_io.o: $(ROOT)/src/port/wolfssl_io.c build.cfg
	$(CC) $(CFLAGS) -c $< -o $@

wolftftp.o: $(ROOT)/src/tftp/wolftftp.c $(ROOT)/src/tftp/wolftftp.h build.cfg
	$(CC) $(CFLAGS) -c $< -o $@

libwolfboot.o: $(WOLFBOOT_ROOT)/src/libwolfboot.c build.cfg
	$(CC) $(CFLAGS) -Wno-unused-parameter -c $< -o $@

# Signed image for the BOOT (v1) or UPDATE (later versions) partition.
app_v$(APP_VERSION)_signed.bin: app.bin $(WOLFBOOT_SIGN_KEY)
	IMAGE_HEADER_SIZE=$(WOLFBOOT_IMAGE_HEADER_SIZE) \
	    $(WOLFBOOT_ROOT)/tools/keytools/sign $(WOLFBOOT_SIGN_ARGS) \
	    app.bin $(WOLFBOOT_SIGN_KEY) $(APP_VERSION)

signed: app_v$(APP_VERSION)_signed.bin

# wolfBoot padded to the BOOT partition, then the signed image.
factory.bin: app_v$(APP_VERSION)_signed.bin $(WOLFBOOT_ROOT)/wolfboot.bin
	$(OBJCOPY) -I binary -O binary --pad-to=$(WOLFBOOT_BOOT_OFFSET) \
	    --gap-fill=0xFF $(WOLFBOOT_ROOT)/wolfboot.bin wolfboot_padded.bin
	cat wolfboot_padded.bin $< > $@

factory.uf2: factory.bin
	$(PYTHON) $(ROOT)/src/port/rp2350_cyw43439/tools/elf2uf2.py $< $@ \
	    --family rp2040 --base 0x10000000

wolfip.o: $(ROOT)/src/wolfip.c config.h build.cfg
	$(CC) $(CFLAGS) -Wno-unused-variable -Wno-unused-function \
	    -Wno-unused-parameter -Wno-sign-compare \
	    -Wno-missing-field-initializers -c $< -o $@

size: app.elf
	@$(SIZE) app.elf

clean:
	rm -f *.o app.elf app.bin app.uf2 app.map target.ld build.cfg \
	    app_v*_signed.bin wolfboot_padded.bin factory.bin factory.uf2

FORCE:

.PHONY: all size clean signed FORCE
