# wolfIP on the NXP FRDM-MCXN947 and FRDM-MCXN947T, built against the
# MCUXpresso SDK (github.com/nxp-mcuxpresso/mcuxsdk-manifests).
#
#   make MCUXPRESSO=<sdk>/mcuxsdk [BOARD=frdmmcxn947t] [ENABLE_TLS=1]

CROSS_COMPILE ?= arm-none-eabi-
CC      := $(CROSS_COMPILE)gcc
OBJCOPY := $(CROSS_COMPILE)objcopy
SIZE    := $(CROSS_COMPILE)size

ROOT := ../../..
BOARD ?= frdmmcxn947
ENABLE_TLS ?= 0
ENABLE_IRQ ?= 0
WOLFSSL_ROOT ?= $(ROOT)/../wolfssl
BUILD ?= build/$(BOARD)

ifeq ($(BOARD),frdmmcxn947)
  DEVICE := MCXN947
  CPU := MCXN947VDF_cm33_core0
  BOARD_NAME := FRDM-MCXN947
else ifeq ($(BOARD),frdmmcxn947t)
  DEVICE := MCXN947T
  CPU := MCXN947TVDF_cm33_core0
  BOARD_NAME := FRDM-MCXN947T
else
  $(error BOARD must be frdmmcxn947 or frdmmcxn947t)
endif

ifneq ($(MAKECMDGOALS),clean)
ifeq ($(wildcard $(MCUXPRESSO)/devices/MCX/MCXN/$(DEVICE)),)
  $(error Set MCUXPRESSO to the mcuxsdk directory of an MCUXpresso SDK with the $(DEVICE))
endif
endif

# The MCXN947T has its own device headers and shares the MCXN947 drivers
SDK_FAMILY  := $(MCUXPRESSO)/devices/MCX/MCXN
SDK_DEVICE  := $(SDK_FAMILY)/$(DEVICE)
SDK_DRIVERS := $(SDK_FAMILY)/MCXN947/drivers
SDK_BOARD   := $(MCUXPRESSO)/examples/_boards/$(BOARD)
LDSCRIPT    := $(SDK_DEVICE)/gcc/$(DEVICE)_cm33_core0_flash.ld

ARCHFLAGS := -mcpu=cortex-m33 -mfpu=fpv5-sp-d16 -mfloat-abi=hard -mthumb
CFLAGS := $(ARCHFLAGS) -std=gnu99 -Os -g -ffunction-sections -fdata-sections
CFLAGS += -Wall -Wextra -Werror
CFLAGS += -DCPU_$(CPU) -DBOARD_NAME=\"$(BOARD_NAME)\"
CFLAGS += -DNXP_MCXN_ENET_IRQ=$(ENABLE_IRQ)
# This directory first, for its config.h and dwc_eqos_port.h
CFLAGS += -I. -I$(ROOT)/src/port/dwc_eqos -I$(ROOT) -I$(ROOT)/src
CFLAGS += $(addprefix -isystem ,$(SDK_BOARD) $(SDK_DEVICE) \
    $(SDK_DEVICE)/cm33_core0 $(SDK_DRIVERS) $(SDK_FAMILY)/periph \
    $(SDK_FAMILY)/periph1 $(MCUXPRESSO)/arch/arm/CMSIS/Core/Include \
    $(addprefix $(MCUXPRESSO)/drivers/,common lpflexcomm lpflexcomm/lpuart \
    lpuart mcx_spc port))
CFLAGS += -MMD -MP
CFLAGS += $(CFLAGS_EXTRA)

SRCS := main.c syscalls.c nxp_mcxn_enet.c $(ROOT)/src/port/dwc_eqos/dwc_eqos.c \
    $(ROOT)/src/wolfip.c

SDK_SRCS := $(SDK_BOARD)/clock_config.c \
    $(SDK_DEVICE)/system_$(DEVICE)_cm33_core0.c \
    $(SDK_DEVICE)/gcc/startup_$(DEVICE)_cm33_core0.S \
    $(SDK_DRIVERS)/fsl_clock.c $(SDK_DRIVERS)/fsl_reset.c \
    $(addprefix $(MCUXPRESSO)/drivers/,common/fsl_common.c \
    common/fsl_common_arm.c lpflexcomm/fsl_lpflexcomm.c mcx_spc/fsl_spc.c) \
    $(firstword $(wildcard $(addprefix $(MCUXPRESSO)/drivers/,\
    lpflexcomm/lpuart/fsl_lpuart.c lpuart/fsl_lpuart.c)))

STACK_SIZE ?= 0x2000
HEAP_SIZE ?= 0x400

ifeq ($(ENABLE_TLS),1)
  ifneq ($(MAKECMDGOALS),clean)
  ifeq ($(wildcard $(WOLFSSL_ROOT)/wolfssl/ssl.h),)
    $(error wolfSSL not found, set WOLFSSL_ROOT)
  endif
  endif
  STACK_SIZE := 0x4000
  HEAP_SIZE := 0x14000
  CFLAGS += -DENABLE_TLS -DWOLFSSL_USER_SETTINGS -DWOLFSSL_WOLFIP
  CFLAGS += -isystem $(WOLFSSL_ROOT) -I$(ROOT)/src/port
  SRCS += $(ROOT)/src/port/stm32h563/tls_server.c \
      $(ROOT)/src/port/wolfssl_io.c
  WOLFSSL_SRCS := $(addprefix $(WOLFSSL_ROOT)/,\
      $(addprefix src/,internal.c keys.c ssl.c tls.c tls13.c wolfio.c) \
      $(addprefix wolfcrypt/src/,aes.c asn.c chacha.c chacha20_poly1305.c \
      coding.c cryptocb.c curve25519.c ecc.c error.c \
      fe_operations.c hash.c hmac.c kdf.c logging.c memory.c poly1305.c \
      random.c sha256.c sha3.c sha512.c signature.c sp_c32.c sp_cortexm.c \
      sp_int.c wc_encrypt.c wc_mlkem.c wc_mlkem_poly.c wc_port.c wolfmath.c))
endif

OBJS := $(addprefix $(BUILD)/,$(addsuffix .o,$(notdir $(SRCS))))
EXT_OBJS := $(addprefix $(BUILD)/ext/,\
    $(addsuffix .o,$(notdir $(SDK_SRCS) $(WOLFSSL_SRCS))))

vpath %.c $(sort $(dir $(SRCS) $(SDK_SRCS) $(WOLFSSL_SRCS)))
vpath %.S $(sort $(dir $(SDK_SRCS)))

all: $(BUILD)/app.bin

$(BUILD)/app.bin: $(BUILD)/app.elf
	$(OBJCOPY) -O binary $< $@
	$(SIZE) $<

$(BUILD)/app.elf: $(OBJS) $(EXT_OBJS) $(BUILD)/options
	$(CC) $(ARCHFLAGS) -T $(LDSCRIPT) --specs=nano.specs --specs=nosys.specs \
	    -Wl,--gc-sections -Wl,-Map=$(BUILD)/app.map \
	    -Wl,--defsym=__stack_size__=$(STACK_SIZE) \
	    -Wl,--defsym=__heap_size__=$(HEAP_SIZE) $(OBJS) $(EXT_OBJS) -o $@

# Rebuild when the options change
OPTIONS := $(CFLAGS) $(STACK_SIZE) $(HEAP_SIZE) $(MCUXPRESSO) $(WOLFSSL_ROOT)
$(BUILD)/options: FORCE | $(BUILD)/ext
	@echo '$(OPTIONS)' | cmp -s - $@ || echo '$(OPTIONS)' > $@

$(OBJS) $(EXT_OBJS): Makefile $(BUILD)/options

$(BUILD)/%.c.o: %.c | $(BUILD)/ext
	$(CC) $(CFLAGS) -c $< -o $@

# Vendor and wolfSSL sources, without this port's warning level
$(BUILD)/ext/%.o: % | $(BUILD)/ext
	$(CC) $(CFLAGS) -w -c $< -o $@

$(BUILD)/ext:
	mkdir -p $@

clean:
	rm -rf build

-include $(OBJS:.o=.d) $(EXT_OBJS:.o=.d)

.PHONY: all clean FORCE
