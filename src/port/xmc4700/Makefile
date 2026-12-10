# wolfIP port for the Infineon XMC4700 Relax Kit (wolfHAL drivers)
#
#   make                         build app.elf / app.bin
#   make flash                   program over the on-board J-Link
#   make WOLFHAL_ROOT=<path>     build against an external wolfHAL tree

ifeq ($(origin CC),default)
CC := arm-none-eabi-gcc
endif
OBJCOPY ?= arm-none-eabi-objcopy
SIZE ?= arm-none-eabi-size

ROOT := ../../..
BOARD ?= xmc4700_relax
BOARD_DIR := boards/$(BOARD)
WOLFHAL_ROOT ?= $(ROOT)/lib/wolfHAL

CFLAGS := -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -Os -ffreestanding
CFLAGS += -fdata-sections -ffunction-sections -fno-common
CFLAGS += -g -ggdb -Wall -Wextra -Werror
CFLAGS += -I. -I$(ROOT) -I$(ROOT)/src -I$(ROOT)/src/port
CFLAGS += -I$(WOLFHAL_ROOT) -I$(BOARD_DIR) -I$(ROOT)/src/port/wolfHAL
CFLAGS += -DENABLE_WOLFHAL
CFLAGS += $(EXTRA_CFLAGS)

LDSCRIPT := $(BOARD_DIR)/linker.ld
LDFLAGS := -nostartfiles -T $(LDSCRIPT) -Wl,-gc-sections -Wl,-Map=app.map
LDFLAGS += --specs=nano.specs

SRCS := $(BOARD_DIR)/startup.c $(BOARD_DIR)/ivt.c
SRCS += main.c $(BOARD_DIR)/wolfHAL_board.c $(ROOT)/src/port/wolfHAL/wolfhal_eth.c
SRCS += $(ROOT)/src/wolfip.c

include $(BOARD_DIR)/board.mk

# Other ports compile the same sources with other flags, so the objects are
# kept out of the source tree.
BUILD_DIR := build/$(BOARD)
OBJS := $(addprefix $(BUILD_DIR)/,$(notdir $(SRCS:.c=.o)))
HAL_OBJS := $(addprefix $(BUILD_DIR)/,$(notdir $(patsubst %.c,%.o,\
              $(filter $(WOLFHAL_ROOT)/%,$(SRCS)))))
vpath %.c $(sort $(dir $(SRCS)))

JLINK ?= JLinkExe
JLINK_DEVICE ?= XMC4700-2048
JLINK_SERIAL ?=

all: app.bin
	$(SIZE) app.elf

app.elf: $(OBJS) $(LDSCRIPT)
	$(CC) $(CFLAGS) $(OBJS) $(LDFLAGS) -Wl,--start-group -lc -lgcc -lnosys -Wl,--end-group -o $@

app.bin: app.elf
	$(OBJCOPY) -O binary $< $@

$(HAL_OBJS): CFLAGS := $(filter-out -Werror,$(CFLAGS))

$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

$(BUILD_DIR):
	mkdir -p $@

-include $(OBJS:.o=.d)

flash: app.bin
	printf '%s\n' 'r' 'loadbin app.bin 0x0C000000' 'r' 'g' 'q' > flash.jlink
	$(JLINK) $(if $(JLINK_SERIAL),-USB $(JLINK_SERIAL)) -device $(JLINK_DEVICE) \
	    -if SWD -speed 4000 -autoconnect 1 -CommandFile flash.jlink

clean:
	rm -rf build
	rm -f app.elf app.bin app.map flash.jlink

.PHONY: all flash clean
