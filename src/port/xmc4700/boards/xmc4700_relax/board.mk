# wolfHAL settings for the Infineon XMC4700 Relax Kit.
#
# Included by the port Makefile, which owns the toolchain, base CFLAGS,
# include paths and linker script. This fragment adds the wolfHAL driver
# selection and the wolfHAL driver translation units. WOLFHAL_ROOT is set by
# the port Makefile.

# Direct-API-mapping driver selection: one concrete driver TU per domain,
# no generic dispatch layer.
CFLAGS += -DPLATFORM_XMC4
CFLAGS += -DWHAL_CFG_XMC4_GPIO_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_XMC4_UART_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_XMC4_UART_SINGLE_INSTANCE
CFLAGS += -DWHAL_CFG_XMC4_FLASH_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_XMC4_ETH_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_KSZ8081_ETH_PHY_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_SYSTICK_TIMER_DIRECT_API_MAPPING
CFLAGS += -DWHAL_CFG_64BIT_TICK

SRCS += $(WOLFHAL_ROOT)/src/reg.c
SRCS += $(WOLFHAL_ROOT)/src/eth/xmc4_eth.c
SRCS += $(WOLFHAL_ROOT)/src/eth_phy/ksz8081_eth_phy.c
SRCS += $(WOLFHAL_ROOT)/src/gpio/xmc4_gpio.c
SRCS += $(WOLFHAL_ROOT)/src/uart/xmc4_uart.c
SRCS += $(WOLFHAL_ROOT)/src/flash/xmc4_flash.c
SRCS += $(WOLFHAL_ROOT)/src/timer/systick.c
