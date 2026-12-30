CC?=gcc
CFLAGS:=-Wall -Werror -Wextra -I. -D_GNU_SOURCE
CFLAGS+=-g -ggdb -Wdeclaration-after-statement
EXTRA_CFLAGS?=
CFLAGS+=$(EXTRA_CFLAGS)
LDFLAGS+=-pthread
# debug flags:
#   CFLAGS+=-DDEBUG
#   CFLAGS+=-DDEBUG_TAP
#   CFLAGS+=-DDEBUG_ETH
#   CFLAGS+=-DDEBUG_IP
#   CFLAGS+=-DDEBUG_UDP
#   CFLAGS+=-DDEBUG_ESP

UNAME_S:=$(shell uname -s)
UNAME_M:=$(shell uname -m)
UNAME_LC:=$(shell echo $(UNAME_S) | tr 'A-Z' 'a-z')
ifeq ($(UNAME_S),FreeBSD)
  CFLAGS+=-I/usr/local/include
  LDFLAGS+=-L/usr/local/lib
endif
ifeq ($(UNAME_S),Darwin)
  BREW_PREFIX?=$(shell brew --prefix 2>/dev/null)
  ifeq ($(filter command\ line environment,$(origin BREW_PREFIX)),)
    ifeq ($(UNAME_M),arm64)
      ARM_BREW_PREFIX:=$(shell /opt/homebrew/bin/brew --prefix 2>/dev/null)
      ifneq ($(ARM_BREW_PREFIX),)
        BREW_PREFIX:=$(ARM_BREW_PREFIX)
      endif
    endif
  endif
  ifeq ($(BREW_PREFIX),)
    BREW_PREFIX:=/opt/homebrew
  endif
  WOLFSSL_PREFIX?=$(shell brew --prefix wolfssl 2>/dev/null)
  ifeq ($(filter command\ line environment,$(origin WOLFSSL_PREFIX)),)
    ifeq ($(UNAME_M),arm64)
      ARM_WOLFSSL_PREFIX:=$(shell /opt/homebrew/bin/brew --prefix wolfssl 2>/dev/null)
      ifneq ($(ARM_WOLFSSL_PREFIX),)
        WOLFSSL_PREFIX:=$(ARM_WOLFSSL_PREFIX)
      endif
    endif
  endif
  ifneq ($(WOLFSSL_PREFIX),)
    CFLAGS+=-I$(WOLFSSL_PREFIX)/include
    LDFLAGS+=-L$(WOLFSSL_PREFIX)/lib
  endif
  CHECK_PREFIX?=$(shell brew --prefix check 2>/dev/null)
  ifeq ($(filter command\ line environment,$(origin CHECK_PREFIX)),)
    ifeq ($(UNAME_M),arm64)
      ARM_CHECK_PREFIX:=$(shell /opt/homebrew/bin/brew --prefix check 2>/dev/null)
      ifneq ($(ARM_CHECK_PREFIX),)
        CHECK_PREFIX:=$(ARM_CHECK_PREFIX)
      endif
    endif
  endif
  ifeq ($(CHECK_PREFIX),)
    CHECK_PREFIX:=$(BREW_PREFIX)
  endif
  ifneq ($(CHECK_PREFIX),)
    UNIT_CFLAGS+=-I$(CHECK_PREFIX)/include
    UNIT_LDFLAGS+=-L$(CHECK_PREFIX)/lib
  endif
endif


# Network device driver selection
# Default to TAP for local examples/tests. Use BUILD_VDE=1 to opt in VDE.
BUILD_VDE ?= 0
ifeq ($(BUILD_VDE),1)
  # VDE (Virtual Distributed Ethernet) driver
  NETDEV_SRC:=src/port/vde2/vde_device.c
  NETDEV_OBJ:=$(patsubst src/%.c,build/%.o,$(NETDEV_SRC))
  NETDEV_PIE_OBJ:=$(patsubst src/%.c,build/pie/%.o,$(NETDEV_SRC))
  CFLAGS+=-DWOLFIP_USE_VDE=1
  LDFLAGS+=-lvdeplug
else
  # Host netdev driver (default): TAP (L2) on Linux/FreeBSD, point-to-point
  # utun (L3, non-ethernet) on macOS
  ifeq ($(UNAME_LC),darwin)
    TAP_SRC:=src/port/posix/utun_darwin.c
  else
    TAP_SRC:=src/port/posix/tap_$(UNAME_LC).c
    ifeq ($(wildcard $(TAP_SRC)),)
      TAP_SRC:=src/port/posix/tap_linux.c
    endif
  endif
  NETDEV_SRC:=$(TAP_SRC)
  NETDEV_OBJ:=$(patsubst src/%.c,build/%.o,$(TAP_SRC))
  NETDEV_PIE_OBJ:=$(patsubst src/%.c,build/pie/%.o,$(TAP_SRC))
endif

# Legacy aliases for backward compatibility
TAP_OBJ:=$(NETDEV_OBJ)
TAP_PIE_OBJ:=$(NETDEV_PIE_OBJ)

# Optional TFTP module. Default to off to match config.h
# (WOLFIP_ENABLE_TFTP == 0); set WOLFIP_ENABLE_TFTP=1 on the command
# line to compile and link the TFTP client/server objects.
WOLFIP_ENABLE_TFTP ?= 0
ifeq ($(WOLFIP_ENABLE_TFTP),1)
WOLFIP_TFTP_SRC:=$(wildcard src/tftp/*.c)
WOLFIP_TFTP_OBJ:=$(patsubst src/%.c,build/%.o,$(WOLFIP_TFTP_SRC))
WOLFIP_TFTP_PIE_OBJ:=$(patsubst src/%.c,build/pie/%.o,$(WOLFIP_TFTP_SRC))
CFLAGS+=-DWOLFIP_ENABLE_TFTP=1
else
WOLFIP_TFTP_SRC:=
WOLFIP_TFTP_OBJ:=
WOLFIP_TFTP_PIE_OBJ:=
endif

ifeq ($(UNAME_S),Darwin)
  BEGIN_GROUP:=
  END_GROUP:=
  OPEN_CMD?=open
else
  BEGIN_GROUP:=-Wl,--start-group
  END_GROUP:=-Wl,--end-group
  OPEN_CMD?=xdg-open
endif

CHECK_PKG_CFLAGS:=$(shell pkg-config --cflags check 2>/dev/null)
CHECK_PKG_LIBS:=$(shell pkg-config --libs check 2>/dev/null)

ifneq ($(CHECK_PKG_CFLAGS),)
  UNIT_CFLAGS+=$(CHECK_PKG_CFLAGS)
endif
UNIT_CFLAGS+=-Isrc/test/unit/mocks
UNIT_CFLAGS+=-DWOLFCERT_WOLFIP

CPPCHECK=cppcheck
CPPCHECK_FLAGS=--enable=warning,performance,portability,missingInclude \
			   --suppress=missingIncludeSystem \
			   -i src/test \
			   --suppress=unusedFunction --suppress=unusedVariable \
			   --suppress=missingInclude --suppress=variableScope \
			   --suppress=constVariable --suppress=constVariablePointer \
			   --suppress=constParameterPointer \
			   --suppress=constParameterCallback \
			   --suppress=toomanyconfigs \
			   --suppress=unmatchedSuppression --inconclusive \
			   --suppress=comparePointers:src/port/stm32c5a3/startup.c \
			   --suppress=comparePointers:src/port/stm32c5a3/syscalls.c \
			   --suppress=comparePointers:src/port/stm32h563/startup.c \
			   --suppress=comparePointers:src/port/stm32h563/syscalls.c \
			   --suppress=comparePointers:src/port/stm32h753/startup.c \
			   --suppress=comparePointers:src/port/stm32h753/syscalls.c \
			   --suppress=comparePointers:src/port/stm32n6/startup.c \
			   --suppress=comparePointers:src/port/stm32n6/syscalls.c \
			   --suppress=comparePointers:src/port/va416xx/startup.c \
			   --suppress=comparePointers:src/port/va416xx/syscalls.c \
			   --suppress=comparePointers:src/port/lpc54s018/startup.c \
			   --suppress=comparePointers:src/port/lpc54s018/syscalls.c \
			   --suppress=comparePointers:src/port/stm32f439/startup.c \
			   --suppress=comparePointers:src/port/stm32f439/syscalls.c \
			   --suppress=comparePointers:src/port/rp2350_cyw43439/startup_m33.c \
			   --suppress=comparePointers:src/port/rp2350_cyw43439/startup_hazard3.c \
			   --suppress=comparePointers:src/port/rp2350_cyw43439/syscalls.c \
			   --suppress=comparePointers:src/port/rp2040_w5100s/startup.c \
			   --suppress=comparePointers:src/port/rp2040_w5100s/syscalls.c \
			   --suppress=unknownMacro:src/port/stm32h563/dot1x_client.c \
			   --suppress=unknownMacro:src/port/stm32c5a3/startup.c \
			   --suppress=syntaxError:src/port/amd/boards/versal/ota_store.c \
			   --suppress=preprocessorErrorDirective:src/supplicant/supplicant_features.h \
			   --suppress=comparePointers:src/port/stm32h563/boards/stm32h563zi_nucleo/startup.c \
			   --suppress=comparePointers:src/port/stm32h563/boards/stm32h563zi_nucleo/syscalls.c \
			   --suppress=comparePointers:src/port/xmc4700/boards/xmc4700_relax/startup.c \
			   --disable=style \
			   --std=c99 --language=c \
			   --platform=unix64 \
			   --check-level=exhaustive \
			   --error-exitcode=1 --xml --xml-version=2

OBJ=build/wolfip.o \
	$(WOLFIP_TFTP_OBJ) \
	$(TAP_OBJ)

IPFILTER_OBJ=build/ipfilter/wolfip.o \
	$(WOLFIP_TFTP_OBJ) \
	$(TAP_OBJ)

ESP_OBJ=build/esp/wolfip.o \
	$(WOLFIP_TFTP_OBJ) \
	$(TAP_OBJ)

# When WOLFSSL_PREFIX is set (e.g. CI builds wolfSSL into a cached prefix),
# the include dir is only folded into CFLAGS inside the Darwin block above and
# into WOLFSSL_CFLAGS further below - neither is in scope for this probe on
# Linux. Add the prefix include here so the probe matches how the supplicant
# objects are actually compiled; otherwise a perfectly good prefixed wolfSSL
# is reported "not found" and the build aborts.
HAVE_WOLFSSL:=$(shell printf "#include <wolfssl/options.h>\nint main(void){return 0;}\n" | $(CC) $(CFLAGS) $(if $(WOLFSSL_PREFIX),-I$(WOLFSSL_PREFIX)/include) -x c - -c -o /dev/null 2>/dev/null && echo 1)

# Require wolfSSL unless the requested goals are wolfSSL-independent (unit/cppcheck/clean).
REQ_WOLFSSL_GOALS:=$(filter-out unit cppcheck clean build/test-httpc build/test-ota-fdt build/test-intel-e610,$(MAKECMDGOALS))
ifeq ($(strip $(MAKECMDGOALS)),)
  ifeq ($(HAVE_WOLFSSL),)
    $(warning wolfSSL headers not found. Skipping wolfSSL-dependent targets)
  endif
else
  ifneq ($(REQ_WOLFSSL_GOALS),)
    ifeq ($(HAVE_WOLFSSL),)
      $(error wolfSSL headers not found. Please install wolfSSL or adjust include paths)
    endif
  endif
endif

EXE=build/tcpecho build/tcp_netcat_poll build/tcp_netcat_select \
	build/test-evloop build/test-dns build/test-wolfssl-forwarding \
	build/test-ttl-expired build/test-wolfssl build/test-httpd \
	build/test-http-smuggle build/test-http-arg-oob \
	build/test-http-headers \
	build/test-http-close-notify \
	build/test-freertos-close-last-ack \
	build/test-freertos-bsd-semantics \
	build/test-freertos-bsd-semantics-2khz \
	build/test-freertos-ipv6 \
	build/test-posix-errno \
	build/ipfilter-logger \
	build/test-esp build/esp-server
ifeq ($(UNAME_S),Linux)
  EXE+= build/test-evloop-tun
endif
LIB=libwolfip.so

PREFIX=/usr/local


all: $(EXE) $(LIB)

#Static library
static: CFLAGS+=-static
static: libtcpip.a



libtcpip.a: $(OBJ)
	@ar rcs $@ $^

libwolfip.so:CFLAGS+=-fPIC
libwolfip.so:  build/pie/port/posix/bsd_socket.o build/pie/wolfip.o \
	$(WOLFIP_TFTP_PIE_OBJ) \
	$(TAP_PIE_OBJ)
	@mkdir -p `dirname $@` || true
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -shared -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)


clean:
	@rm -rf build
	@rm -f *.so

asan: $(EXE) $(LIB)
asan:CFLAGS+=-fsanitize=address
asan:LDFLAGS+=-static-libasan

ubsan: $(EXE) $(LIB)
ubsan:CFLAGS+=-fsanitize=undefined -fno-sanitize-recover=all
ubsan:LDFLAGS+=-fsanitize=undefined

leaksan: $(EXE) $(LIB)
leaksan:CFLAGS+=-fsanitize=leak
leaksan:LDFLAGS+=-fsanitize=leak

ESP_CFLAGS = \
    -DWOLFIP_ESP  -DWOLFSSL_WOLFIP

# wolfGuard (FIPS WireGuard)
WOLFGUARD_CFLAGS = -DWOLFGUARD -Wno-cpp
WOLFGUARD_SRC := src/wolfguard/wolfguard.c \
                 src/wolfguard/wg_noise.c \
                 src/wolfguard/wg_crypto.c \
                 src/wolfguard/wg_cookie.c \
                 src/wolfguard/wg_allowedips.c \
                 src/wolfguard/wg_packet.c \
                 src/wolfguard/wg_timers.c
WOLFGUARD_OBJ := $(patsubst src/%.c,build/wolfguard/%.o,$(WOLFGUARD_SRC))

# wolfSupplicant - per-feature build flags. Core (PSK + 4-way + EAP
# framing) is always built; the per-method modules below are gated.
#
#   WOLFIP_ENABLE_EAP_TLS=1        WPA2-Enterprise EAP-TLS (default on)
#   WOLFIP_ENABLE_PEAP_MSCHAPV2=1  WPA2-Enterprise PEAPv0/MSCHAPv2
#                                  (default off - pulls in deprecated
#                                  MD4 + DES; needs wolfSSL built with
#                                  --enable-md4 --enable-des3)
#   WOLFIP_ENABLE_SAE=1            WPA3-Personal SAE dragonfly
#                                  (default on - needs WOLFSSL_PUBLIC_MP
#                                  in the linked wolfSSL build for the
#                                  mp_* / sp_* math ABI)
#   WOLFIP_ENABLE_SAE_H2E=1        WPA3-SAE Hash-to-Element PWE
#                                  (default on; requires WOLFIP_ENABLE_SAE.
#                                  Off = legacy hunt-and-peck only.)
#   WOLFIP_ENABLE_SAE_HNP=1        WPA3-SAE hunt-and-peck PWE
#                                  (default on; set to 0 in H2E-only
#                                  builds to drop ~600 B of text from
#                                  sae_compute_pwe_hnp).
#
# WOLFSSL_PREFIX is optional. When set, the build links against that
# wolfSSL tree (-I, -L, -Wl,-rpath) instead of the system one.
WOLFIP_ENABLE_EAP_TLS       ?= 1
WOLFIP_ENABLE_PEAP_MSCHAPV2 ?= 0
WOLFIP_ENABLE_SAE           ?= 1
WOLFIP_ENABLE_SAE_H2E       ?= 1
WOLFIP_ENABLE_SAE_HNP       ?= 1
WOLFIP_ENABLE_MACSEC        ?= 0

ifneq ($(WOLFSSL_PREFIX),)
WOLFSSL_CFLAGS := -I$(WOLFSSL_PREFIX)/include
WOLFSSL_LIBS   := -L$(WOLFSSL_PREFIX)/lib -lwolfssl \
                  -Wl,-rpath,$(WOLFSSL_PREFIX)/lib
endif

# Core (always present). eap_tls.c is just EAP-TLS framing (L/M/S flag
# handling + reassembly buffers) - no wolfSSL TLS engine, so it stays
# in core for use by unit tests even when EAP-TLS is disabled.
SUPPLICANT_SRC := src/supplicant/wpa_crypto.c \
                  src/supplicant/eapol.c \
                  src/supplicant/rsn_ie.c \
                  src/supplicant/eap.c \
                  src/supplicant/eap_tls.c \
                  src/supplicant/supplicant.c

ifeq ($(WOLFIP_ENABLE_EAP_TLS),1)
SUPPLICANT_SRC += src/supplicant/eap_tls_engine.c
CFLAGS += -DWOLFIP_ENABLE_EAP_TLS=1
endif

ifeq ($(WOLFIP_ENABLE_PEAP_MSCHAPV2),1)
SUPPLICANT_SRC += src/supplicant/mschapv2.c \
                  src/supplicant/eap_peap.c
CFLAGS += -DWOLFIP_ENABLE_PEAP_MSCHAPV2=1
# PEAP/MSCHAPv2 transitively requires EAP-TLS for the outer TLS engine.
ifneq ($(WOLFIP_ENABLE_EAP_TLS),1)
$(error WOLFIP_ENABLE_PEAP_MSCHAPV2=1 requires WOLFIP_ENABLE_EAP_TLS=1)
endif
endif

ifeq ($(WOLFIP_ENABLE_SAE),1)
SUPPLICANT_SRC += src/supplicant/sae_crypto.c
CFLAGS += -DWOLFIP_ENABLE_SAE=1
ifeq ($(WOLFIP_ENABLE_SAE_H2E),1)
CFLAGS += -DWOLFIP_ENABLE_SAE_H2E=1
endif
ifeq ($(WOLFIP_ENABLE_SAE_HNP),0)
CFLAGS += -DWOLFIP_ENABLE_SAE_HNP=0
# At least one PWE method must remain enabled.
ifneq ($(WOLFIP_ENABLE_SAE_H2E),1)
$(error WOLFIP_ENABLE_SAE_HNP=0 requires WOLFIP_ENABLE_SAE_H2E=1)
endif
endif
else
ifeq ($(WOLFIP_ENABLE_SAE_H2E),1)
$(error WOLFIP_ENABLE_SAE_H2E=1 requires WOLFIP_ENABLE_SAE=1)
endif
endif

# MACsec / MKA (IEEE 802.1AE + 802.1X-2010). Standalone module under
# src/macsec/; the key hierarchy (macsec_crypto) reuses the supplicant crypto
# layer for AES key wrap. Requires wolfSSL built with --enable-cmac.
# The software SecY (macsec_crypto/macsec_secy/macsec_sa) is always built with
# MACsec. The MKA control plane is provided by the wolfDen wolfMKA library
# (https://github.com/wolfSSL/wolfDen/tree/main/mka) from a local clone (not a
# submodule): set WOLFMKA_DIR to build it. Without it, only the SecY data plane
# (usable with a static SAK) is built.
WOLFMKA_DIR         ?=
WOLFMKA_OBJ         :=
WOLFIP_HAVE_WOLFMKA :=

# wolfip.c datapath flags; WOLFIP_ENABLE_MACSEC=1 alone builds only the module
MACSEC_CFLAGS := -DWOLFIP_ENABLE_MACSEC=1 -Isrc/macsec
MACSEC_DP_OBJ := build/macsec/macsec_secy.o build/macsec/macsec_sa.o

ifeq ($(WOLFIP_ENABLE_MACSEC),1)
SUPPLICANT_SRC += src/macsec/macsec_crypto.c \
                  src/macsec/macsec_secy.c \
                  src/macsec/macsec_sa.c
CFLAGS += -Isrc/macsec
ifneq ($(WOLFMKA_DIR),)
ifeq ($(wildcard $(WOLFMKA_DIR)/include/wolfmka/mka_kay.h),)
$(error WOLFMKA_DIR is set but does not point at a wolfMKA clone (got '$(WOLFMKA_DIR)'))
endif
WOLFIP_HAVE_WOLFMKA := 1
SUPPLICANT_SRC += src/macsec/mka_wolfmka.c
# WOLFMKA_ICV_L2_ADDR makes wolfMKA include the L2 addresses (DA||SA||EtherType)
# in the MKA ICV, matching wpa_supplicant / the Linux kernel (802.1X-2010
# 11.11.3); required to interoperate with them. Available in wolfDen main.
CFLAGS += -DWOLFIP_MKA_WOLFMKA=1 -DWOLFMKA_ICV_L2_ADDR -I$(WOLFMKA_DIR)/include
# wolfMKA library objects live outside src/, compiled to build/wolfmka/.
WOLFMKA_OBJ := build/wolfmka/mka_crypto.o build/wolfmka/mka_kay.o \
               build/wolfmka/mka_pdu.o build/wolfmka/mka_status.o
endif
endif

SUPPLICANT_OBJ := $(patsubst src/%.c,build/%.o,$(SUPPLICANT_SRC)) $(WOLFMKA_OBJ)

# Header-dependency tracking for the supplicant + its host glue. Without
# this, editing a supplicant header (e.g. a struct in supplicant.h) would
# not rebuild the dependent test objects, silently linking objects that
# disagree on a struct's size -> stack/heap corruption at runtime. The
# -MMD -MP above emit a .d per object; pull them in if present.
-include $(SUPPLICANT_OBJ:.o=.d)
-include build/supplicant/*.d
-include build/macsec/*.d
-include build/test/unit_macsec.d
-include build/macsec-dp/*.d
-include build/nl80211_sta.d build/wolfsta_main.d

build/supplicant/%.o: src/supplicant/%.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) $(WOLFSSL_CFLAGS) $(NL80211_CFLAGS) -MMD -MP -Isrc/supplicant -c $< -o $@

build/macsec/%.o: src/macsec/%.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) $(WOLFSSL_CFLAGS) -MMD -MP -Isrc/supplicant -Isrc/macsec -c $< -o $@

# wolfMKA library sources from the local clone ($(WOLFMKA_DIR)/src).
# wolfMKA is an external library, not wolfIP source, so wolfIP's own style
# gates do not apply to it: -Wdeclaration-after-statement is dropped here (the
# library targets C99) rather than patching a tree we do not own. Correctness
# warnings (-Wall -Wextra -Werror) still apply. -MMD -MP so a wolfMKA header
# edit rebuilds the objects that include it.
WOLFMKA_CFLAGS = $(filter-out -Wdeclaration-after-statement,$(CFLAGS))

build/wolfmka/%.o: $(WOLFMKA_DIR)/src/%.c
	@mkdir -p build/wolfmka || true
	@echo "[CC] $<"
	@$(CC) $(WOLFMKA_CFLAGS) $(WOLFSSL_CFLAGS) -MMD -MP \
		-I$(WOLFMKA_DIR)/include -c $< -o $@

# WOLFSSL_LIBS / WOLFSSL_CFLAGS may already be set above when
# WOLFSSL_PREFIX is provided. Otherwise default to pkg-config detection
# and a plain -lwolfssl fallback.
ifeq ($(WOLFSSL_LIBS),)
WOLFSSL_LIBS:=$(shell pkg-config --libs wolfssl 2>/dev/null)
endif
ifeq ($(WOLFSSL_LIBS),)
WOLFSSL_LIBS:=-lwolfssl
endif
ifeq ($(WOLFSSL_CFLAGS),)
WOLFSSL_CFLAGS:=$(shell pkg-config --cflags wolfssl 2>/dev/null)
endif

# Every target that touches wolfSSL headers needs these, not just the ones
# that name WOLFSSL_CFLAGS explicitly. Without this, a build with
# WOLFSSL_PREFIX set compiles the ESP/HTTP/unit targets against the *system*
# wolfSSL headers while linking the prefix library (or the reverse), which
# fails at link time on any symbol the two versions disagree about - and if
# it happens to link, the mismatch is far harder to spot than a link error.
# Empty when neither WOLFSSL_PREFIX nor pkg-config supplies anything, so the
# default system build is unchanged.
CFLAGS += $(WOLFSSL_CFLAGS)

build/test-wpa-crypto: $(SUPPLICANT_OBJ) build/supplicant/test_wpa_crypto.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-macsec-crypto: $(SUPPLICANT_OBJ) build/macsec/test_macsec_crypto.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-macsec-secy: $(SUPPLICANT_OBJ) build/macsec/test_macsec_secy.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-macsec-sa: $(SUPPLICANT_OBJ) build/macsec/test_macsec_sa.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

# The wolfMKA adapter driven through its own MkaSecyOps table; needs the
# library, so it is only built when WOLFMKA_DIR is set.
build/test-macsec-mka: $(SUPPLICANT_OBJ) build/macsec/test_macsec_mka.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

# macsec_probe: byte-level SecY cross-check tool used by the kernel-macsec
# interop scripts (tools/macsec/run_macsec_static_test.sh).
build/tools/macsec_probe.o: tools/macsec/macsec_probe.c
	@mkdir -p build/tools || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) $(WOLFSSL_CFLAGS) -Isrc/supplicant -Isrc/macsec -c $< -o $@

build/macsec-probe: $(SUPPLICANT_OBJ) build/tools/macsec_probe.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

# macsec_sta: AF_PACKET host harness that runs the wolfMKA participant for
# interop against wpa_supplicant (run_macsec_mka_test.sh). Linux only; requires
# WOLFMKA_DIR (the wolfMKA library provides the MKA control plane).
build/tools/macsec_sta.o: tools/macsec/macsec_sta.c
	@test -n "$(WOLFMKA_DIR)" || { echo "macsec-sta requires WOLFMKA_DIR=<wolfMKA clone>"; exit 1; }
	@mkdir -p build/tools || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) $(WOLFSSL_CFLAGS) -Isrc/supplicant -Isrc/macsec -I$(WOLFMKA_DIR)/include -c $< -o $@

build/macsec-sta: $(SUPPLICANT_OBJ) build/tools/macsec_sta.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

# TAP binary for tools/macsec/run_macsec_link_test.sh
build/macsec-dp/wolfip.o: src/wolfip.c
	@mkdir -p build/macsec-dp
	@echo "[CC] $< (macsec)"
	@$(CC) $(CFLAGS) $(MACSEC_CFLAGS) -MMD -MP -c $< -o $@

build/macsec-dp/tap_linux.o: src/port/posix/tap_linux.c
	@mkdir -p build/macsec-dp
	@echo "[CC] $< (macsec)"
	@$(CC) $(CFLAGS) $(MACSEC_CFLAGS) -MMD -MP -c $< -o $@

build/macsec-dp/test_macsec_link.o: src/test/test_macsec_link.c
	@mkdir -p build/macsec-dp
	@echo "[CC] $< (macsec)"
	@$(CC) $(CFLAGS) $(MACSEC_CFLAGS) -MMD -MP -c $< -o $@

build/test-macsec-link: build/macsec-dp/wolfip.o build/macsec-dp/tap_linux.o \
		build/macsec-dp/test_macsec_link.o $(MACSEC_DP_OBJ)
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) \
		$(END_GROUP)

# libFuzzer harness for the network-facing SecY receive path. Needs clang
# (-fsanitize=fuzzer); the macsec sources are compiled straight into the
# harness so the instrumentation is consistent. Not built by default. Requires
# a CMAC-enabled wolfSSL (WOLFSSL_CFLAGS/LIBS).
FUZZ_CC    ?= clang
FUZZ_FLAGS ?= -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -g -O1
FUZZ_MACSEC_SRC := src/macsec/macsec_crypto.c src/macsec/macsec_secy.c \
                   src/macsec/macsec_sa.c src/supplicant/wpa_crypto.c

build/fuzz-macsec-secy: src/macsec/fuzz_macsec_secy.c $(FUZZ_MACSEC_SRC)
	@mkdir -p build || true
	@echo "[FUZZ] $@"
	@$(FUZZ_CC) $(FUZZ_FLAGS) $(WOLFSSL_CFLAGS) -Isrc/supplicant -Isrc/macsec \
		$(^) -o $@ $(WOLFSSL_LIBS)

macsec-fuzz: build/fuzz-macsec-secy

build/test-supplicant-4way: $(SUPPLICANT_OBJ) build/supplicant/test_supplicant_4way.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-supplicant-pmksa: $(SUPPLICANT_OBJ) build/supplicant/test_supplicant_pmksa.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-eap-framing: $(SUPPLICANT_OBJ) build/supplicant/test_eap_framing.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

# CYW43439 driver SDPCM/BDC framing unit test - pure logic, host-compiled,
# no wolfSSL, no Pico (cyw43_sdpcm.c includes only stdint/string).
build/port/rp2350_cyw43439/%.o: src/port/rp2350_cyw43439/%.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -Isrc/port/rp2350_cyw43439 -c $< -o $@

build/test-cyw43-sdpcm: build/port/rp2350_cyw43439/cyw43_sdpcm.o \
                        build/port/rp2350_cyw43439/test_cyw43_sdpcm.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(^)

# Intel E610 driver unit test against a register model - host-compiled, no
# stack (the three wolfIP calls it makes are stubbed in the test).
build/test-intel-e610: src/port/intel_e610/intel_e610.c \
                       src/port/intel_e610/test_intel_e610.c \
                       src/port/intel_e610/intel_e610.h \
                       src/port/intel_e610/config.h
	@mkdir -p build
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -Isrc/port/intel_e610 -DINTEL_E610_MMIO_HOOKS -o $@ $(filter %.c,$^)

# HTTP GET client unit test - pure logic, host-compiled, no wolfSSL and no
# stack (httpc.c includes only stdint/string).
build/test/test_httpc.o:CFLAGS+=-Isrc/http
build/test-httpc: build/http/httpc.o build/test/test_httpc.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(^)

# Versal update demo device tree lookup - pure logic, host-compiled.
build/test/test_ota_fdt.o:CFLAGS+=-Isrc/port/amd/boards/versal
build/test-ota-fdt: build/port/amd/boards/versal/ota_fdt.o build/test/test_ota_fdt.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(^)

ifeq ($(WOLFIP_ENABLE_EAP_TLS),1)
build/test-eap-tls-engine: $(SUPPLICANT_OBJ) build/supplicant/test_eap_tls_engine.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)
endif

ifeq ($(WOLFIP_ENABLE_EAP_TLS),1)
build/test-supplicant-eap-tls: $(SUPPLICANT_OBJ) build/supplicant/test_supplicant_eap_tls.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-supplicant-hostapd: $(SUPPLICANT_OBJ) build/supplicant/test_supplicant_hostapd.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

# WPA2-Enterprise (EAP-TLS) over the SoftMAC nl80211 path on mac80211_hwsim
# (full enterprise join: 802.1X assoc + EAP-TLS + MSK-keyed 4-way).
build/test-supplicant-hwsim-eap-softmac: $(SUPPLICANT_OBJ) \
		build/supplicant/test_supplicant_hwsim_eap_softmac.o \
		build/nl80211_sta.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(NL80211_LIBS) $(END_GROUP)

supplicant-hwsim-eap-softmac-test: build/test-supplicant-hwsim-eap-softmac build/test-eap-tls-engine
	@sudo ./tools/hostapd/run_hwsim_eap_softmac_test.sh
endif

build/test-supplicant-hostapd-psk: $(SUPPLICANT_OBJ) build/supplicant/test_supplicant_hostapd_psk.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

ifeq ($(WOLFIP_ENABLE_SAE),1)
build/test-sae-crypto: $(SUPPLICANT_OBJ) build/supplicant/test_sae_crypto.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-supplicant-sae: $(SUPPLICANT_OBJ) build/supplicant/test_supplicant_sae.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

# WPA3-SAE hostapd interop via mac80211_hwsim + nl80211 external auth.
build/test-supplicant-hostapd-sae: $(SUPPLICANT_OBJ) build/supplicant/test_supplicant_hostapd_sae.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(NL80211_LIBS) $(END_GROUP)

supplicant-hwsim-sae-test: build/test-supplicant-hostapd-sae
	@sudo ./tools/hostapd/run_hwsim_sae_test.sh

# Same harness but configures hostapd with sae_pwe=2 (H2E only) and tells
# the supplicant test binary to use RFC 9380 SSWU PWE. Subject to the
# same hwsim FullMAC limitation noted in tools/hostapd/README.md.
supplicant-hwsim-sae-h2e-test: build/test-supplicant-hostapd-sae
	@sudo env WOLFIP_SAE_H2E=1 ./tools/hostapd/run_hwsim_sae_test.sh

# WPA3-SAE over the SoftMAC nl80211 path (AUTHENTICATE + SAE_DATA, then
# ASSOCIATE) via tools/hostapd/nl80211_sta.c. Unlike the FullMAC
# external-auth binary above, this one is what mac80211_hwsim actually
# supports, so it validates green under hwsim with no hardware - and the
# same code drives a real SoftMAC USB radio (e.g. a TP-Link card).
build/test-supplicant-hwsim-sae-softmac: $(SUPPLICANT_OBJ) \
		build/supplicant/test_supplicant_hwsim_sae_softmac.o \
		build/nl80211_sta.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(NL80211_LIBS) $(END_GROUP)

build/test-supplicant-hwsim-pmksa-softmac: $(SUPPLICANT_OBJ) \
		build/supplicant/test_supplicant_hwsim_pmksa_softmac.o \
		build/nl80211_sta.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(NL80211_LIBS) $(END_GROUP)

supplicant-hwsim-sae-softmac-test: build/test-supplicant-hwsim-sae-softmac
	@sudo ./tools/hostapd/run_hwsim_sae_softmac_test.sh

# WPA3-SAE PMKSA fast reconnect: full SAE then a cached-PMKSA reconnect.
supplicant-hwsim-pmksa-test: build/test-supplicant-hwsim-pmksa-softmac
	@sudo ./tools/hostapd/run_hwsim_pmksa_softmac_test.sh

supplicant-hwsim-sae-softmac-h2e-test: build/test-supplicant-hwsim-sae-softmac
	@sudo ./tools/hostapd/run_hwsim_sae_softmac_h2e_test.sh

# WPA3-SAE over hwsim for ECC groups 20 (P-384) and 21 (P-521), H&P + H2E.
supplicant-hwsim-sae-softmac-g20-test: build/test-supplicant-hwsim-sae-softmac
	@sudo ./tools/hostapd/run_hwsim_sae_softmac_g20_test.sh
supplicant-hwsim-sae-softmac-g21-test: build/test-supplicant-hwsim-sae-softmac
	@sudo ./tools/hostapd/run_hwsim_sae_softmac_g21_test.sh
supplicant-hwsim-sae-softmac-g20-h2e-test: build/test-supplicant-hwsim-sae-softmac
	@sudo ./tools/hostapd/run_hwsim_sae_softmac_g20_h2e_test.sh
supplicant-hwsim-sae-softmac-g21-h2e-test: build/test-supplicant-hwsim-sae-softmac
	@sudo ./tools/hostapd/run_hwsim_sae_softmac_g21_h2e_test.sh

# Negative test: a wrong SAE password must be cleanly rejected (no hang/crash).
supplicant-hwsim-sae-softmac-badpw-test: build/test-supplicant-hwsim-sae-softmac
	@sudo ./tools/hostapd/run_hwsim_sae_softmac_badpw_test.sh

# wolfsta - host STA app: wolfIP + wolfSupplicant bound to a real radio
# netdev (PSK or SAE) over the SoftMAC nl80211 path, then DHCP. Needs
# WOLFIP_ENABLE_SAE=1 (default). Validate on mac80211_hwsim first, then
# run unchanged against a TP-Link SoftMAC card.
build/wolfsta_main.o: tools/wolfsta/wolfsta.c
	@mkdir -p build || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) $(WOLFSSL_CFLAGS) $(NL80211_CFLAGS) -MMD -MP -Isrc/supplicant -Itools/hostapd -c $< -o $@

build/wolfsta: build/wolfip.o $(WOLFIP_TFTP_OBJ) $(SUPPLICANT_OBJ) \
		build/nl80211_sta.o build/wolfsta_main.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(NL80211_LIBS) $(END_GROUP)

wolfsta: build/wolfsta

# End-to-end wolfsta over mac80211_hwsim: join (SAE/PSK) -> DHCP -> ping +
# UDP echo. AUTH=psk for the WPA2-PSK variant; WOLFIP_SAE_H2E=1 for H2E.
supplicant-hwsim-wolfsta-dhcp-test: build/wolfsta
	@sudo ./tools/hostapd/run_hwsim_wolfsta_dhcp_test.sh
supplicant-hwsim-wolfsta-dhcp-psk-test: build/wolfsta
	@sudo ./tools/hostapd/run_hwsim_wolfsta_dhcp_psk_test.sh
endif

# MSCHAPv2 crypto-only test + full hostapd-PEAP interop. Only built
# when PEAP/MSCHAPv2 is enabled.
ifeq ($(WOLFIP_ENABLE_PEAP_MSCHAPV2),1)
build/test-mschapv2: build/supplicant/mschapv2.o build/supplicant/test_mschapv2.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-supplicant-hostapd-peap: $(SUPPLICANT_OBJ) build/supplicant/test_supplicant_hostapd_peap.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

supplicant-hostapd-peap-test: build/test-supplicant-hostapd-peap build/test-eap-tls-engine
	@sudo MODE=peap ./tools/hostapd/run_hostapd_test.sh
endif

SUPPLICANT_TEST_BINS := build/test-wpa-crypto build/test-supplicant-4way \
                        build/test-supplicant-pmksa build/test-eap-framing \
                        build/test-cyw43-sdpcm
ifeq ($(WOLFIP_ENABLE_EAP_TLS),1)
SUPPLICANT_TEST_BINS += build/test-eap-tls-engine build/test-supplicant-eap-tls
endif
ifeq ($(WOLFIP_ENABLE_SAE),1)
SUPPLICANT_TEST_BINS += build/test-sae-crypto build/test-supplicant-sae
endif
ifeq ($(WOLFIP_ENABLE_MACSEC),1)
SUPPLICANT_TEST_BINS += build/test-macsec-crypto build/test-macsec-secy \
                        build/test-macsec-sa
ifeq ($(WOLFIP_HAVE_WOLFMKA),1)
SUPPLICANT_TEST_BINS += build/test-macsec-mka
endif
endif

supplicant-tests: $(SUPPLICANT_TEST_BINS)
	@for t in $(SUPPLICANT_TEST_BINS); do echo "==> $$t"; $$t || exit 1; done

# The same in-process unit tests built with AddressSanitizer + UBSan, to catch
# memory / undefined-behaviour bugs in the parsers. Target-specific flags flow
# to the object + link rules of the prerequisite bins. Run from a clean tree
# (sanitizer objects must not be reused by a normal build).
supplicant-tests-sanitize: CFLAGS  += -fsanitize=address,undefined \
                                      -fno-sanitize-recover=all -g
supplicant-tests-sanitize: LDFLAGS += -fsanitize=address,undefined
supplicant-tests-sanitize: supplicant-tests

# Real-authenticator interop tests. Both require hostapd installed and
# root (veth pair + AF_PACKET raw socket). Not part of supplicant-tests
# because of those constraints.
supplicant-hostapd-test: build/test-supplicant-hostapd build/test-eap-tls-engine
	@sudo ./tools/hostapd/run_hostapd_test.sh

supplicant-hostapd-psk-test: build/test-supplicant-hostapd-psk
	@sudo MODE=psk ./tools/hostapd/run_hostapd_test.sh

# nl80211 helper used by the hwsim path - small libnl-genl-3 client that
# drives the STA's open auth + WPA2 association so hostapd will start
# the real 4-way handshake. EAPOL itself flows via AF_PACKET as usual.
NL80211_CFLAGS:=$(shell pkg-config --cflags libnl-genl-3.0 libnl-3.0 2>/dev/null)
NL80211_LIBS:=$(shell pkg-config --libs libnl-genl-3.0 libnl-3.0 2>/dev/null)

build/nl80211_connect: tools/hostapd/nl80211_connect.c
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) $(NL80211_CFLAGS) -o $@ $< $(NL80211_LIBS)

# Reusable SoftMAC STA radio glue, linked by the SoftMAC SAE test binary
# (and by the wolfsta host app). Needs the nl80211 + supplicant headers.
build/nl80211_sta.o: tools/hostapd/nl80211_sta.c
	@mkdir -p build || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) $(NL80211_CFLAGS) -MMD -MP -Isrc/supplicant -c $< -o $@

supplicant-hwsim-psk-test: build/test-supplicant-hostapd-psk build/nl80211_connect
	@sudo ./tools/hostapd/run_hwsim_psk_test.sh

# Test

ifeq ($(CHECK_PKG_LIBS),)
  UNIT_LIBS=-lcheck -lm -lpthread -lrt -ldl -lsubunit
  ifeq ($(UNAME_S),Darwin)
    UNIT_LIBS=-lcheck -lm -lpthread
  else ifeq ($(UNAME_S),FreeBSD)
    UNIT_LIBS=-lcheck -lm -lpthread
  endif
else
  UNIT_LIBS=$(CHECK_PKG_LIBS)
endif

unit:LDFLAGS+=$(UNIT_LIBS)
build/test-evloop: $(OBJ) build/test/test_eventloop.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/test-evloop-tun: $(OBJ) build/test/test_eventloop_tun.o build/port/posix/linux_tun.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/test-multicast-interop: CFLAGS+=-DIP_MULTICAST
build/test-multicast-interop: build/multicast/wolfip.o build/test/test_multicast_interop.o build/port/posix/tap_linux.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/multicast/wolfip.o: src/wolfip.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (multicast)"
	@$(CC) $(CFLAGS) -DIP_MULTICAST -c $< -o $@

build/test-dns: $(OBJ) build/test/test_dhcp_dns.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

# Bidirectional TFTP interop test against tftpd-hpa / tftp-hpa.
# Forces WOLFIP_ENABLE_TFTP=1 and uses a single-session server so the
# default UDP socket pool can hold both the listen and the transfer
# socket without raising MAX_UDPSOCKETS.
build/tftp-interop/wolfip.o: src/wolfip.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (tftp-interop)"
	@$(CC) $(CFLAGS) -DWOLFIP_ENABLE_TFTP=1 -c $< -o $@

build/tftp-interop/wolftftp.o: src/tftp/wolftftp.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (tftp-interop)"
	@$(CC) $(CFLAGS) -DWOLFIP_ENABLE_TFTP=1 -DWOLFTFTP_SERVER_MAX_SESSIONS=1 \
		-c $< -o $@

build/test/test_tftp_interop.o: src/test/test_tftp_interop.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -DWOLFIP_ENABLE_TFTP=1 -DWOLFTFTP_SERVER_MAX_SESSIONS=1 \
		-c $< -o $@

build/test-tftp-interop: build/tftp-interop/wolfip.o \
		build/tftp-interop/wolftftp.o $(TAP_OBJ) \
		build/test/test_tftp_interop.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

.PHONY: tftp-interop-test
tftp-interop-test: build/test-tftp-interop
	@echo "[RUN] $< (requires root, tftpd-hpa and tftp-hpa)"
	@sudo -n true >/dev/null 2>&1 || { echo "tftp-interop-test needs to run as root (sudo)"; exit 1; }
	@sudo ./build/test-tftp-interop all

build/tcpecho: $(OBJ) build/port/posix/bsd_socket.o build/test/tcp_echo.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/tcp_netcat_poll: $(OBJ) build/port/posix/bsd_socket.o build/test/tcp_netcat_poll.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/tcp_netcat_select: $(OBJ) build/port/posix/bsd_socket.o build/test/tcp_netcat_select.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/raw_ping: $(OBJ) build/port/posix/bsd_socket.o build/test/raw_ping.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/packet_ping: $(OBJ) build/port/posix/bsd_socket.o build/test/packet_ping.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

# F-4950 regression: test_posix_errno.c #includes bsd_socket.c directly, so the
# shim object must not be linked again here.
build/test-posix-errno: $(OBJ) build/test/test_posix_errno.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

.PHONY: posix-errno-test
posix-errno-test: build/test-posix-errno
	@echo "[RUN] $<"
	@./build/test-posix-errno


build/test-wolfssl:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP
build/test-httpd:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP -Isrc/http
build/test/test_httpd.o:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP -DWOLFIP_ENABLE_HTTP -Isrc/http
build/http/httpd.o:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP -DWOLFIP_ENABLE_HTTP -Isrc/http
build/test-wolfssl-forwarding:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP -DWOLFIP_MAX_INTERFACES=2 -DWOLFIP_ENABLE_FORWARDING=1

build/test-wolfssl: $(OBJ) build/test/test_native_wolfssl.o build/port/wolfssl_io.o build/certs/server_key.o build/certs/ca_cert.o build/certs/server_cert.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/ipfilter-logger: $(IPFILTER_OBJ) build/test/ipfilter_logger.o build/port/wolfssl_io.o build/certs/server_key.o build/certs/ca_cert.o build/certs/server_cert.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/ipfilter/wolfip.o: src/wolfip.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (ipfilter)"
	@$(CC) $(CFLAGS) -DCONFIG_IPFILTER=1 -c $< -o $@

build/test/ipfilter_logger.o: CFLAGS+=-DCONFIG_IPFILTER=1

# ipsec esp
build/esp/wolfip.o: src/wolfip.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (esp)"
	@$(CC) $(CFLAGS) $(ESP_CFLAGS) -c $< -o $@

build/test/test_esp.o: src/test/esp/test_esp.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $@"
	@$(CC) $(CFLAGS) $(ESP_CFLAGS) -c $< -o $@

build/test-esp: $(ESP_OBJ) build/test/test_esp.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) $(ESP_CFLAGS) $(LDFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(WOLFSSL_LIBS) $(END_GROUP)

build/test/esp_server.o: src/test/esp/esp_server.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $@"
	@$(CC) $(CFLAGS) $(ESP_CFLAGS) -c $< -o $@

build/esp-server: $(ESP_OBJ) build/port/posix/bsd_socket.o build/test/esp_server.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) $(ESP_CFLAGS) $(LDFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(WOLFSSL_LIBS) $(END_GROUP)

build/test-wolfssl-forwarding: build/test/test_wolfssl_forwarding.o build/test/wolfip_forwarding.o $(WOLFIP_TFTP_OBJ) $(TAP_OBJ) build/port/wolfssl_io.o build/certs/server_key.o build/certs/ca_cert.o build/certs/server_cert.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

build/test/test_wolfssl_forwarding.o: CFLAGS+=-DWOLFIP_MAX_INTERFACES=2 -DWOLFIP_ENABLE_FORWARDING=1

build/test/wolfip_forwarding.o: src/wolfip.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (forwarding)"
	@$(CC) $(CFLAGS) -DWOLFIP_MAX_INTERFACES=2 -DWOLFIP_ENABLE_FORWARDING=1 -c $< -o $@

build/test/test_ttl_expired.o: CFLAGS+=-DWOLFIP_MAX_INTERFACES=2 -DWOLFIP_ENABLE_FORWARDING=1
# A consumer of the IPv4-only library calling the IPv6 entry points, which
# wolfip.h declares whatever the build. Linking is most of the test: the unit
# binary #includes src/wolfip.c and so cannot catch a missing definition.
build/test/test_ipv6_api_link.o: src/test/test_ipv6_api_link.c
	@mkdir -p build/test || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -c $< -o $@

build/test-ipv6-api-link: build/wolfip.o build/test/test_ipv6_api_link.o $(NETDEV_OBJ)
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

.PHONY: ipv6-api-link-test
ipv6-api-link-test: build/test-ipv6-api-link
	@echo "[RUN] $<"
	@./build/test-ipv6-api-link

# IPv6 end-to-end ping test. Needs its own wolfip object because
# WOLFIP_IPV6 has to reach wolfip.h, which is included before config.h.
build/ipv6/wolfip.o: src/wolfip.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (ipv6)"
	@$(CC) $(CFLAGS) -DWOLFIP_IPV6=1 -c $< -o $@

build/test/test_ipv6_ping.o: src/test/test_ipv6_ping.c
	@mkdir -p build/test || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -DWOLFIP_IPV6=1 -c $< -o $@

build/test-ipv6-ping: build/ipv6/wolfip.o build/test/test_ipv6_ping.o $(NETDEV_OBJ)
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/test/test_ipv6_slaac.o: src/test/test_ipv6_slaac.c
	@mkdir -p build/test || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -DWOLFIP_IPV6=1 -c $< -o $@

build/test-ipv6-slaac: build/ipv6/wolfip.o build/test/test_ipv6_slaac.o $(NETDEV_OBJ)
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

# SLAAC end to end, with the Router Advertisement injected by the test.
.PHONY: ipv6-slaac-test
ipv6-slaac-test: build/test-ipv6-slaac
	@echo "[RUN] $< --selftest (requires root)"
	@sudo -n true >/dev/null 2>&1 || { echo "ipv6-slaac-test needs to run as root (sudo)"; exit 1; }
	@sudo ./build/test-ipv6-slaac --selftest

# Same, but the advertisement comes from radvd, which is what proves
# interoperability with a real router implementation rather than with a
# frame this repository wrote itself.
.PHONY: ipv6-slaac-radvd-test
ipv6-slaac-radvd-test: build/test-ipv6-slaac
	@command -v radvd >/dev/null 2>&1 || { echo "radvd is not installed"; exit 1; }
	@sudo -n true >/dev/null 2>&1 || { echo "ipv6-slaac-radvd-test needs to run as root (sudo)"; exit 1; }
	@echo "[RUN] $< with radvd"
	@sudo ./build/test-ipv6-slaac --selftest --with-radvd

# Duplicate address detection against a host that claims the address first.
.PHONY: ipv6-dad-test
ipv6-dad-test: build/test-ipv6-slaac
	@sudo -n true >/dev/null 2>&1 || { echo "ipv6-dad-test needs to run as root (sudo)"; exit 1; }
	@echo "[RUN] $< --dad-collision"
	@sudo ./build/test-ipv6-slaac --dad-collision

# Same, over a point-to-point tun device: no Ethernet header, no link-layer
# address, and the interface identifier generated or supplied rather than
# derived from a MAC. Builds the override in, so the address the host is
# told to ping is known before the stack forms it.
build/ipv6/wolfip-ptp.o: src/wolfip.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (ipv6 ptp)"
	@$(CC) $(CFLAGS) -DWOLFIP_IPV6=1 -DWOLFIP_IPV6_IID_OVERRIDE=1 -c $< -o $@

build/test/test_ipv6_ptp.o: src/test/test_ipv6_ptp.c
	@mkdir -p build/test || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -DWOLFIP_IPV6=1 -DWOLFIP_IPV6_IID_OVERRIDE=1 -c $< -o $@

build/test-ipv6-ptp: build/ipv6/wolfip-ptp.o build/test/test_ipv6_ptp.o build/port/posix/linux_tun.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

.PHONY: ipv6-ptp-test
ipv6-ptp-test: build/test-ipv6-ptp
	@echo "[RUN] $< --selftest (requires root)"
	@sudo -n true >/dev/null 2>&1 || { echo "ipv6-ptp-test needs to run as root (sudo)"; exit 1; }
	@sudo ./build/test-ipv6-ptp --selftest

# AF_INET6 through the POSIX BSD socket port. test_ipv6_bsd.c #includes
# bsd_socket.c, so the shim is compiled with the same IPv6 configuration as
# the wolfip object it links against.
build/test/test_ipv6_bsd.o: src/test/test_ipv6_bsd.c
	@mkdir -p build/test || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -DWOLFIP_IPV6=1 -c $< -o $@

build/test-ipv6-bsd: build/ipv6/wolfip.o build/test/test_ipv6_bsd.o $(NETDEV_OBJ) $(WOLFIP_TFTP_OBJ)
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

.PHONY: ipv6-bsd-test
ipv6-bsd-test: build/test-ipv6-bsd
	@echo "[RUN] $<"
	@./build/test-ipv6-bsd

.PHONY: ipv6-ping-test
ipv6-ping-test: build/test-ipv6-ping
	@echo "[RUN] $< --selftest (requires root)"
	@sudo -n true >/dev/null 2>&1 || { echo "ipv6-ping-test needs to run as root (sudo)"; exit 1; }
	@sudo ./build/test-ipv6-ping --selftest

build/test-ttl-expired: build/test/test_ttl_expired.o build/test/wolfip_forwarding.o $(WOLFIP_TFTP_OBJ)
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(END_GROUP)

build/test-httpd: $(OBJ) build/test/test_httpd.o build/port/wolfssl_io.o build/certs/server_key.o build/certs/server_cert.o build/http/httpd.o
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ $(BEGIN_GROUP) $(^) $(LDFLAGS) $(WOLFSSL_LIBS) $(END_GROUP)

# Standalone regression test for HTTP request framing (F-5259). It #includes
# httpd.c directly to reach the static parser and stubs the wolfIP/wolfSSL I/O.
build/test-http-smuggle:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP -DWOLFIP_ENABLE_HTTP -Isrc/http
build/test-http-smuggle: src/test/test_http_smuggle.c src/http/httpd.c
	@mkdir -p build || true
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ src/test/test_http_smuggle.c $(LDFLAGS) $(WOLFSSL_LIBS)

# Standalone regression test for the httpd_get_request_arg OOB read (F-5258).
build/test-http-arg-oob:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP -DWOLFIP_ENABLE_HTTP -Isrc/http
build/test-http-arg-oob: src/test/test_http_arg_oob.c src/http/httpd.c
	@mkdir -p build || true
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ src/test/test_http_arg_oob.c $(LDFLAGS) $(WOLFSSL_LIBS)

# Standalone regression test for header accumulation in parse_http_request
# every header line must be reachable through struct http_request.headers.
build/test-http-headers:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP -DWOLFIP_ENABLE_HTTP -Isrc/http
build/test-http-headers: src/test/test_http_headers.c src/http/httpd.c
	@mkdir -p build || true
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ src/test/test_http_headers.c $(LDFLAGS) $(WOLFSSL_LIBS)

# Standalone regression test for TLS close_notify on every close path (F-5732).
# It #includes httpd.c directly and stubs the wolfSSL teardown calls to record
# their order, so it does not link the real wolfSSL library.
build/test-http-close-notify:CFLAGS+=-Wno-cpp -DWOLFSSL_DEBUG -DWOLFSSL_WOLFIP -DWOLFIP_ENABLE_HTTP -Isrc/http
build/test-http-close-notify: src/test/test_http_close_notify.c src/http/httpd.c
	@mkdir -p build || true
	@echo "[LD] $@"
	@$(CC) $(CFLAGS) -o $@ src/test/test_http_close_notify.c $(LDFLAGS)

# Standalone regression test for the FreeRTOS BSD close() wrapper when
# CB_EVENT_CLOSED is delivered synchronously during LAST_ACK teardown.
build/test-freertos-close-last-ack: src/test/test_freertos_close_last_ack.c src/port/freeRTOS/bsd_socket.c
	@mkdir -p build || true
	@echo "[LD] $@"
	@$(CC) -Isrc/test/freertos_mocks $(CFLAGS) -o $@ src/test/test_freertos_close_last_ack.c $(LDFLAGS)

build/test-freertos-bsd-semantics: src/test/test_freertos_bsd_semantics.c src/port/freeRTOS/bsd_socket.c
	@mkdir -p build || true
	@echo "[LD] $@"
	@$(CC) -Isrc/test/freertos_mocks $(CFLAGS) -o $@ src/test/test_freertos_bsd_semantics.c $(LDFLAGS)

# Same test above 1000 Hz, where portTICK_PERIOD_MS is 0.
build/test-freertos-bsd-semantics-2khz: src/test/test_freertos_bsd_semantics.c src/port/freeRTOS/bsd_socket.c
	@mkdir -p build || true
	@echo "[LD] $@"
	@$(CC) -Isrc/test/freertos_mocks -DconfigTICK_RATE_HZ=2000u $(CFLAGS) -o $@ src/test/test_freertos_bsd_semantics.c $(LDFLAGS)

# AF_INET6 through the same FreeRTOS shim, with its own mocks: the close()
# mock next door is a scripted one-shot for a LAST_ACK regression.
build/test-freertos-ipv6: src/test/test_freertos_ipv6.c src/port/freeRTOS/bsd_socket.c
	@mkdir -p build || true
	@echo "[LD] $@"
	@$(CC) -Isrc/test/freertos_mocks $(CFLAGS) -DWOLFIP_IPV6=1 -o $@ src/test/test_freertos_ipv6.c $(LDFLAGS)

.PHONY: freertos-ipv6-test
freertos-ipv6-test: build/test-freertos-ipv6
	@echo "[RUN] $<"
	@./build/test-freertos-ipv6

build/%.o: src/%.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -c $< -o $@

build/pie/%.o: src/%.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -c $< -o $@

build/certs/%.o: build/certs/%.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -c $< -o $@

build/http/%.o: build/http/%.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -c $< -o $@

# A pattern rule tells make that one mkcerts.sh run writes all three files.
build/%/ca_cert.c build/%/server_key.c build/%/server_cert.c:
	@echo "[MKCERTS] build/$*"
	@tools/certs/mkcerts.sh build/$*

# Named as targets so make does not treat them as intermediate files.
build/certs/ca_cert.c build/certs/server_key.c build/certs/server_cert.c:

build/certs/server_key.o: build/certs/server_key.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $<"
	@$(CC) $(CFLAGS) -c $< -o $@

UNIT_TEST_SRCS:=src/test/unit/unit.c \
	src/test/unit/unit_shared.c \
	src/test/unit/unit_tests_fifo.c \
	src/test/unit/unit_tests_api.c \
	src/test/unit/unit_tests_dns_dhcp.c \
	src/test/unit/unit_tests_tcp_ack.c \
	src/test/unit/unit_tests_tcp_flow.c \
	src/test/unit/unit_tests_proto.c \
	src/test/unit/unit_tests_multicast.c \
	src/test/unit/unit_tests_tftp.c \
	src/test/unit/unit_tests_branches.c \
	src/test/unit/unit_tests_socket_api_arms.c \
	src/test/unit/unit_tests_tcp_state.c \
	src/test/unit/unit_tests_poll_dispatcher.c \
	src/test/unit/unit_tests_dhcp_edges.c \
	src/test/unit/unit_tests_ip_arp_recv.c \
	src/test/unit/unit_tests_arp_regression.c \
	src/test/unit/unit_tests_dns_edges.c \
	src/test/unit/unit_tests_misc_edges.c \
	src/test/unit/unit_tests_vlan.c \
	src/test/unit/unit_tests_forwarding.c \
	src/test/unit/unit_tests_ifaddr.c \
	src/test/unit/unit_tests_ipv6_addr.c \
	src/test/unit/unit_tests_ipv6_hdr.c \
	src/test/unit/unit_tests_ipv6_recv.c \
	src/test/unit/unit_tests_ipv6_icmp.c \
	src/test/unit/unit_tests_ipv6_nd.c \
	src/test/unit/unit_tests_ipv6_ptp.c \
	src/test/unit/unit_tests_ipv6_sockets.c \
	src/test/unit/unit_tests_ipv6_pending.c \
	src/test/unit/unit_tests_wolfcert.c \
	src/port/wolfcert_io.c

unit: build/test/unit

build/test/unit: $(UNIT_TEST_SRCS)
	@mkdir -p build/test/
	@echo "[CC] unit.c"
	@$(CC) $(UNIT_CFLAGS) $(CFLAGS) -c src/test/unit/unit.c -o build/test/unit.o
	@echo "[LD] $@"
	@$(CC) build/test/unit.o -o build/test/unit $(UNIT_LDFLAGS) $(LDFLAGS)

unit-multicast: CFLAGS+=-DIP_MULTICAST
unit-multicast: clean-unit unit

unit-vlan: CFLAGS+=-DWOLFIP_VLAN=1 -DWOLFIP_MAX_INTERFACES=6
unit-vlan: clean-unit unit

# Multiple addresses per interface without IPv6: IPv4 aliasing uses the same
# machinery, so the feature is useful and must be tested on its own.
unit-multiconf: CFLAGS+=-DWOLFIP_IF_MULTICONF=1
unit-multiconf: clean-unit unit

unit-multiconf-asan: CFLAGS+=-DWOLFIP_IF_MULTICONF=1 -fsanitize=address
unit-multiconf-asan: LDFLAGS+=-fsanitize=address $(UNIT_LIBS)
unit-multiconf-asan: clean-unit build/test/unit

# IPv6. WOLFIP_IPV6 must be passed on the command line rather than set only in
# config.h: wolfip.c includes wolfip.h *before* config.h, so a macro that
# affects the public header is not visible there otherwise. WOLFIP_VLAN has the
# same constraint.
#
# Note the IPv6 *addressing* tests (unit_tests_ipv6_addr.c) are not gated and
# run in the plain `make unit` build; this target adds the tests that need the
# IPv6 stack itself compiled in.
UNIT_IPV6_CFLAGS:=-DWOLFIP_IPV6=1 -DWOLFIP_IF_MULTICONF=1

unit-ipv6: CFLAGS+=$(UNIT_IPV6_CFLAGS)
unit-ipv6: clean-unit unit

# The interface identifier override is a compile-time option, so both states
# of it are tested: unit-ipv6 above covers the calls reporting -ENOSYS with it
# off, this covers the override itself.
unit-ipv6-iid: CFLAGS+=$(UNIT_IPV6_CFLAGS) -DWOLFIP_IPV6_IID_OVERRIDE=1
unit-ipv6-iid: clean-unit unit

# WOLFIP_IP6_ADDR_MAX is the IPv6 addresses one interface may hold. At its
# default it equals WOLFIP_IF_CONF_MAX, the budget both families share, so a
# test cannot tell which of the two refused an address. This target sets the
# IPv6 limit below the shared one, which is the only configuration where the
# knob is observable at all.
unit-ipv6-addrmax: CFLAGS+=$(UNIT_IPV6_CFLAGS) -DWOLFIP_IP6_ADDR_MAX=4 \
                          -DWOLFIP_IF_CONF_MAX=6
unit-ipv6-addrmax: clean-unit unit

unit-ipv6-iid-asan: CFLAGS+=$(UNIT_IPV6_CFLAGS) -DWOLFIP_IPV6_IID_OVERRIDE=1 -fsanitize=address
unit-ipv6-iid-asan: LDFLAGS+=-fsanitize=address $(UNIT_LIBS)
unit-ipv6-iid-asan: clean-unit build/test/unit

unit-ipv6-asan: CFLAGS+=$(UNIT_IPV6_CFLAGS) -fsanitize=address
unit-ipv6-asan: LDFLAGS+=-fsanitize=address $(UNIT_LIBS)
unit-ipv6-asan: clean-unit build/test/unit

unit-ipv6-ubsan: CFLAGS+=$(UNIT_IPV6_CFLAGS) -fsanitize=undefined -fno-sanitize-recover=all
unit-ipv6-ubsan: LDFLAGS+=-fsanitize=undefined $(UNIT_LIBS)
unit-ipv6-ubsan: clean-unit build/test/unit

unit-ipv6-leaksan: CFLAGS+=$(UNIT_IPV6_CFLAGS) -fsanitize=leak
unit-ipv6-leaksan: LDFLAGS+=-fsanitize=leak $(UNIT_LIBS)
unit-ipv6-leaksan: clean-unit build/test/unit

# Report how much requirement-derived IPv6 test material is still switched off.
# The pending tests are guarded by named WOLFIP_IPV6_HAVE_* macros rather than
# "#if 0" precisely so that this count is possible.
IPV6_PENDING_SRC:=src/test/unit/unit_tests_ipv6_pending.c
# The defaults live in wolfip6_config.h; config.h only ever holds an override,
# and being #ifndef-guarded the override is the one that wins. Reporting on
# config.h alone would call every feature pending whatever the defaults say.
IPV6_CONFIG_SRC:=wolfip6_config.h

.PHONY: unit-ipv6-pending-count
unit-ipv6-pending-count:
	@total=`grep -c '^START_TEST' $(IPV6_PENDING_SRC) 2>/dev/null || echo 0`; \
	echo "[IPv6] $$total requirement test(s) written and awaiting implementation"; \
	for m in EXTHDR ICMP6 ND6 SLAAC DHCP6 SOCKETS FORWARDING; do \
		src=$(IPV6_CONFIG_SRC); \
		if grep -q "define WOLFIP_IPV6_HAVE_$$m " config.h 2>/dev/null; then \
			src=config.h; \
		fi; \
		if grep -q "define WOLFIP_IPV6_HAVE_$$m 1" $$src 2>/dev/null; then \
			state=enabled; \
		else \
			state=pending; \
		fi; \
		echo "         WOLFIP_IPV6_HAVE_$$m: $$state ($$src)"; \
	done

ESP_UNIT_CHECK_CFLAGS := $(CHECK_PKG_CFLAGS)
ifeq ($(UNAME_S),Darwin)
	ifneq ($(CHECK_PREFIX),)
	ESP_UNIT_CHECK_CFLAGS += -I$(CHECK_PREFIX)/include
endif
endif

unit-esp: build/test/unit-esp

unit-noeth: build/test/unit-noeth.o

build/test/unit-noeth.o: src/test/unit/unit_noeth.c
	@mkdir -p build/test/
	@echo "[CC] unit_noeth.c"
	@$(CC) $(CFLAGS) -c src/test/unit/unit_noeth.c -o build/test/unit-noeth.o

build/test/unit-esp: src/test/unit/unit_esp.c
	@mkdir -p build/test/
	@echo "[CC] unit_esp.c"
	@$(CC) $(CFLAGS) $(ESP_CFLAGS) $(ESP_UNIT_CHECK_CFLAGS) \
		-c src/test/unit/unit_esp.c -o build/test/unit_esp.o
	@echo "[LD] $@"
	@$(CC) build/test/unit_esp.o -o $@ \
		$(UNIT_LDFLAGS) $(LDFLAGS) $(UNIT_LIBS) $(WOLFSSL_LIBS)

unit-macsec: build/test/unit-macsec

build/test/unit-macsec: src/test/unit/unit_macsec.c $(MACSEC_DP_OBJ)
	@mkdir -p build/test/
	@echo "[CC] unit_macsec.c"
	@$(CC) $(CFLAGS) $(MACSEC_CFLAGS) $(ESP_UNIT_CHECK_CFLAGS) \
		-MMD -MP -MT $@ -MF build/test/unit_macsec.d \
		-c src/test/unit/unit_macsec.c -o build/test/unit_macsec.o
	@echo "[LD] $@"
	@$(CC) build/test/unit_macsec.o $(MACSEC_DP_OBJ) -o $@ \
		$(UNIT_LDFLAGS) $(LDFLAGS) $(UNIT_LIBS) $(WOLFSSL_LIBS)

# Unit tests with sanitizers
# Force clean rebuild to ensure sanitizer flags are applied
clean-unit:
	@rm -f build/test/unit build/test/unit.o

clean-unit-esp:
	@rm -f build/test/unit-esp build/test/unit_esp.o

unit-esp-asan: CFLAGS+=-fsanitize=address
unit-esp-asan: LDFLAGS+=-fsanitize=address $(UNIT_LIBS)
unit-esp-asan: clean-unit-esp build/test/unit-esp

unit-esp-ubsan: CFLAGS+=-fsanitize=undefined -fno-sanitize-recover=all
unit-esp-ubsan: LDFLAGS+=-fsanitize=undefined $(UNIT_LIBS)
unit-esp-ubsan: clean-unit-esp build/test/unit-esp

unit-esp-leaksan: CFLAGS+=-fsanitize=leak
unit-esp-leaksan: LDFLAGS+=-fsanitize=leak $(UNIT_LIBS)
unit-esp-leaksan: clean-unit-esp build/test/unit-esp

unit-asan: CFLAGS+=-fsanitize=address
unit-asan: LDFLAGS+=-fsanitize=address $(UNIT_LIBS)
unit-asan: clean-unit build/test/unit

unit-ubsan: CFLAGS+=-fsanitize=undefined -fno-sanitize-recover=all
unit-ubsan: LDFLAGS+=-fsanitize=undefined $(UNIT_LIBS)
unit-ubsan: clean-unit build/test/unit

unit-leaksan: CFLAGS+=-fsanitize=leak
unit-leaksan: LDFLAGS+=-fsanitize=leak $(UNIT_LIBS)
unit-leaksan: clean-unit build/test/unit

COV_DIR:=build/coverage
COV_UNIT:=$(COV_DIR)/unit
COV_UNIT_O:=$(COV_DIR)/unit.o
COV_MCAST_UNIT:=$(COV_DIR)/unit-multicast
COV_MCAST_UNIT_O:=$(COV_DIR)/unit-multicast.o
COV_VLAN_UNIT:=$(COV_DIR)/unit-vlan
COV_VLAN_UNIT_O:=$(COV_DIR)/unit-vlan.o
COV_IPV6_UNIT:=$(COV_DIR)/unit-ipv6
COV_IPV6_UNIT_O:=$(COV_DIR)/unit-ipv6.o

$(COV_UNIT_O): $(UNIT_TEST_SRCS)
	@mkdir -p $(COV_DIR)
	@echo "[CC] unit.c (coverage)"
	@$(CC) $(UNIT_CFLAGS) $(CFLAGS) --coverage -c src/test/unit/unit.c -o $(COV_UNIT_O)

$(COV_UNIT): LDFLAGS+=--coverage $(UNIT_LIBS)
$(COV_UNIT): $(COV_UNIT_O)
	@echo "[LD] $@"
	@$(CC) $(COV_UNIT_O) -o $(COV_UNIT) $(UNIT_LDFLAGS) $(LDFLAGS)

$(COV_MCAST_UNIT_O): $(UNIT_TEST_SRCS)
	@mkdir -p $(COV_DIR)
	@echo "[CC] unit.c (multicast coverage)"
	@$(CC) $(UNIT_CFLAGS) $(CFLAGS) -DIP_MULTICAST --coverage -c src/test/unit/unit.c -o $(COV_MCAST_UNIT_O)

$(COV_MCAST_UNIT): LDFLAGS+=--coverage $(UNIT_LIBS)
$(COV_MCAST_UNIT): $(COV_MCAST_UNIT_O)
	@echo "[LD] $@"
	@$(CC) $(COV_MCAST_UNIT_O) -o $(COV_MCAST_UNIT) $(UNIT_LDFLAGS) $(LDFLAGS)

cov: unit $(COV_UNIT)
	@echo "[RUN] unit (coverage)"
	@rm -f $(COV_DIR)/*.gcda
	@rm -f $(COV_DIR)/unit-multicast $(COV_DIR)/unit-multicast.o \
		$(COV_DIR)/unit-multicast.gcno $(COV_DIR)/unit-multicast.gcda
	@$(COV_UNIT)
	@echo "[COV] gcovr html"
	@mkdir -p build/coverage
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--html-details -o build/coverage/index.html
	@$(OPEN_CMD) build/coverage/index.html

autocov: unit $(COV_UNIT)
	@echo "[RUN] unit (coverage)"
	@rm -f $(COV_DIR)/*.gcda
	@rm -f $(COV_DIR)/unit-multicast $(COV_DIR)/unit-multicast.o \
		$(COV_DIR)/unit-multicast.gcno $(COV_DIR)/unit-multicast.gcda
	@$(COV_UNIT)
	@echo "[COV] gcovr html"
	@mkdir -p build/coverage
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--html-details -o build/coverage/index.html

autocov-multicast: unit-multicast $(COV_MCAST_UNIT)
	@echo "[RUN] unit multicast (coverage)"
	@rm -f $(COV_DIR)/*.gcda
	@$(COV_MCAST_UNIT)
	@echo "[COV] gcovr multicast html"
	@mkdir -p build/coverage
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--html-details -o build/coverage/multicast.html

cov-multicast: unit-multicast $(COV_MCAST_UNIT)
	@echo "[RUN] unit multicast (coverage)"
	@rm -f $(COV_DIR)/*.gcda
	@$(COV_MCAST_UNIT)
	@echo "[COV] gcovr multicast html"
	@mkdir -p build/coverage
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--html-details -o build/coverage/multicast.html
	@$(OPEN_CMD) build/coverage/multicast.html

$(COV_VLAN_UNIT_O): $(UNIT_TEST_SRCS)
	@mkdir -p $(COV_DIR)
	@echo "[CC] unit.c (vlan coverage)"
	@$(CC) $(UNIT_CFLAGS) $(CFLAGS) -DWOLFIP_VLAN=1 -DWOLFIP_MAX_INTERFACES=6 --coverage -c src/test/unit/unit.c -o $(COV_VLAN_UNIT_O)

$(COV_VLAN_UNIT): LDFLAGS+=--coverage $(UNIT_LIBS)
$(COV_VLAN_UNIT): $(COV_VLAN_UNIT_O)
	@echo "[LD] $@"
	@$(CC) $(COV_VLAN_UNIT_O) -o $(COV_VLAN_UNIT) $(UNIT_LDFLAGS) $(LDFLAGS)

cov-vlan: unit-vlan $(COV_VLAN_UNIT)
	@echo "[RUN] unit vlan (coverage)"
	@rm -f $(COV_DIR)/*.gcda
	@$(COV_VLAN_UNIT)
	@echo "[COV] gcovr vlan html"
	@mkdir -p build/coverage
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--html-details -o build/coverage/vlan.html
	@$(OPEN_CMD) build/coverage/vlan.html

autocov-vlan: unit-vlan $(COV_VLAN_UNIT)
	@echo "[RUN] unit vlan (coverage)"
	@rm -f $(COV_DIR)/*.gcda
	@$(COV_VLAN_UNIT)
	@echo "[COV] gcovr vlan html"
	@mkdir -p build/coverage
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--html-details -o build/coverage/vlan.html

$(COV_IPV6_UNIT_O): $(UNIT_TEST_SRCS)
	@mkdir -p $(COV_DIR)
	@echo "[CC] unit.c (ipv6 coverage)"
	@$(CC) $(UNIT_CFLAGS) $(CFLAGS) $(UNIT_IPV6_CFLAGS) --coverage -c src/test/unit/unit.c -o $(COV_IPV6_UNIT_O)

$(COV_IPV6_UNIT): LDFLAGS+=--coverage $(UNIT_LIBS)
$(COV_IPV6_UNIT): $(COV_IPV6_UNIT_O)
	@echo "[LD] $@"
	@$(CC) $(COV_IPV6_UNIT_O) -o $(COV_IPV6_UNIT) $(UNIT_LDFLAGS) $(LDFLAGS)

# Informational only. The 100%-function-coverage gate applies to src/wolfip.c
# in the default build; IPv6 code is still growing and carries deliberate
# stubs, so it is reported but not enforced.
cov-ipv6: unit-ipv6 $(COV_IPV6_UNIT)
	@echo "[RUN] unit ipv6 (coverage)"
	@rm -f $(COV_DIR)/*.gcda
	@$(COV_IPV6_UNIT)
	@echo "[COV] gcovr ipv6 html"
	@mkdir -p build/coverage
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--html-details -o build/coverage/ipv6.html
	@$(OPEN_CMD) build/coverage/ipv6.html

# Enforced gate: every function in the IPv6 sources must be reached by the
# unit tests. Same rule the default build applies to src/wolfip.c.
.PHONY: autocov-ipv6-check
autocov-ipv6-check: autocov-ipv6
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--json -o build/coverage/ipv6.json
	@python3 tools/scripts/ipv6-func-coverage.py build/coverage/ipv6.json

autocov-ipv6: unit-ipv6 $(COV_IPV6_UNIT)
	@echo "[RUN] unit ipv6 (coverage)"
	@rm -f $(COV_DIR)/*.gcda
	@$(COV_IPV6_UNIT)
	@echo "[COV] gcovr ipv6 html"
	@mkdir -p build/coverage
	@gcovr -r . --exclude "src/test/unit/.*" \
		--gcov-ignore-errors=no_working_dir_found \
		--gcov-ignore-parse-errors=all \
		--merge-mode-functions=merge-use-line-min \
		--html-details -o build/coverage/ipv6.html

# Install dynamic library to re-link linux applications
#
install:
	install libwolfip.so $(PREFIX)/lib
	ldconfig

# wolfGuard object files
build/wolfguard/%.o: src/%.c
	@mkdir -p `dirname $@` || true
	@echo "[CC] $< (wolfguard)"
	@$(CC) $(CFLAGS) $(WOLFGUARD_CFLAGS) -c $< -o $@

# wolfGuard unit tests
WG_UNIT_CHECK_CFLAGS := $(CHECK_PKG_CFLAGS)
ifeq ($(UNAME_S),Darwin)
	ifneq ($(CHECK_PREFIX),)
	WG_UNIT_CHECK_CFLAGS += -I$(CHECK_PREFIX)/include
endif
endif

unit-wolfguard: build/test/unit-wolfguard

build/test/unit-wolfguard: src/test/unit/unit_wolfguard.c
	@mkdir -p build/test/
	@echo "[CC] unit_wolfguard.c"
	@$(CC) $(CFLAGS) $(WOLFGUARD_CFLAGS) $(WG_UNIT_CHECK_CFLAGS) \
		-c src/test/unit/unit_wolfguard.c -o build/test/unit_wolfguard.o
	@echo "[LD] $@"
	@$(CC) build/test/unit_wolfguard.o -o $@ \
		$(UNIT_LDFLAGS) $(LDFLAGS) $(UNIT_LIBS) $(WOLFSSL_LIBS)

clean-unit-wolfguard:
	@rm -f build/test/unit-wolfguard build/test/unit_wolfguard.o

unit-wolfguard-asan: CFLAGS+=-fsanitize=address
unit-wolfguard-asan: LDFLAGS+=-fsanitize=address $(UNIT_LIBS)
unit-wolfguard-asan: clean-unit-wolfguard build/test/unit-wolfguard

unit-wolfguard-ubsan: CFLAGS+=-fsanitize=undefined -fno-sanitize-recover=all
unit-wolfguard-ubsan: LDFLAGS+=-fsanitize=undefined $(UNIT_LIBS)
unit-wolfguard-ubsan: clean-unit-wolfguard build/test/unit-wolfguard

# wolfGuard integration tests (loopback)
test-wolfguard-loopback: build/test/test-wolfguard-loopback

build/test/test-wolfguard-loopback: src/test/test_wolfguard_loopback.c
	@mkdir -p build/test/
	@echo "[CC] test_wolfguard_loopback.c"
	@$(CC) $(CFLAGS) $(WOLFGUARD_CFLAGS) $(WG_UNIT_CHECK_CFLAGS) \
		-c src/test/test_wolfguard_loopback.c -o build/test/test_wolfguard_loopback.o
	@echo "[LD] $@"
	@$(CC) build/test/test_wolfguard_loopback.o -o $@ \
		$(UNIT_LDFLAGS) $(LDFLAGS) $(UNIT_LIBS) $(WOLFSSL_LIBS)

clean-test-wolfguard-loopback:
	@rm -f build/test/test-wolfguard-loopback build/test/test_wolfguard_loopback.o

test-wolfguard-loopback-asan: CFLAGS+=-fsanitize=address
test-wolfguard-loopback-asan: LDFLAGS+=-fsanitize=address $(UNIT_LIBS)
test-wolfguard-loopback-asan: clean-test-wolfguard-loopback build/test/test-wolfguard-loopback

test-wolfguard-loopback-ubsan: CFLAGS+=-fsanitize=undefined -fno-sanitize-recover=all
test-wolfguard-loopback-ubsan: LDFLAGS+=-fsanitize=undefined $(UNIT_LIBS)
test-wolfguard-loopback-ubsan: clean-test-wolfguard-loopback build/test/test-wolfguard-loopback

# wolfGuard interop test (wolfIP <-> kernel wolfGuard via TUN)
test-wolfguard-interop: build/test/test-wolfguard-interop

build/test/test-wolfguard-interop: src/test/test_wolfguard_interop.c src/port/posix/linux_tun.c
	@mkdir -p build/test/
	@echo "[CC] test_wolfguard_interop.c"
	@$(CC) $(CFLAGS) $(WOLFGUARD_CFLAGS) \
		-c src/test/test_wolfguard_interop.c -o build/test/test_wolfguard_interop.o
	@echo "[CC] linux_tun.c"
	@$(CC) $(CFLAGS) $(WOLFGUARD_CFLAGS) \
		-c src/port/posix/linux_tun.c -o build/test/linux_tun.o
	@echo "[LD] $@"
	@$(CC) build/test/test_wolfguard_interop.o build/test/linux_tun.o -o $@ \
		$(LDFLAGS) $(WOLFSSL_LIBS)

clean-test-wolfguard-interop:
	@rm -f build/test/test-wolfguard-interop build/test/test_wolfguard_interop.o build/test/linux_tun.o

.PHONY: clean all static cppcheck cov autocov autocov-multicast cov-multicast unit-multicast unit-vlan cov-vlan autocov-vlan unit-asan unit-ubsan unit-leaksan clean-unit \
        unit-ipv6 unit-ipv6-asan unit-ipv6-ubsan unit-ipv6-leaksan cov-ipv6 autocov-ipv6 \
        unit-ipv6-iid unit-ipv6-iid-asan \
        unit-multiconf unit-multiconf-asan \
        unit-esp-asan unit-esp-ubsan unit-esp-leaksan clean-unit-esp \
        unit-wolfguard unit-wolfguard-asan unit-wolfguard-ubsan clean-unit-wolfguard \
        test-wolfguard-loopback test-wolfguard-loopback-asan test-wolfguard-loopback-ubsan \
        clean-test-wolfguard-loopback \
        test-wolfguard-interop clean-test-wolfguard-interop \
        supplicant-tests supplicant-tests-sanitize macsec-fuzz

cppcheck:
	$(CPPCHECK) $(CPPCHECK_FLAGS) src/ 2>cppcheck_results.xml
