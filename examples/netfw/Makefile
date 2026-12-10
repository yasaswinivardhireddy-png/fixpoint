# Telemetry gateway firmware.
#   make VARIANT=full objs                                  host build of one Kconfig variant
#   make VARIANT=full CROSS_COMPILE=aarch64-linux-gnu- objs   cross build
#   make VARIANT=full CROSS_COMPILE=arm-none-eabi- TARGET_FLAGS="-mcpu=cortex-m4 -mthumb" objs
#   make VARIANT=full test        functional tests under AddressSanitizer/UBSan (host)
#   make VARIANT=full poc BUG=B1  run one proof of concept (fails while the bug is present)

VARIANT ?= full
CROSS_COMPILE ?=
TARGET_FLAGS ?=
CC := $(CROSS_COMPILE)gcc
BUILD := build/$(VARIANT)$(if $(CROSS_COMPILE),-$(CROSS_COMPILE:-=),)
CONFIG := build/config-$(VARIANT)
AUTOCONF := $(CONFIG)/autoconf.h

-include $(CONFIG)/.config

CFLAGS ?= -O1 -g -Wall -Wextra -Wno-format-security
CPPFLAGS := -Iinclude -include $(AUTOCONF)
SRCS := src/frame.c src/config.c src/tlv.c src/telemetry.c src/log.c src/session.c
ifeq ($(CONFIG_OTA),y)
SRCS += src/ota.c
else
SRCS += src/ota_stub.c
endif
OBJS := $(SRCS:src/%.c=$(BUILD)/%.o)
SAN := -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -D_FORTIFY_SOURCE=2

.PHONY: objs test poc clean config

objs: $(OBJS)

config: $(AUTOCONF)

$(CONFIG)/.config: configs/$(VARIANT)_defconfig Kconfig
	mkdir -p $(CONFIG)
	KCONFIG_CONFIG=$@ defconfig --kconfig Kconfig $<

$(AUTOCONF): $(CONFIG)/.config
	KCONFIG_CONFIG=$< genconfig --header-path $@ Kconfig

$(BUILD)/%.o: src/%.c $(AUTOCONF) include/fw.h
	mkdir -p $(BUILD)
	$(CC) $(TARGET_FLAGS) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/fwtest: $(SRCS) tests/fwtest.c $(AUTOCONF) include/fw.h
	mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(SAN) -g -o $@ $(SRCS) tests/fwtest.c

test: $(BUILD)/fwtest
	ASAN_OPTIONS=detect_leaks=0 $(BUILD)/fwtest functional

poc: $(BUILD)/fwtest
	ASAN_OPTIONS=allocator_may_return_null=1:detect_leaks=1 $(BUILD)/fwtest poc $(BUG)

clean:
	rm -rf build
