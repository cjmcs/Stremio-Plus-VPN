ifdef PS5_PAYLOAD_SDK
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
include /opt/ps5-payload-sdk/toolchain/prospero.mk
endif

OUTPUT ?= ../../../build/network-probe/network-probe.elf
CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror
LDFLAGS := -Wl,--build-id=none

.PHONY: all clean

all: $(OUTPUT)

$(OUTPUT): main.c Makefile
	@mkdir -p -- $(@D)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -f -- $(OUTPUT)
