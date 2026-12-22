# FPC1022 / FPC Disum (10a5:9200, 10a5:9201) Linux Driver & fprintd Daemon

CC          ?= gcc
AR          ?= ar
INSTALL     ?= install
PKG_CONFIG  ?= pkg-config

PREFIX      ?= /usr/local
BINDIR      ?= $(PREFIX)/bin
LIBDIR      ?= $(PREFIX)/lib
INCLUDEDIR  ?= $(PREFIX)/include
SYSCONFDIR  ?= /etc
UDEVDIR     ?= $(SYSCONFDIR)/udev/rules.d
SYSTEMDDIR  ?= $(SYSCONFDIR)/systemd/system
DESTDIR     ?=

BUILD_DIR   := build
CFLAGS      ?= -O2
WARN_FLAGS  := -Wall -Wextra -Werror -Wshadow
COMMON_DEF  := -std=c17 -D_POSIX_C_SOURCE=200809L -Iinclude

USB_CFLAGS  := $(shell $(PKG_CONFIG) --cflags libusb-1.0 openssl)
USB_LIBS    := $(shell $(PKG_CONFIG) --libs libusb-1.0 openssl) -lm
GIO_CFLAGS  := $(shell $(PKG_CONFIG) --cflags gio-2.0 gio-unix-2.0)
GIO_LIBS    := $(shell $(PKG_CONFIG) --libs gio-2.0 gio-unix-2.0)

DEP_FLAGS   := -MMD -MP
LIB_CFLAGS  := $(COMMON_DEF) $(CFLAGS) $(WARN_FLAGS) $(DEP_FLAGS) $(USB_CFLAGS)
GIO_ALL_CF  := $(COMMON_DEF) $(CFLAGS) $(WARN_FLAGS) $(DEP_FLAGS) $(USB_CFLAGS) $(GIO_CFLAGS)

ASAN_FLAGS  := -std=c17 -O1 -g $(WARN_FLAGS) -fsanitize=address,undefined \
               -fno-omit-frame-pointer -D_POSIX_C_SOURCE=200809L -Iinclude

LIB_SRCS      := src/fpc_proto.c src/fpc_tls.c src/fpc_usb.c src/fpc_driver.c src/fpc_match.c
LIB_OBJS      := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(LIB_SRCS))
CLI_OBJ       := $(BUILD_DIR)/main.o
FPRINTD_OBJ   := $(BUILD_DIR)/fpc_fprintd.o
FPRINTD_MAIN  := $(BUILD_DIR)/fpc_fprintd_main.o

LIB_A         := $(BUILD_DIR)/libfpc1022.a
CLI_BIN       := $(BUILD_DIR)/fpc-driver
FPRINTD_BIN   := $(BUILD_DIR)/fpc-fprintd
TEST_BIN      := $(BUILD_DIR)/test-driver
TEST_FP_BIN   := $(BUILD_DIR)/test-fprintd
TEST_ASAN     := $(BUILD_DIR)/test-driver-asan
TEST_FP_ASAN  := $(BUILD_DIR)/test-fprintd-asan

HEADERS       := include/fpc_proto.h include/fpc_tls.h include/fpc_transport.h \
                 include/fpc_usb.h include/fpc_driver.h include/fpc_match.h \
                 include/fpc_fprintd.h

DEPS := $(LIB_OBJS:.o=.d) $(CLI_OBJ:.o=.d) $(FPRINTD_OBJ:.o=.d) $(FPRINTD_MAIN:.o=.d)

.PHONY: all test test-driver test-fprintd test-asan \
        install uninstall install-daemon uninstall-daemon clean help

all: $(LIB_A) $(CLI_BIN) $(FPRINTD_BIN)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(LIB_CFLAGS) -c $< -o $@

$(FPRINTD_OBJ): src/fpc_fprintd.c | $(BUILD_DIR)
	$(CC) $(GIO_ALL_CF) -c $< -o $@

$(FPRINTD_MAIN): src/fpc_fprintd_main.c | $(BUILD_DIR)
	$(CC) $(GIO_ALL_CF) -c $< -o $@

$(LIB_A): $(LIB_OBJS)
	$(AR) rcs $@ $^

$(CLI_BIN): $(CLI_OBJ) $(LIB_A)
	$(CC) $(LIB_CFLAGS) $(CLI_OBJ) $(LIB_A) -o $@ $(USB_LIBS)

$(FPRINTD_BIN): $(FPRINTD_MAIN) $(FPRINTD_OBJ) $(LIB_A)
	$(CC) $(GIO_ALL_CF) $(FPRINTD_MAIN) $(FPRINTD_OBJ) $(LIB_A) -o $@ $(USB_LIBS) $(GIO_LIBS)

$(TEST_BIN): tests/test_driver.c $(LIB_A)
	$(CC) $(LIB_CFLAGS) tests/test_driver.c $(LIB_A) -o $@ $(USB_LIBS)

$(TEST_FP_BIN): tests/test_fprintd.c $(FPRINTD_OBJ) $(LIB_A)
	$(CC) $(GIO_ALL_CF) tests/test_fprintd.c $(FPRINTD_OBJ) $(LIB_A) -o $@ $(USB_LIBS) $(GIO_LIBS)

$(TEST_ASAN): tests/test_driver.c $(LIB_SRCS) | $(BUILD_DIR)
	$(CC) $(ASAN_FLAGS) $(USB_CFLAGS) $(LIB_SRCS) tests/test_driver.c -o $@ $(USB_LIBS)

$(TEST_FP_ASAN): tests/test_fprintd.c src/fpc_fprintd.c $(LIB_SRCS) | $(BUILD_DIR)
	$(CC) $(ASAN_FLAGS) $(USB_CFLAGS) $(GIO_CFLAGS) \
		$(LIB_SRCS) src/fpc_fprintd.c tests/test_fprintd.c -o $@ $(USB_LIBS) $(GIO_LIBS)

test: test-driver test-fprintd

test-driver: $(TEST_BIN)
	./$(TEST_BIN)

test-fprintd: $(TEST_FP_BIN)
	./$(TEST_FP_BIN)

test-asan: $(TEST_ASAN) $(TEST_FP_ASAN)
	./$(TEST_ASAN)
	./$(TEST_FP_ASAN)

install: all
	$(INSTALL) -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(LIBDIR) $(DESTDIR)$(INCLUDEDIR)/fpc1022
	$(INSTALL) -m 0755 $(CLI_BIN) $(DESTDIR)$(BINDIR)/fpc-driver
	$(INSTALL) -m 0755 $(FPRINTD_BIN) $(DESTDIR)$(BINDIR)/fpc-fprintd
	$(INSTALL) -m 0644 $(LIB_A) $(DESTDIR)$(LIBDIR)/libfpc1022.a
	$(INSTALL) -m 0644 $(HEADERS) $(DESTDIR)$(INCLUDEDIR)/fpc1022/

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/fpc-driver $(DESTDIR)$(BINDIR)/fpc-fprintd
	rm -f $(DESTDIR)$(LIBDIR)/libfpc1022.a
	rm -rf $(DESTDIR)$(INCLUDEDIR)/fpc1022

install-daemon: $(FPRINTD_BIN)
	$(INSTALL) -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(UDEVDIR) $(DESTDIR)$(SYSTEMDDIR)/fprintd.service.d
	$(INSTALL) -m 0755 $(FPRINTD_BIN) $(DESTDIR)$(BINDIR)/fpc-fprintd
	$(INSTALL) -m 0644 udev/70-fpc-10a5-9200.rules $(DESTDIR)$(UDEVDIR)/70-fpc-10a5-9200.rules
	$(INSTALL) -m 0644 systemd/10-fpc-fprintd.conf $(DESTDIR)$(SYSTEMDDIR)/fprintd.service.d/10-fpc-fprintd.conf
	@if [ -z "$(DESTDIR)" ] && [ "$$(id -u)" -eq 0 ]; then \
		udevadm control --reload-rules; \
		udevadm trigger --subsystem-match=usb --attr-match=idVendor=10a5 || true; \
		systemctl daemon-reload; \
		systemctl restart fprintd.service || true; \
		echo "fpc-fprintd installed and fprintd.service restarted."; \
	else \
		echo "Files staged. Reload udev/systemd after installing as root."; \
	fi

uninstall-daemon:
	@if [ -z "$(DESTDIR)" ] && [ "$$(id -u)" -eq 0 ]; then \
		systemctl stop fprintd.service || true; \
	fi
	rm -f $(DESTDIR)$(SYSTEMDDIR)/fprintd.service.d/10-fpc-fprintd.conf
	rmdir $(DESTDIR)$(SYSTEMDDIR)/fprintd.service.d 2>/dev/null || true
	rm -f $(DESTDIR)$(BINDIR)/fpc-fprintd
	rm -f $(DESTDIR)$(UDEVDIR)/70-fpc-10a5-9200.rules
	@if [ -z "$(DESTDIR)" ] && [ "$$(id -u)" -eq 0 ]; then \
		udevadm control --reload-rules; \
		systemctl daemon-reload; \
		echo "Reverted fprintd.service back to stock /usr/lib/fprintd."; \
	fi

clean:
	rm -rf $(BUILD_DIR)

help:
	@echo "Targets:"
	@echo "  all               Build libfpc1022.a, fpc-driver CLI, and fpc-fprintd daemon"
	@echo "  test              Run driver and GTestDBus fprintd integration test suites"
	@echo "  test-driver       Run protocol, TLS-PSK, mock sensor, and matcher tests"
	@echo "  test-fprintd      Run isolated GTestDBus net.reactivated.Fprint tests"
	@echo "  test-asan         Run both test suites with AddressSanitizer + UBSan"
	@echo "  install           Install binaries, static library, and headers (PREFIX=/usr/local)"
	@echo "  uninstall         Remove files installed by 'make install'"
	@echo "  install-daemon    Install fpc-fprintd, udev rule, and fprintd.service drop-in"
	@echo "  uninstall-daemon  Revert fprintd.service back to stock /usr/lib/fprintd"
	@echo "  clean             Remove build artifacts"

-include $(DEPS)
