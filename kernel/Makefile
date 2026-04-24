# Makefile for syscall_logger kernel module
#
# Usage:
#   make          — Build the kernel module
#   make clean    — Remove build artifacts
#   make install  — Load the module (requires sudo)
#   make uninstall — Unload the module (requires sudo)

obj-m += syscall_logger.o

# Detect kernel build directory
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

install:
	sudo insmod syscall_logger.ko
	@echo "Module loaded. Check logs: cat /proc/syscall_log"

uninstall:
	sudo rmmod syscall_logger
	@echo "Module unloaded."

.PHONY: all clean install uninstall
