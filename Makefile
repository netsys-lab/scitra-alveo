# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Top-level build for Scitra-Alveo. Run `make help` for an overview.

SHELL := /bin/bash
.DEFAULT_GOAL := all

# Xilinx tools
XILINX_HOME ?= /opt/xilinx
VITIS_VERSION ?= 2023.1
XILINX_SETTINGS = $(XILINX_HOME)/Vitis/$(VITIS_VERSION)/settings64.sh

# Python virtual environment for the behavioral model tests
VENV ?= .venv

# FPGA design
BOARD ?= au55c
JOBS ?= 8
SHELL_DIR := open-nic-shell
PLUGIN_DIR := $(SHELL_DIR)/plugin/scion_p4
FPGA_BUILD_DIR = $(SHELL_DIR)/build/$(BOARD)
BITSTREAM_DIR = $(FPGA_BUILD_DIR)/open_nic_shell/open_nic_shell.runs/impl_1
BITSTREAM = $(BITSTREAM_DIR)/open_nic_shell.mcs
VIVADO_IP_DIR ?= $(FPGA_BUILD_DIR)/open_nic_shell/open_nic_shell.gen/sources_1/ip

# Vitis Networking P4 driver
VITIS_DRIVER_DIR ?= control/vitis-p4-driver
# Vitis Net P4 IP instances whose drivers are used by the control program:
# 0 = ingress classifier, 1 = ingress translator, 2 = egress translator
VITIS_DRIVER_IPS := 0 1 2

# Control program
CONTROL_BUILD_DIR ?= control/build
BUILD_TYPE ?= Release
CMAKE_ARGS ?=
VITIS_DRIVER ?= $(if $(wildcard $(VITIS_DRIVER_DIR)/lib/libvitisnetp4drv.a),ON,OFF)

# P4 programs
P4_PROGRAMS := ingress-classifier ingress-translator egress-translator egress-checksum
PLUGIN_P4 := $(addprefix $(PLUGIN_DIR)/,$(addsuffix .p4,$(P4_PROGRAMS)))
PLUGIN_SRC := $(wildcard $(PLUGIN_DIR)/*.sv $(PLUGIN_DIR)/*.tcl \
	$(PLUGIN_DIR)/box_250mhz/* $(PLUGIN_DIR)/box_322mhz/*)

# Prefix for recipes that need the Xilinx tools. Sources the Vitis settings
# unless they have been sourced already.
ifdef XILINX_VIVADO
XILINX_ENV :=
else
XILINX_ENV = if [ ! -f "$(XILINX_SETTINGS)" ]; then \
	echo "error: $(XILINX_SETTINGS) not found. Set XILINX_HOME or source the Vitis settings." >&2; \
	exit 1; fi; . "$(XILINX_SETTINGS)" >/dev/null;
endif

.PHONY: all help p4-sources p4 sim bitstream vitis-driver control control-test onic-driver \
	clean clean-bitstream FORCE

all: p4-sources control onic-driver

help:
	@echo "Targets:"
	@echo "  all             p4-sources, control and onic-driver (default)"
	@echo "  p4-sources      Generate the P4 amalgamation files and copy them to $(PLUGIN_DIR)"
	@echo "  p4              Compile the P4 programs for the behavioral model (Xilinx tools)"
	@echo "  sim             Run the behavioral model tests (Xilinx tools)"
	@echo "  bitstream       Build the FPGA bitstream and Vitis driver sources (Vivado, takes hours)"
	@echo "  vitis-driver    Build the Vitis Networking P4 driver into $(VITIS_DRIVER_DIR)"
	@echo "  control         Build the control program in $(CONTROL_BUILD_DIR)"
	@echo "  control-test    Run the unit tests of the control program"
	@echo "  onic-driver     Build the OpenNIC kernel module"
	@echo "  clean           Remove P4, Vitis driver, control program and kernel module build outputs"
	@echo "  clean-bitstream Remove the Vivado build directory $(FPGA_BUILD_DIR)"
	@echo ""
	@echo "Variables:"
	@echo "  XILINX_HOME       Xilinx installation root (current: $(XILINX_HOME))"
	@echo "  VITIS_VERSION     Vitis version (current: $(VITIS_VERSION))"
	@echo "  JOBS              Parallel Vivado jobs (current: $(JOBS))"
	@echo "  VCPKG_ROOT        Install the control program's dependencies with vcpkg (current: $(VCPKG_ROOT))"
	@echo "  CMAKE_PREFIX_PATH Additional locations of dependencies of the control program"
	@echo "  CMAKE_ARGS        Additional arguments for configuring the control program"
	@echo "  BUILD_TYPE        CMake build type (current: $(BUILD_TYPE))"
	@echo "  VITIS_DRIVER      Build the control program with the Vitis driver (current: $(VITIS_DRIVER))"

### P4 ###

p4-sources: $(PLUGIN_P4)

# The copies in the plugin are tracked in git, p4/build is not. Copy by
# content, not by timestamp, since git does not preserve timestamps. The
# timestamp of the copy only changes if the content does.
$(PLUGIN_DIR)/%.p4: p4/build/%.p4 FORCE
	@cmp -s $< $@ || { echo "cp $< $@"; cp $< $@; }

# The P4 Makefile decides whether the amalgamation must be regenerated.
# .SECONDARY keeps make from deleting them as intermediate files.
.SECONDARY: $(addprefix p4/build/,$(addsuffix .p4,$(P4_PROGRAMS)))
p4/build/%.p4: FORCE
	@$(MAKE) -s --no-print-directory -C p4 build/$*.p4

p4: p4-sources
	$(XILINX_ENV) $(MAKE) -C p4

sim: p4-sources
	$(XILINX_ENV) \
	$(if $(wildcard $(VENV)/bin/python3),export PATH="$(abspath $(VENV))/bin:$$PATH";) \
	export PYTHONPATH="$(CURDIR)/python$${PYTHONPATH:+:$$PYTHONPATH}"; \
	$(MAKE) -C p4 sim

### FPGA ###

bitstream: $(BITSTREAM)

$(BITSTREAM): $(PLUGIN_P4) $(PLUGIN_SRC)
	cd $(SHELL_DIR)/script && $(XILINX_ENV) \
	vivado -mode batch -source build.tcl -tclargs \
		-board $(BOARD) -num_cmac_port 1 -num_phys_func 1 \
		-user_plugin $(abspath $(PLUGIN_DIR)) \
		-impl 1 -post_impl 1 -impl_strategy Performance_BalanceSLRs \
		-rebuild 1 -jobs $(JOBS)
	@test -f $@ || { echo "error: Vivado did not produce $@" >&2; exit 1; }
	@echo "Check timing in $(BITSTREAM_DIR)/open_nic_shell_timing_summary_routed.rpt"

clean-bitstream:
	rm -rf $(FPGA_BUILD_DIR)

### Vitis Networking P4 driver ###

vitis-driver:
	@test -d $(VIVADO_IP_DIR)/vitis_net_p4_0/src/sw/drivers || { \
		echo "error: Driver sources not found in $(VIVADO_IP_DIR). Run 'make bitstream' first." >&2; \
		exit 1; }
	rm -rf $(VITIS_DRIVER_DIR)/build
	mkdir -p $(VITIS_DRIVER_DIR)/build
	cp -r $(VIVADO_IP_DIR)/vitis_net_p4_0/src/sw/drivers/* $(VITIS_DRIVER_DIR)/build/
	for i in $(filter-out 0,$(VITIS_DRIVER_IPS)); do \
		drv=$(VIVADO_IP_DIR)/vitis_net_p4_$$i/src/sw/drivers/target; \
		cp $$drv/inc/vitis_net_p4_*_defs.h $(VITIS_DRIVER_DIR)/build/target/inc/ && \
		cp $$drv/src/vitis_net_p4_*_defs.c $(VITIS_DRIVER_DIR)/build/target/src/ || exit 1; \
	done
	env -u MAKEFLAGS -u MFLAGS make -C $(VITIS_DRIVER_DIR)/build
	rm -rf $(VITIS_DRIVER_DIR)/vitis_net_p4 $(VITIS_DRIVER_DIR)/lib
	cp -r $(VITIS_DRIVER_DIR)/build/install/include $(VITIS_DRIVER_DIR)/vitis_net_p4
	cp -r $(VITIS_DRIVER_DIR)/build/install/lib $(VITIS_DRIVER_DIR)/lib
	rm -rf $(VITIS_DRIVER_DIR)/build

### Control program ###

control:
	cmake -S control -B $(CONTROL_BUILD_DIR) \
		$(if $(wildcard $(CONTROL_BUILD_DIR)/CMakeCache.txt),,$(if $(shell command -v ninja),-G Ninja)) \
		$(if $(wildcard $(CONTROL_BUILD_DIR)/CMakeCache.txt),,$(if $(VCPKG_ROOT),-DCMAKE_TOOLCHAIN_FILE="$(VCPKG_ROOT)/scripts/buildsystems/vcpkg.cmake")) \
		-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
		$(if $(CMAKE_PREFIX_PATH),-DCMAKE_PREFIX_PATH="$(CMAKE_PREFIX_PATH)") \
		-DSCITRA_ALVEO_VITIS_DRIVER=$(VITIS_DRIVER) \
		$(CMAKE_ARGS)
	cmake --build $(CONTROL_BUILD_DIR)

control-test: control
	ctest --test-dir $(CONTROL_BUILD_DIR) --output-on-failure

### OpenNIC driver ###

# The driver's Makefile relies on $(PWD), so change the directory instead of
# using make -C.
onic-driver:
	cd open-nic-driver && $(MAKE)

### Cleaning ###

# Keeps the copies of the P4 files in the plugin, which are tracked in git.
# Removes the installed Vitis Networking P4 driver but keeps the README and
# .gitignore in its directory.
clean:
	$(MAKE) -C p4 clean
	cd open-nic-driver && $(MAKE) clean
	rm -rf $(CONTROL_BUILD_DIR)
	rm -rf $(VITIS_DRIVER_DIR)/build $(VITIS_DRIVER_DIR)/lib $(VITIS_DRIVER_DIR)/vitis_net_p4

FORCE:
