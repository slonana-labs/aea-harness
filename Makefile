.NOTPARALLEL:
.DEFAULT_GOAL := build/aea-tool
.PHONY: test build-sbf test-sbf test-protocol fixtures check inspect-network check-docs format lint
LDC ?= ldc2

.PHONY: test-kernel-bank test-harness-bank
KERNEL_BANK_PORT ?= 14991
test-kernel-bank: build-sbf build/local-kernel-bank build/kernel-bank-run
	build/kernel-bank-run build/sbf/kernel.so build/local-kernel-bank $(KERNEL_BANK_PORT)

test-harness-bank: build-sbf build/local-kernel-bank build/kernel-bank-run
	build/kernel-bank-run build/sbf/harness.so build/local-kernel-bank $(KERNEL_BANK_PORT) run-harness

build/local-kernel-bank: tools/local_kernel_bank.d tools/host/elf.d tools/host/job_fixtures.d
	mkdir -p build
	"$(LDC)" -O2 -boundscheck=on -Itools -i $< -L-l:libsodium.so.23 -of=$@

build/kernel-bank-run: tools/kernel_bank_run.d
	mkdir -p build
	"$(LDC)" -O2 -boundscheck=on $< -of=$@

build/aea-tool: tools/aea.d $(wildcard tools/host/*.d)
	mkdir -p build
	"$(LDC)" -O2 -boundscheck=on -Itools -i tools/aea.d -of=build/aea-tool

test: build/aea-tool
	build/aea-tool test

build-sbf: build/aea-tool
	build/aea-tool build-sbf

test-sbf: build/aea-tool
	build/aea-tool test-sbf

test-protocol: check

fixtures: build/aea-tool
	build/aea-tool fixtures

check: build/aea-tool
	build/aea-tool check

inspect-network: build/aea-tool
	build/aea-tool inspect-network

check-docs: build/aea-tool
	build/aea-tool check-docs

format: build/aea-tool
	build/aea-tool format

lint: build/aea-tool
	build/aea-tool lint
