.NOTPARALLEL:
.DEFAULT_GOAL := build/aea-tool
.PHONY: rehearse-kernel probe-live-offer test build-sbf test-sbf test-protocol fixtures check inspect-network deploy-preflight check-docs format lint test-worker-mutants test-kernel-mutants
LDC ?= ldc2

.PHONY: test-kernel-bank test-harness-bank test-worker-bank
KERNEL_BANK_PORT ?= 14991
test-kernel-bank: build-sbf build/local-kernel-bank build/kernel-bank-run
	build/kernel-bank-run build/sbf/kernel.so build/local-kernel-bank $(KERNEL_BANK_PORT)

test-harness-bank: build-sbf build/local-kernel-bank build/kernel-bank-run
	build/kernel-bank-run build/sbf/harness.so build/local-kernel-bank $(KERNEL_BANK_PORT) run-harness

test-worker-bank: build-sbf build/local-kernel-bank build/kernel-bank-run
	build/kernel-bank-run build/sbf/kernel.so build/local-kernel-bank $(KERNEL_BANK_PORT) run-worker build/sbf/harness.so

build/live-kernel-probe: tools/live_kernel_probe.d tools/host/base58.d tools/host/elf.d tools/host/job_fixtures.d
	mkdir -p build
	"$(LDC)" -O2 -boundscheck=on -Itools -i $< -L-l:libsodium.so.23 -of=$@

build/rehearse-kernel: tools/rehearse_kernel.d source/aea/worker_kernel_id.d
	mkdir -p build
	"$(LDC)" -O2 -boundscheck=on -Isource -Itools -i $< -of=$@

# Deploys a copy of the pinned kernel under a new program id, freezes the copy and runs the
# good path and cancel on it. Spends about 0.17 SLON; needs REHEARSE_SPEND=yes. Never touches the real kernel.
rehearse-kernel: build-sbf build/live-kernel-probe build/rehearse-kernel
	build/rehearse-kernel

# Simulates one unsigned offer against a deployed kernel. Sends nothing and holds no key.
probe-live-offer: build/live-kernel-probe
	build/live-kernel-probe simulate-offer "$${SLON_RPC:-http://rpc.slonana.com:8899}" "$(KERNEL)" "$(PAYER)" "$${NONCE:-7001}"

build/local-kernel-bank: tools/local_kernel_bank.d tools/host/base58.d tools/host/elf.d tools/host/job_fixtures.d
	mkdir -p build
	"$(LDC)" -O2 -boundscheck=on -Itools -i $< -L-l:libsodium.so.23 -of=$@

build/kernel-bank-run: tools/kernel_bank_run.d
	mkdir -p build
	"$(LDC)" -O2 -boundscheck=on $< -of=$@

build/aea-tool: tools/aea.d source/aea/worker_kernel_id.d $(wildcard tools/host/*.d)
	mkdir -p build
	"$(LDC)" -O2 -boundscheck=on -Isource -Itools -i tools/aea.d -of=build/aea-tool

test: build/aea-tool
	build/aea-tool test

build-sbf: build/aea-tool
	build/aea-tool build-sbf

test-sbf: build/aea-tool
	build/aea-tool test-sbf

test-protocol: check

fixtures: build/aea-tool
	build/aea-tool fixtures

test-worker-mutants: build-sbf
	build/aea-tool test-worker-mutants

test-kernel-mutants: build/aea-tool
	build/aea-tool test-kernel-mutants

check: build/aea-tool
	build/aea-tool check

inspect-network: build/aea-tool
	build/aea-tool inspect-network

deploy-preflight: build/aea-tool
	build/aea-tool deploy-preflight

check-docs: build/aea-tool
	build/aea-tool check-docs

format: build/aea-tool
	build/aea-tool format

lint: build/aea-tool
	build/aea-tool lint
