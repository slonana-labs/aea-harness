.NOTPARALLEL:
.PHONY: test build-sbf test-sbf test-protocol fixtures check inspect-network check-docs format lint
LDC ?= ldc2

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
