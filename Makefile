.NOTPARALLEL:
.PHONY: test build-sbf test-sbf check test-protocol inspect-network

test:
	node scripts/test.mjs

build-sbf:
	node scripts/build-sbf.mjs

test-sbf: build-sbf
	node scripts/test-sbf.mjs

test-protocol: build-sbf
	node scripts/test-protocol.mjs

check: test test-sbf test-protocol

inspect-network:
	node scripts/inspect-network.mjs
