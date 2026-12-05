.NOTPARALLEL:
.PHONY: test build-sbf test-sbf check inspect-network

test:
	node scripts/test.mjs

build-sbf:
	node scripts/build-sbf.mjs

test-sbf: build-sbf
	node scripts/test-sbf.mjs

check: test test-sbf

inspect-network:
	node scripts/inspect-network.mjs
