# The gate every change passes before a PR: `make check`.
#
# It names the stable toolchain because nightly gains lints daily, and because
# mise sets RUSTUP_TOOLCHAIN, which overrides a rust-toolchain.toml file.
# Without rustup: make check CARGO=cargo
CARGO ?= cargo +stable

.PHONY: check fmt-check lint test

check: fmt-check lint test

fmt-check:
	$(CARGO) fmt --check

lint:
	$(CARGO) clippy --all-targets --locked -- -D warnings

test:
	$(CARGO) test --locked
