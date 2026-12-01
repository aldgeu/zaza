# Local development tasks. Single commands also exist as cargo aliases
# (.cargo/config.toml): `cargo scan [DIR]`, `cargo lint`.

.PHONY: check fmt lint test run install

check: fmt lint test ## everything CI runs

fmt:
	cargo fmt --check

lint:
	cargo clippy --locked --all-targets -- -D warnings

test:
	cargo test --locked

run: ## scan with the debug build: make run ARGS="~/Projects -v"
	cargo run --quiet -- $(ARGS)

install: ## install the release build to ~/.cargo/bin, like a brew install
	cargo install --locked --path .
