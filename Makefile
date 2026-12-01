# Local development tasks. Single commands also exist as cargo aliases
# (.cargo/config.toml): `cargo scan [DIR]`, `cargo lint`.

.PHONY: check fmt lint test deny run install release

check: fmt lint test deny ## the Rust checks CI runs

fmt:
	cargo fmt --check

lint:
	cargo clippy --locked --all-targets -- -D warnings

test:
	cargo test --locked

deny: ## supply-chain checks (deny.toml); needs cargo-deny
	cargo deny --locked check

run: ## scan with the debug build: make run ARGS="~/Projects -v"
	cargo run --quiet -- $(ARGS)

install: ## install the release build to ~/.cargo/bin, like a brew install
	cargo install --locked --path .

# Release binary for distribution: dependency list embedded (cargo-auditable), and
# the builder's paths rewritten so no home directory ends up in panic messages.
# (Cargo's `trim-paths` profile option would do this but is not stable yet.)
release: ## needs cargo-auditable
	RUSTFLAGS="--remap-path-prefix=$(HOME)=~ --remap-path-prefix=$(CURDIR)=zaza" \
		cargo auditable build --locked --release
	@! grep -aq "$(HOME)" target/release/zaza || { echo "error: $(HOME) found in target/release/zaza"; exit 1; }
	@echo "target/release/zaza: no local paths, dependency list embedded"
