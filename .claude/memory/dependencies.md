# Dependencies and pinning

Part of the project instructions; imported by [CLAUDE.md](../../CLAUDE.md).

- Keep external dependencies to a minimum. Prefer the Rust standard library and a few lines of our own code over pulling in a crate.
- **Always ask the maintainer for approval before adding any external or third-party dependency**, including dev-dependencies, build-dependencies, and new features on an existing crate. State what it is for, why std is not enough, and roughly what it pulls in transitively. Do not run `cargo add` until approval is given.
- The approved dependency list is what is in `Cargo.toml`; anything not there needs approval.
- Decide case by case: a solid, established crate with an active ecosystem can be better than custom code (especially for parsers, where a home-grown bug would make a security tool misread a config). When proposing one, compare it with the std/custom alternative.
- Always lock versions. Pin exact versions in `Cargo.toml` (`=1.2.3`, never `^`/`~`/`*`). Git dependencies must use `rev = "<full commit sha>"`, never a branch or tag. `Cargo.lock` is committed and records a SHA-256 checksum for every crate; build with `--locked` in CI and in the Homebrew formula so it is enforced.
- The same applies to CI. GitHub Actions are pinned to a full commit SHA with the version in a trailing comment (`uses: actions/checkout@<sha> # v7.0.1`). Container images are pinned by digest (`image:v1.2.3@sha256:...`). Runner images use a fixed version (`ubuntu-24.04`, not `ubuntu-latest`). The Rust toolchain is pinned in `rust-toolchain.toml`.
- Prefer `run:` steps that use tools already on the runner over third-party actions. A new action counts as a new dependency and needs approval.
- When updating a pin, use the latest release that has been out for at least two weeks, and resolve the SHA or digest from the upstream repository or registry yourself, never from a blog post or a bot comment.
