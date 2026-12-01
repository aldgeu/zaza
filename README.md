# `zaza`

Zaza checks your dev machine for insecure settings in the Age of AI.

> Zaza is the pet cockroach from a dutch children's book called "Pluk van de Pettenflat", it just sounded nice :shrug:

Built using Anthropic Claude for coding environments making maximum use of ai-coding assistants, lovingly called vibe-coding.



## Usage

zaza runs on macOS (Linux and Windows are detected; their checks are still to come). It only reads settings: it never installs or changes anything.

```console
$ zaza                      # all checks; project checks in the current directory
$ zaza ~/Projects/app       # project checks in another directory
$ zaza --json report.json   # also write the results as JSON
$ zaza --fail-on warn       # exit 1 on warnings too (useful in scripts)
$ zaza --list-checks        # every check and its id
$ zaza --explain os.firewall
$ zaza --install            # which external tools zaza uses and how to get them
$ zaza --list-permissions   # apps with Privacy & Security permissions (needs Full Disk Access)
```

Each check prints one line: `✗` fail, `!` warning, `?` could not be determined, `✓` pass, `i` information, `–` skipped.
One check (the sudo timeout) needs root: zaza asks for your password once via `sudo` itself and ends the sudo session afterwards; use `--no-sudo` to skip it.

Exit codes: `0` nothing at or above `--fail-on` (default: `fail`), `1` results at or above it, `2` usage or runtime error.

## Development

```console
$ make check                # fmt, clippy and tests, like CI
$ cargo scan -v             # run the debug build (cargo alias)
$ make install              # install the release build to ~/.cargo/bin
```

See [docs/PLAN.md](docs/PLAN.md) for the design and [CLAUDE.md](CLAUDE.md) for conventions.
