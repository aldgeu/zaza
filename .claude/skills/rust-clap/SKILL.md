---
name: rust-clap
description: Best practices for zaza's command-line interface with clap (derive API). Use before adding or changing any subcommand, flag, option, positional argument, ValueEnum, help text, argument validation, or exit-code behaviour in the zaza Rust CLI, and when writing tests for the CLI surface.
---

# clap in zaza

Distilled from the clap 4.6 docs (derive tutorial, derive reference, cookbook, FAQ, feature flags, CLI concepts): https://docs.rs/clap/latest/clap/. The pinned version and enabled features are in `Cargo.toml`; check there before relying on a feature.

## Project constraints (read first)

- clap is pinned with `default-features = false` and only `std`, `derive`, `help`, `usage`, `error-context`. That means **no** `color` (styled help), `suggestions` ("did you mean"), `env` (`#[arg(env)]`), `wrap_help`, `cargo`, `unicode`, `string`. Using any of these is a dependency change: ask the maintainer first (see CLAUDE.md, Dependencies). Never enable `unstable-*` features.
- Do not add helper crates (`clap_complete`, `clap_mangen`, `clap-verbosity-flag`, `trycmd`, `snapbox`, `assert_cmd`, ...) without approval.
- Use the **derive API** only (the clap FAQ's default recommendation: easier to read, keeps declaration and use in sync). Use the builder API only for something derive cannot express, and say why in a comment.
- All CLI definitions live in `src/cli.rs` (see CLAUDE.md, Code layout); split into `src/cli/` only if it outgrows one file. `main.rs` stays thin: parse, then `zaza::run`.
- zaza's shape: one positional `[DIR]` plus **action flags** (`--install`, `--list-checks`, `--explain <ID>`, ...) in an `ArgGroup` named `action` with `multiple(false)`, and `DIR` `conflicts_with = "action"`. Actions are flags rather than subcommands so they never clash with a directory name. Keep new actions in that group. The subcommand guidance below applies only if that design changes.

## Structure

```rust
/// Checks your dev machine for insecure settings in the Age of AI.   // -> about
#[derive(Debug, Parser)]
#[command(name = "zaza", version, propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,            // `T` = required subcommand; implies arg_required_else_help
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan this machine for insecure settings
    Scan(ScanArgs),                  // tuple variant + its own Args struct, in its own file
    /// List all available checks
    ListChecks,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    #[command(flatten)]
    pub output: OutputArgs,          // shared options are a flattened Args struct, reused across subcommands
}
```

- Prefer `Variant(FooArgs)` over struct variants once a subcommand has more than one or two args; it keeps each subcommand in its own file.
- Shared options (output format, colour choice, verbosity) go in one `#[derive(Args)]` struct and are `#[command(flatten)]`ed where needed. Only `next_help_heading` may be set on a `flatten` field; put command attributes on the `Parser`, not on the flattened struct.
- An option that must work after any subcommand (`zaza scan --no-color` and `zaza --no-color scan`) uses `#[arg(long, global = true)]` on the top-level struct.
- Use `Option<Command>` only if `zaza` with no subcommand should do something. `T` (required) gives the help screen and exit code 2 for free.
- `#[command(arg_required_else_help = true)]` on a subcommand whose positional is required gives a help screen instead of a terse error.

## Field types decide behaviour

| Field type | Meaning |
|---|---|
| `bool` | flag (`SetTrue`) |
| `u8` + `action = ArgAction::Count` | repeated flag (`-vvv`) |
| `T` | required (unless it has a default) |
| `Option<T>` | optional |
| `Vec<T>` | zero or more occurrences (`Append`); add `required = true` for one or more |
| `Option<Option<T>>` | optional flag with optional value |

- Without attributes a field is a **positional**. Add `#[arg(short, long)]` to make it a flag/option. `long` without a value uses the kebab-cased field name; `short` uses its first letter, so give `short = 'x'` explicitly when that would clash.
- Paths are `PathBuf` (not `String`) so non-UTF-8 paths work; add `value_hint = ValueHint::FilePath` / `DirPath` and `value_name = "DIR"`.
- Let the type do the validation: an `enum` with `ValueEnum`, a `u16`, a `PathBuf`. clap selects a parser via `value_parser!` from the type.

## Enumerated values

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum Format {
    /// Human-readable, colour when on a terminal      // shown as possible-value help
    Text,
    /// Machine-readable
    Json,
}
```

- Variant names become kebab-case values (`ListChecks` -> `list-checks`). Override with `#[value(rename_all = "...")]`, `#[value(name = "...")]`, `#[value(alias = "...")]`, `#[value(skip)]`.
- For defaults prefer `default_value_t = Format::Text`, which needs `Display` that round-trips. Implement it from the `ValueEnum` itself so it can never drift:

```rust
impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_possible_value().expect("no values are skipped").get_name().fmt(f)
    }
}
```

- `default_value = "text"` (a string) also works, but a typo is only caught at runtime by `debug_assert` (see Testing).

## Validation

Order of preference:
1. The type (`ValueEnum`, numbers, `PathBuf`).
2. A built-in parser: `#[arg(value_parser = clap::value_parser!(u16).range(1..))]`, `PossibleValuesParser`.
3. A function parser for custom formats: `#[arg(value_parser = parse_check_id)]` with `fn parse_check_id(s: &str) -> Result<CheckId, String>`; the error string becomes the clap error message.
4. Relations, declared not hand-coded: `conflicts_with = "other"`, `requires = "other"`, `required_if_eq("format", "json")`, and `#[group(required = true, multiple = false)]` on an `Args` struct for "exactly one of these".
5. Last resort, after parsing: `Cli::command().error(ErrorKind::ArgumentConflict, "message").exit()`. It exits the process, so call it only from the CLI/main layer, never from a check.

## Help text

- Write help as `///` doc comments, not `help = "..."`. The first paragraph is the `-h` text; adding a blank line and more paragraphs gives the `--help` long text. Attributes override doc comments.
- clap strips a single trailing period from the first paragraph and re-wraps paragraphs; use `verbatim_doc_comment` only for tables or ASCII art.
- The top-level doc comment always becomes `about`/`long_about`. Use `#[command(version)]` (reads `Cargo.toml`), never a hand-written version string.
- Every subcommand, arg and ValueEnum variant gets a doc comment. Keep `-h` lines short and say what happens, not how.
- Put exit codes and examples in `after_help` / `after_long_help`.
- Group options in long help with `#[command(next_help_heading = "Output")]`; order with `display_order`.
- Hidden test-only options use `#[arg(long, hide = true)]` and a doc comment saying why they exist.

## Errors and exit codes

- `Cli::parse()` prints the error and exits with code 2 on usage errors, 0 for `--help`/`--version`. zaza's contract: 0 = pass, 1 = findings at or above the threshold, 2 = usage or runtime error. Keep runtime errors at 2 too.
- Use `Cli::try_parse_from([...])` when parsing must not exit (a REPL, or a parser test); handle the error with `err.exit()` or `err.kind()`.
- Do not call `std::process::exit` anywhere except `main`.

## Parsing behaviour worth knowing

- `--flag=value` and `--flag value` both work; `-abc` bundles short flags.
- A value starting with `-` needs `--` from the user, or `allow_hyphen_values` / `allow_negative_numbers` on the arg.
- `#[arg(last = true)]` captures everything after `--`. `#[command(external_subcommand)]` captures unknown subcommands (only for plugin-style CLIs; zaza has no use for it now).
- clap adds a `help` subcommand automatically when you define subcommands; that is expected.

## Testing (all tests live in `tests/`)

- Add a test that calls `Cli::command().debug_assert()` (needs `use clap::CommandFactory`). clap reports most definition mistakes (duplicate shorts, bad defaults, broken relations) only as debug assertions, so this one test catches them for every subcommand. It requires the `Cli` type to be reachable from `tests/`, i.e. exported from the library crate.
- Test the user-visible contract end to end by running the binary (`env!("CARGO_BIN_EXE_zaza")`): exit codes, `--help` mentions every subcommand, invalid values exit 2, `--flag=value` form works.
- Do not snapshot full `--help` output in tests unless the maintainer asks; it churns on every wording change.

## Checklist for a CLI change

1. Type chosen so clap validates it; no manual string matching.
2. Doc comment on every new command, arg and enum variant.
3. No new clap feature or helper crate without approval.
4. `debug_assert` test still passes; e2e tests cover new exit-code paths.
5. README usage section updated if the user-facing surface changed.
