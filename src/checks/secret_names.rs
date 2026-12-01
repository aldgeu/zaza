//! Recognising secrets by name, and finding them in shell-style files. The one place that
//! decides "this variable holds a secret": shell startup files, the environment, and later
//! repository files all use it. Values are never returned, only names and locations.

/// Name parts (split on `_`, compared in upper case) that mark a secret, after
/// `env | grep -iE 'token|key|secret'`: `OPENAI_API_KEY`, `GITHUB_TOKEN`, `DB_PASSWORD`.
const SECRET_WORDS: &[&str] = &[
    "TOKEN",
    "KEY",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "APIKEY",
    "CREDENTIALS",
];

/// Names that match a word above but hold no secret.
const NOT_SECRET: &[&str] = &["SSH_AUTH_SOCK", "GPG_KEY_ID", "AWS_ACCESS_KEY_ID"];

/// Whether a variable name looks like it holds a secret. `OPENAI_API_KEY` and
/// `HOMEBREW_GITHUB_API_TOKEN` do; `KEYTIMEOUT` or `MONKEY_PATH` do not.
pub fn is_secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if NOT_SECRET.contains(&upper.as_str()) {
        return false;
    }
    upper.split('_').any(|part| {
        SECRET_WORDS.contains(&part)
            || part.ends_with("TOKEN")
            || part.ends_with("SECRET")
            || part.ends_with("APIKEY")
    })
}

/// Names of secret-looking variables in an environment, sorted, without duplicates.
pub fn secret_env_names(vars: &[(String, String)]) -> Vec<&str> {
    let mut names: Vec<&str> = vars
        .iter()
        .filter(|(name, value)| !value.is_empty() && is_secret_name(name))
        .map(|(name, _)| name.as_str())
        .collect();
    names.dedup();
    names
}

/// `~/<file> line <n>: <NAME>` for every variable `wanted` accepts that a file sets to a
/// literal value. `files` are `(path relative to home, contents)`. Values are never returned.
pub fn literal_assignments(
    files: &[(&'static str, String)],
    wanted: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut found = Vec::new();
    for (rel, text) in files {
        for (index, line) in text.lines().enumerate() {
            for name in literal_names(line) {
                if wanted(name) {
                    found.push(format!("~/{rel} line {}: {name}", index + 1));
                }
            }
        }
    }
    found
}

/// Names of variables that `line` sets to a literal value. Values filled in at runtime
/// (`$(...)`, `${...}`, `$VAR`, backticks, fish `(...)`) do not count.
pub fn literal_names(line: &str) -> Vec<&str> {
    let line = line.trim();
    if line.starts_with('#') {
        return Vec::new();
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    match words.as_slice() {
        // fish: set [-gx …] NAME VALUE
        ["set", rest @ ..] => {
            let mut rest = rest.iter().skip_while(|w| w.starts_with('-'));
            if let (Some(name), Some(value)) = (rest.next(), rest.next()) {
                pairs.push((*name, *value));
            }
        }
        ["launchctl", "setenv", name, value, ..] => pairs.push((*name, *value)),
        // sh, bash, zsh: [export|typeset -x|declare -x …] NAME=VALUE …
        _ => pairs.extend(words.iter().filter_map(|w| w.split_once('='))),
    }
    pairs
        .into_iter()
        .filter(|(name, value)| is_variable_name(name) && is_literal(value))
        .map(|(name, _)| name)
        .collect()
}

fn is_variable_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_literal(value: &str) -> bool {
    let value = value.trim_start_matches(['"', '\'']);
    !value.is_empty() && !value.starts_with(['$', '`', '(']) && !matches!(value, "\"" | "'" | ";")
}
