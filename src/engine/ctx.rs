//! The only code that touches the machine. Checks call these helpers; tests swap in a fake.

use crate::engine::check::{CommandLine, Problem};
use crate::engine::{sudo, tools};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// The sudo batch includes the time the user takes to type the password.
const SUDO_BATCH_TIMEOUT: Duration = Duration::from_secs(300);
const SH: &str = "/bin/sh";
const SUDO: &str = "/usr/bin/sudo";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Os {
    Macos,
    Linux,
    Windows,
    Other(String),
}

impl Os {
    pub fn current() -> Self {
        match std::env::consts::OS {
            "macos" => Os::Macos,
            "linux" => Os::Linux,
            "windows" => Os::Windows,
            other => Os::Other(other.to_string()),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Os::Macos => "macOS",
            Os::Linux => "Linux",
            Os::Windows => "Windows",
            Os::Other(s) => s,
        }
    }
}

/// Output of a finished command. Exit code is -1 when killed by a signal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    /// stdout and stderr together; some tools print results to stderr.
    pub fn text(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

/// Whether checks that need root may run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sudo {
    /// zaza itself runs as root: run directly.
    Root,
    /// The user authenticated at zaza's prompt and the checks' sudo commands ran in one
    /// sudo call; their output, keyed by command line (`/usr/bin/sudo -V`).
    Granted(BTreeMap<String, CmdOutput>),
    /// Not available; the reason becomes the skip message.
    Unavailable(String),
}

pub struct Ctx {
    home: PathBuf,
    dir: PathBuf,
    os: Os,
    arch: String,
    verbose: bool,
    sudo: Sudo,
    backend: Backend,
}

enum Backend {
    System,
    Fake(Fake),
}

impl Ctx {
    /// The real machine.
    pub fn system(dir: PathBuf, verbose: bool) -> Self {
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        let os = Os::current();
        // Apple calls it arm64; Rust calls it aarch64.
        let arch = match (&os, std::env::consts::ARCH) {
            (Os::Macos, "aarch64") => "arm64",
            (_, arch) => arch,
        };
        Self {
            home,
            dir,
            os,
            arch: arch.to_string(),
            verbose,
            sudo: Sudo::Unavailable("sudo was not requested".into()),
            backend: Backend::System,
        }
    }

    /// A fake machine for tests: only what the builder adds exists.
    pub fn fake(os: Os) -> Self {
        Self {
            home: PathBuf::from("/home/test"),
            dir: PathBuf::from("/home/test/project"),
            os,
            arch: "arm64".into(),
            verbose: false,
            sudo: Sudo::Unavailable("sudo was not requested".into()),
            backend: Backend::Fake(Fake::default()),
        }
    }

    pub fn home(&self) -> &Path {
        &self.home
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn os(&self) -> &Os {
        &self.os
    }
    pub fn arch(&self) -> &str {
        &self.arch
    }
    pub fn verbose(&self) -> bool {
        self.verbose
    }
    pub fn sudo(&self) -> &Sudo {
        &self.sudo
    }
    pub fn set_sudo(&mut self, sudo: Sudo) {
        self.sudo = sudo;
    }

    /// Logs to stderr with `-v` only.
    pub fn debug(&self, msg: impl AsRef<str>) {
        if self.verbose {
            eprintln!("DEBUG {}", msg.as_ref());
        }
    }

    pub fn env(&self, name: &str) -> Option<String> {
        match &self.backend {
            Backend::System => std::env::var(name).ok().filter(|v| !v.is_empty()),
            Backend::Fake(f) => f.env.get(name).cloned(),
        }
    }

    /// Every environment variable with a non-empty value, sorted by name. Checks must only
    /// report names, never values.
    pub fn env_vars(&self) -> Vec<(String, String)> {
        let mut vars: Vec<(String, String)> = match &self.backend {
            Backend::System => std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect(),
            Backend::Fake(f) => f.env.clone().into_iter().collect(),
        };
        vars.retain(|(_, v)| !v.is_empty());
        vars.sort();
        vars
    }

    // ---- commands -------------------------------------------------------------------

    /// Runs `program` (absolute path) with fixed `args`, no shell, `LANG=C`, default timeout.
    /// A missing program is a Skip with an install hint. Any exit code is returned.
    pub fn run(&self, program: &str, args: &[&str]) -> Result<CmdOutput, Problem> {
        self.run_with_timeout(program, args, DEFAULT_TIMEOUT)
    }

    pub fn run_with_timeout(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, Problem> {
        assert!(
            program.starts_with('/'),
            "commands must use absolute paths: {program}"
        );
        if !self.exists(Path::new(program)) {
            return Err(Problem::skip(tools::missing_hint(program)));
        }
        let start = Instant::now();
        let result = match &self.backend {
            Backend::System => run_system(program, args, timeout),
            Backend::Fake(f) => f.command(program, args),
        };
        self.debug(format!(
            "ran {} ({} ms)",
            command_line(program, args),
            start.elapsed().as_millis()
        ));
        result
    }

    /// Like `run`, but a non-zero exit code is an Error.
    pub fn run_ok(&self, program: &str, args: &[&str]) -> Result<CmdOutput, Problem> {
        let out = self.run(program, args)?;
        if out.code != 0 {
            return Err(unexpected(program, &out, "unexpected exit code"));
        }
        Ok(out)
    }

    /// Runs a command as root. As root, runs it directly; after the sudo prompt, returns the
    /// output recorded by the batch, so the command must be in the check's `sudo_commands`.
    /// Skip when sudo is unavailable. In the batch, stderr is merged into stdout.
    pub fn run_sudo(&self, program: &str, args: &[&str]) -> Result<CmdOutput, Problem> {
        match &self.sudo {
            Sudo::Root => self.run(program, args),
            Sudo::Granted(outputs) => {
                let line = command_line(program, args);
                outputs.get(&line).cloned().ok_or_else(|| {
                    Problem::error(format!(
                        "`{line}` is missing from the check's sudo_commands"
                    ))
                })
            }
            Sudo::Unavailable(reason) => Err(Problem::skip(format!("needs sudo: {reason}"))),
        }
    }

    /// Runs `commands` as root in one sudo call; sudo prompts on the terminal itself, so
    /// zaza never sees the password. Returns their outputs in order, or why it failed.
    pub fn sudo_batch(
        &self,
        prompt: &str,
        commands: &[CommandLine],
    ) -> Result<Vec<CmdOutput>, String> {
        let start = Instant::now();
        let result = match &self.backend {
            Backend::System => run_sudo_batch(prompt, commands),
            Backend::Fake(f) if f.sudo_prompt_succeeds => commands
                .iter()
                .map(|c| {
                    let (program, args) = c.split_first().ok_or("empty sudo command")?;
                    f.command(program, args).map_err(|e| e.to_string())
                })
                .collect(),
            Backend::Fake(_) => Err(sudo::AUTH_FAILED.into()),
        };
        self.debug(format!(
            "ran {} command(s) in one sudo call ({} ms)",
            commands.len(),
            start.elapsed().as_millis()
        ));
        result
    }

    /// Drops any cached sudo credentials (`sudo -k`).
    pub fn sudo_forget(&self) {
        if let Backend::System = self.backend {
            let _ = Command::new(SUDO)
                .arg("-k")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    /// `defaults read <domain> <key>`; `None` when the key or domain does not exist.
    pub fn defaults_read(&self, domain: &str, key: &str) -> Result<Option<String>, Problem> {
        let out = self.run("/usr/bin/defaults", &["read", domain, key])?;
        if out.code == 0 {
            return Ok(Some(out.stdout.trim().to_string()));
        }
        let text = out.text();
        // "Domain … not found" when the preference file itself is missing.
        if text.contains("does not exist")
            || text.contains("Could not find")
            || text.contains("not found")
        {
            return Ok(None);
        }
        Err(unexpected("/usr/bin/defaults", &out, "unexpected output"))
    }

    /// `defaults -currentHost read <domain> <key>`: per-machine (ByHost) preferences.
    pub fn defaults_read_host(&self, domain: &str, key: &str) -> Result<Option<String>, Problem> {
        let out = self.run("/usr/bin/defaults", &["-currentHost", "read", domain, key])?;
        if out.code == 0 {
            return Ok(Some(out.stdout.trim().to_string()));
        }
        let text = out.text();
        if text.contains("does not exist")
            || text.contains("Could not find")
            || text.contains("not found")
        {
            return Ok(None);
        }
        Err(unexpected("/usr/bin/defaults", &out, "unexpected output"))
    }

    // ---- files ----------------------------------------------------------------------

    pub fn exists(&self, path: &Path) -> bool {
        match &self.backend {
            Backend::System => path.exists(),
            Backend::Fake(f) => {
                f.programs.iter().any(|p| p == path)
                    || f.entries.contains_key(path)
                    || f.links.contains_key(path)
            }
        }
    }

    /// Reads a text file; `None` when it does not exist. No permission is a Skip.
    pub fn read_file(&self, path: &Path) -> Result<Option<String>, Problem> {
        match &self.backend {
            Backend::System => match std::fs::read_to_string(path) {
                Ok(s) => Ok(Some(s)),
                Err(e) => io_problem(path, e),
            },
            Backend::Fake(f) => Ok(match f.entries.get(path) {
                Some(Entry::File { contents, .. }) => Some(contents.clone()),
                _ => None,
            }),
        }
    }

    /// Unix permission bits (e.g. `0o700`); `None` when the path does not exist.
    pub fn mode(&self, path: &Path) -> Result<Option<u32>, Problem> {
        match &self.backend {
            Backend::System => system_mode(path),
            Backend::Fake(f) => Ok(f.entries.get(path).map(Entry::mode)),
        }
    }

    /// Regular files directly inside `dir`, sorted; empty when `dir` does not exist.
    pub fn list_files(&self, dir: &Path) -> Result<Vec<PathBuf>, Problem> {
        match &self.backend {
            Backend::System => {
                let entries = match std::fs::read_dir(dir) {
                    Ok(e) => e,
                    Err(e) => return io_problem::<()>(dir, e).map(|_| Vec::new()),
                };
                let mut files: Vec<PathBuf> = entries
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                    .map(|e| e.path())
                    .collect();
                files.sort();
                Ok(files)
            }
            Backend::Fake(f) => Ok(f
                .entries
                .iter()
                .filter(|(p, e)| p.parent() == Some(dir) && matches!(e, Entry::File { .. }))
                .map(|(p, _)| p.clone())
                .collect()),
        }
    }

    /// Directories directly inside `dir` (symlinks not followed), sorted; empty when `dir`
    /// does not exist.
    pub fn list_dirs(&self, dir: &Path) -> Result<Vec<PathBuf>, Problem> {
        let mut dirs: Vec<PathBuf> = match &self.backend {
            Backend::System => {
                let entries = match std::fs::read_dir(dir) {
                    Ok(e) => e,
                    Err(e) => return io_problem::<()>(dir, e).map(|_| Vec::new()),
                };
                entries
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                    .map(|e| e.path())
                    .collect()
            }
            Backend::Fake(f) => f
                .entries
                .iter()
                .filter(|(p, e)| p.parent() == Some(dir) && matches!(e, Entry::Dir { .. }))
                .map(|(p, _)| p.clone())
                .collect(),
        };
        dirs.sort();
        Ok(dirs)
    }

    /// The first `max` bytes of a file; `None` when it does not exist. For files that may
    /// hold secrets (SSH keys): only the start is read, so the secret part never is.
    pub fn read_head(&self, path: &Path, max: usize) -> Result<Option<Vec<u8>>, Problem> {
        match &self.backend {
            Backend::System => {
                let file = match std::fs::File::open(path) {
                    Ok(f) => f,
                    Err(e) => return io_problem(path, e),
                };
                let mut buf = Vec::with_capacity(max);
                match file.take(max as u64).read_to_end(&mut buf) {
                    Ok(_) => Ok(Some(buf)),
                    Err(e) => io_problem(path, e),
                }
            }
            Backend::Fake(f) => Ok(match f.entries.get(path) {
                Some(Entry::File { contents, .. }) => {
                    Some(contents.as_bytes().iter().take(max).copied().collect())
                }
                _ => None,
            }),
        }
    }

    /// Last modification time; `None` when the path does not exist.
    pub fn modified(&self, path: &Path) -> Result<Option<SystemTime>, Problem> {
        match &self.backend {
            Backend::System => match std::fs::metadata(path).and_then(|m| m.modified()) {
                Ok(t) => Ok(Some(t)),
                Err(e) => io_problem(path, e),
            },
            Backend::Fake(f) => Ok(f.modified.get(path).copied()),
        }
    }

    /// The current time (fixed on a fake machine).
    pub fn now(&self) -> SystemTime {
        match &self.backend {
            Backend::System => SystemTime::now(),
            Backend::Fake(f) => f.now,
        }
    }

    /// `path` with every symlink resolved; `None` when it does not exist.
    pub fn real_path(&self, path: &Path) -> Option<PathBuf> {
        match &self.backend {
            Backend::System => std::fs::canonicalize(path).ok(),
            Backend::Fake(f) => {
                let mut current = path.to_path_buf();
                // A bounded walk, so a symlink loop in a test cannot hang.
                for _ in 0..16 {
                    match f.links.get(&current) {
                        Some(target) => current = target.clone(),
                        None => break,
                    }
                }
                self.exists(&current).then_some(current)
            }
        }
    }

    /// Every `name` found in the directories of `$PATH`, then in `extra_dirs`, without
    /// duplicates, in that order.
    pub fn find_program(&self, name: &str, extra_dirs: &[PathBuf]) -> Vec<PathBuf> {
        let path_var = self.env("PATH").unwrap_or_default();
        let mut found: Vec<PathBuf> = Vec::new();
        let dirs = path_var
            .split(':')
            .filter(|d| d.starts_with('/'))
            .map(PathBuf::from)
            .chain(extra_dirs.iter().cloned());
        for dir in dirs {
            let candidate = dir.join(name);
            if !found.contains(&candidate) && self.exists(&candidate) {
                found.push(candidate);
            }
        }
        found
    }

    /// `path` for display: the home directory shown as `~`, so reports carry no user name.
    pub fn tilde(&self, path: &Path) -> String {
        match path.strip_prefix(&self.home) {
            Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        }
    }

    // ---- fake builder (tests) -------------------------------------------------------

    #[expect(
        clippy::panic,
        reason = "calling a test builder on the real machine is a bug in the test"
    )]
    fn fake_mut(&mut self) -> &mut Fake {
        match &mut self.backend {
            Backend::Fake(f) => f,
            Backend::System => panic!("builder methods are only for Ctx::fake()"),
        }
    }

    /// Registers a command result. `cmd` is the full command line, e.g. `/usr/bin/fdesetup status`.
    pub fn with_command(mut self, cmd: &str, code: i32, stdout: &str, stderr: &str) -> Self {
        let program = cmd.split(' ').next().unwrap_or(cmd);
        let fake = self.fake_mut();
        fake.programs.push(PathBuf::from(program));
        fake.commands.insert(
            cmd.to_string(),
            CmdOutput {
                code,
                stdout: stdout.into(),
                stderr: stderr.into(),
            },
        );
        self
    }

    /// Makes a program exist without registering any command line for it.
    pub fn with_program(mut self, program: &str) -> Self {
        self.fake_mut().programs.push(PathBuf::from(program));
        self
    }

    pub fn with_file(self, path: &str, contents: &str) -> Self {
        self.with_file_mode(path, contents, 0o644)
    }

    pub fn with_file_mode(mut self, path: &str, contents: &str, mode: u32) -> Self {
        self.fake_mut().entries.insert(
            PathBuf::from(path),
            Entry::File {
                contents: contents.into(),
                mode,
            },
        );
        self
    }

    pub fn with_dir(mut self, path: &str, mode: u32) -> Self {
        self.fake_mut()
            .entries
            .insert(PathBuf::from(path), Entry::Dir { mode });
        self
    }

    pub fn with_env(mut self, name: &str, value: &str) -> Self {
        self.fake_mut().env.insert(name.into(), value.into());
        self
    }

    /// Sets a file's modification time (the file must be added separately).
    pub fn with_modified(mut self, path: &str, time: SystemTime) -> Self {
        self.fake_mut().modified.insert(PathBuf::from(path), time);
        self
    }

    /// Sets the fake machine's clock.
    pub fn with_now(mut self, time: SystemTime) -> Self {
        self.fake_mut().now = time;
        self
    }

    /// Adds a symlink `link` pointing to the absolute path `target`.
    pub fn with_symlink(mut self, link: &str, target: &str) -> Self {
        self.fake_mut()
            .links
            .insert(PathBuf::from(link), PathBuf::from(target));
        self
    }

    pub fn with_sudo(mut self, sudo: Sudo) -> Self {
        self.sudo = sudo;
        self
    }

    pub fn with_sudo_prompt(mut self, succeeds: bool) -> Self {
        self.fake_mut().sudo_prompt_succeeds = succeeds;
        self
    }
}

/// Builds the Error for output a check did not expect. The output excerpt is shown with `-v`.
pub fn unexpected(program: &str, out: &CmdOutput, what: &str) -> Problem {
    let name = program.rsplit('/').next().unwrap_or(program);
    let excerpt: String = out.text().lines().take(3).collect::<Vec<_>>().join(" | ");
    Problem::Error {
        message: format!("{what} from {name} (exit {})", out.code),
        detail: Some(format!("output: {excerpt}")),
    }
}

fn command_line(program: &str, args: &[&str]) -> String {
    std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

fn io_problem<T>(path: &Path, e: std::io::Error) -> Result<Option<T>, Problem> {
    match e.kind() {
        std::io::ErrorKind::NotFound => Ok(None),
        std::io::ErrorKind::PermissionDenied => Err(Problem::skip(format!(
            "no permission to read {} (grant your terminal Full Disk Access in System Settings → Privacy & Security)",
            path.display()
        ))),
        _ => Err(Problem::error(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

#[cfg(unix)]
fn system_mode(path: &Path) -> Result<Option<u32>, Problem> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(m) => Ok(Some(m.permissions().mode() & 0o7777)),
        Err(e) => io_problem(path, e),
    }
}

#[cfg(not(unix))]
fn system_mode(_path: &Path) -> Result<Option<u32>, Problem> {
    Err(Problem::skip(
        "file permissions are only checked on macOS and Linux",
    ))
}

fn run_system(program: &str, args: &[&str], timeout: Duration) -> Result<CmdOutput, Problem> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // XDG_CONFIG_HOME: git and other tools look for user config there.
    for keep in ["HOME", "USER", "LOGNAME", "TMPDIR", "XDG_CONFIG_HOME"] {
        if let Some(v) = std::env::var_os(keep) {
            cmd.env(keep, v);
        }
    }
    let name = program.rsplit('/').next().unwrap_or(program);
    run_child(cmd, name, timeout)
}

/// Runs `commands` as root in one `sudo /bin/sh -c <script>`: the only place zaza uses a
/// shell. The script is built from the checks' constant command lines (`sudo::batch_script`).
/// The terminal stays attached to stdin and stderr so sudo can prompt and report errors.
fn run_sudo_batch(prompt: &str, commands: &[CommandLine]) -> Result<Vec<CmdOutput>, String> {
    let marker = sudo::new_marker();
    let mut cmd = Command::new(SUDO);
    cmd.args(["-p", prompt, "--", SH, "-c"])
        .arg(sudo::batch_script(&marker, commands))
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    for keep in ["HOME", "USER", "LOGNAME", "TERM"] {
        if let Some(v) = std::env::var_os(keep) {
            cmd.env(keep, v);
        }
    }
    let out = run_child(cmd, "sudo", SUDO_BATCH_TIMEOUT).map_err(|e| e.to_string())?;
    match sudo::parse_batch(&marker, commands.len(), &out.stdout) {
        Some(outputs) => Ok(outputs),
        None if out.code != 0 => Err(sudo::AUTH_FAILED.into()),
        None => Err("unexpected output from the sudo call".into()),
    }
}

/// Waits for `cmd` with a timeout, collecting the piped streams (an inherited stream reads
/// as empty).
fn run_child(mut cmd: Command, name: &str, timeout: Duration) -> Result<CmdOutput, Problem> {
    let mut child = cmd
        .spawn()
        .map_err(|e| Problem::error(format!("cannot run {name}: {e}")))?;

    // Read both pipes on threads so a chatty command cannot block on a full pipe.
    let read_all = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        })
    };
    let out_reader = read_all(child.stdout.take().map(|p| Box::new(p) as _));
    let err_reader = read_all(child.stderr.take().map(|p| Box::new(p) as _));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Problem::error(format!(
                    "{name} timed out after {} s",
                    timeout.as_secs()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(Problem::error(format!("waiting for {name}: {e}"))),
        }
    };
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(CmdOutput {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

// ---- fake machine -------------------------------------------------------------------

struct Fake {
    programs: Vec<PathBuf>,
    commands: BTreeMap<String, CmdOutput>,
    entries: BTreeMap<PathBuf, Entry>,
    links: BTreeMap<PathBuf, PathBuf>,
    modified: BTreeMap<PathBuf, SystemTime>,
    env: BTreeMap<String, String>,
    now: SystemTime,
    sudo_prompt_succeeds: bool,
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            programs: Vec::new(),
            commands: BTreeMap::new(),
            entries: BTreeMap::new(),
            links: BTreeMap::new(),
            modified: BTreeMap::new(),
            env: BTreeMap::new(),
            // 2026-12-01 00:00 UTC: a fixed clock keeps age-based checks deterministic.
            now: SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_083_200),
            sudo_prompt_succeeds: false,
        }
    }
}

impl Fake {
    fn command(&self, program: &str, args: &[&str]) -> Result<CmdOutput, Problem> {
        let line = command_line(program, args);
        self.commands
            .get(&line)
            .cloned()
            .ok_or_else(|| Problem::error(format!("fake: no recorded output for `{line}`")))
    }
}

enum Entry {
    File { contents: String, mode: u32 },
    Dir { mode: u32 },
}

impl Entry {
    fn mode(&self) -> u32 {
        match self {
            Entry::File { mode, .. } | Entry::Dir { mode } => *mode,
        }
    }
}
