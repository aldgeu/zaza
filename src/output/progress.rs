//! A "running checks..." line on stderr while the scan runs.

use std::io::Write;
use std::sync::mpsc;
use std::time::Duration;

const TICK: Duration = Duration::from_millis(400);

/// Runs `work`; meanwhile, when `enabled` (stderr is a terminal), shows `label` with
/// growing dots on stderr, and clears that line when `work` returns.
pub fn while_running<T>(enabled: bool, label: &str, work: impl FnOnce() -> T) -> T {
    if !enabled {
        return work();
    }
    let (done, wait) = mpsc::channel::<()>();
    let label = label.to_string();
    let ticker = std::thread::spawn(move || {
        let mut err = std::io::stderr();
        for dots in (0..4).cycle() {
            let _ = write!(err, "\r\x1b[2K{label}{:.<dots$}", "");
            let _ = err.flush();
            if !matches!(
                wait.recv_timeout(TICK),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                break;
            }
        }
        let _ = write!(err, "\r\x1b[2K");
        let _ = err.flush();
    });
    let result = work();
    let _ = done.send(());
    let _ = ticker.join();
    result
}
