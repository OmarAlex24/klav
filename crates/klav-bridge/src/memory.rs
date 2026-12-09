//! Hardening of the bridge's process before it reads its key (as
//! `klav-proxy`, ADR 0044 §3.1): core dumps off on every Unix (`RLIMIT_CORE`
//! to `(0, 0)`), and on Linux the process marked not dumpable
//! (`prctl(PR_SET_DUMPABLE, 0)`), so neither a crash nor a same-UID
//! debugger reads the key out of its memory. Unlike the proxy, the bridge
//! holds no vault secret and does not lock its memory out of swap.

use nix::sys::resource::{Resource, getrlimit, setrlimit};

/// Turns core dumps off and, on Linux, makes the process not dumpable. A
/// failure is fatal to `serve`.
pub fn harden() -> Result<(), String> {
    setrlimit(Resource::RLIMIT_CORE, 0, 0)
        .map_err(|e| format!("cannot turn core dumps off (setrlimit(RLIMIT_CORE, 0, 0)): {e}"))?;
    match getrlimit(Resource::RLIMIT_CORE) {
        Ok((0, 0)) => {}
        Ok((soft, hard)) => {
            return Err(format!(
                "core dumps are still allowed after setrlimit: soft {soft}, hard {hard}"
            ));
        }
        Err(e) => return Err(format!("cannot read RLIMIT_CORE back: {e}")),
    }
    #[cfg(target_os = "linux")]
    {
        nix::sys::prctl::set_dumpable(false)
            .map_err(|e| format!("cannot mark the process not dumpable (prctl): {e}"))?;
        if nix::sys::prctl::get_dumpable().map_err(|e| format!("prctl: {e}"))? {
            return Err("the process is still dumpable after prctl(PR_SET_DUMPABLE, 0)".into());
        }
    }
    Ok(())
}
