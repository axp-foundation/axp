//! Default signal dispositions for spawned children.
//!
//! An ignored signal stays ignored across `exec`. A server started by `nohup`
//! ignores `SIGHUP`, and one started with `&` from a script ignores `SIGINT`
//! and `SIGQUIT`. A child that inherits this never reacts to those signals,
//! and a shell cannot even trap them.
//!
//! # Safety
//! The hook runs post-fork, pre-exec. It calls only `signal(2)`, which is
//! async-signal-safe. It allocates nothing and holds no locks.

/// Signals a child starts with at their default. `std` already resets
/// `SIGPIPE`.
const RESET_SIGNALS: [libc::c_int; 5] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGCHLD,
];

/// Install a `pre_exec` hook on `cmd` that restores the default disposition of
/// [`RESET_SIGNALS`].
pub(crate) fn install_default_signals_hook(cmd: &mut tokio::process::Command) {
    let hook = || -> std::io::Result<()> {
        for signal in RESET_SIGNALS {
            // SAFETY: `signal(2)` takes plain integers here and changes only
            // the forked child's dispositions.
            if unsafe { libc::signal(signal, libc::SIG_DFL) } == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    };
    // SAFETY: see the module docs. The closure captures nothing.
    unsafe {
        cmd.pre_exec(hook);
    }
}
