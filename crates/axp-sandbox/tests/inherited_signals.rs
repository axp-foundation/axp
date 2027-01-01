//! A sandboxed child must start with default signal dispositions.
//!
//! A server started by `nohup`, or with `&` from a script, ignores some
//! signals, and an ignored signal stays ignored across `exec`. Each test makes
//! the child ignore one signal before the policy's hooks run, then runs
//! `sh -c 'kill -<signal> $$; echo survived'`. A control test without a policy
//! shows the disposition does leak when no hook runs.
#![cfg(unix)]
#![allow(unsafe_code)]

use std::os::unix::process::ExitStatusExt as _;

use axp_sandbox::SandboxPolicy;

const SIGNALS: [(&str, libc::c_int); 4] = [
    ("HUP", libc::SIGHUP),
    ("INT", libc::SIGINT),
    ("QUIT", libc::SIGQUIT),
    ("TERM", libc::SIGTERM),
];

/// Run `argv` with `signal` ignored, under `policy` when given.
async fn run_ignoring(
    signal: libc::c_int,
    argv: &[&str],
    policy: Option<&SandboxPolicy>,
) -> std::process::Output {
    let mut cmd = tokio::process::Command::new(argv[0]);
    cmd.args(&argv[1..]);
    cmd.stdin(std::process::Stdio::null());
    // SAFETY: `signal(2)` is async-signal-safe and the closure captures one
    // integer. `pre_exec` hooks run in order, so this one runs before the
    // policy's hooks.
    unsafe {
        cmd.pre_exec(move || {
            if libc::signal(signal, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if let Some(policy) = policy {
        policy.apply(&mut cmd).expect("apply policy");
    }
    cmd.output().await.expect("spawn the child")
}

async fn assert_signals_end_the_child(policy: &SandboxPolicy) {
    let mut survived = Vec::new();
    for (name, signal) in SIGNALS {
        let script = format!("ulimit -c 0; kill -{name} $$; echo survived");
        let out = run_ignoring(signal, &["sh", "-c", &script], Some(policy)).await;
        if out.status.signal() != Some(signal) {
            survived.push((name, out));
        }
    }
    assert!(
        survived.is_empty(),
        "signals that must end the child: {survived:?}"
    );
}

/// Control: without a policy the child ignores the signal, which proves the
/// setup reproduces the condition the other tests guard against.
#[tokio::test]
async fn unsandboxed_child_inherits_ignored_signals_control() {
    for (name, signal) in SIGNALS {
        let script = format!("kill -{name} $$; echo survived");
        let out = run_ignoring(signal, &["sh", "-c", &script], None).await;
        assert_eq!(out.status.code(), Some(0), "control: SIG{name}: {out:?}");
        assert_eq!(out.stdout, b"survived\n", "control: SIG{name}");
    }
}

#[tokio::test]
async fn dev_none_child_does_not_inherit_ignored_signals() {
    assert_signals_end_the_child(&SandboxPolicy::dev_none()).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn kernel_lsm_child_does_not_inherit_ignored_signals() {
    if !axp_sandbox::landlock_available() {
        eprintln!("skipping: Landlock unavailable");
        return;
    }
    let policy = SandboxPolicy::from_parts(
        axp_sandbox::EnforcementTier::KernelLsm,
        vec![],
        vec![],
        false,
        false,
    );
    assert_signals_end_the_child(&policy).await;
}

/// A child that ignores `SIGCHLD` cannot wait for its own children. No shell
/// runs here, because a shell may restore `SIGCHLD` on its own.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn child_does_not_inherit_ignored_sigchld() {
    let out = run_ignoring(
        libc::SIGCHLD,
        &["grep", "SigIgn", "/proc/self/status"],
        Some(&SandboxPolicy::dev_none()),
    )
    .await;
    let text = String::from_utf8_lossy(&out.stdout);
    let mask = text
        .split_whitespace()
        .nth(1)
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .unwrap_or_else(|| panic!("SigIgn line: {out:?}"));
    assert_eq!(mask & (1 << (libc::SIGCHLD - 1)), 0, "SigIgn {mask:x}");
}
