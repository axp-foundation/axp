//! CLI client subcommands (`connect`, `index`, `describe`, `run`, `artifact`, `disconnect`).
//!
//! Persists the active session profile atomically with `0700`/`0600` permissions (never storing
//! long-lived `bootstrap_token`s on disk) and runs on a single-threaded Tokio runtime.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use axp_client::Client;
use axp_proto::{
    ApprovalDecision, Capability, DescribeRequest, EnforcementTier, GrantReport, IndexRequest,
    JobId, JobPayload, JobRespondRequest, JobStartRequest, NegotiatedProfile, ResourceRef,
    SessionCloseRequest, SessionId, SessionLifecycle, SessionOpenRequest,
};
use serde::{Deserialize, Serialize};

#[cfg(test)]
use crate::client_error::JobExited;
pub use crate::client_error::{
    CliUsageError, is_cli_usage_error, is_silent_exit_error, run_exit_code,
};
use crate::client_error::{SessionExpiredError, resolve_timeout, with_timeout};
use crate::client_job_cmd::stream_and_render_job;

static PROFILE_TMP_NONCE: AtomicU64 = AtomicU64::new(0);

/// Validates a named CLI profile (`--profile` / `AXP_PROFILE`).
pub fn validate_profile_name(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("profile name must not be empty".to_owned());
    }
    if raw.len() > 64 {
        return Err("profile name must be at most 64 characters".to_owned());
    }
    if raw.starts_with('.') || raw.starts_with('-') {
        return Err("profile name must not start with '.' or '-'".to_owned());
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err("profile name must not contain path separators".to_owned());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(
            "profile name may only contain ASCII letters, digits, '.', '_', and '-'".to_owned(),
        );
    }
    let stem = raw.split('.').next().unwrap_or(raw).to_ascii_uppercase();
    let is_windows_reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_windows_reserved {
        return Err(format!(
            "profile name '{raw}' is a reserved Windows device name"
        ));
    }
    Ok(raw.to_owned())
}

fn resolve_profile_name_with_env(
    arg: Option<&str>,
    env_val: Result<String, std::env::VarError>,
) -> Result<Option<String>, CliUsageError> {
    if let Some(name) = arg {
        return Ok(Some(name.to_owned()));
    }
    match env_val {
        Ok(val) if val.is_empty() => Ok(None),
        Ok(val) => validate_profile_name(&val)
            .map(Some)
            .map_err(|msg| CliUsageError(format!("invalid AXP_PROFILE: {msg}"))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(CliUsageError(
            "invalid AXP_PROFILE: value must be valid UTF-8".to_owned(),
        )),
    }
}

pub(crate) fn resolve_profile_name(arg: Option<&str>) -> Result<Option<String>, CliUsageError> {
    resolve_profile_name_with_env(arg, std::env::var("AXP_PROFILE"))
}

/// Shared `--profile` argument flattened into client subcommands.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct ProfileArg {
    /// Named CLI session profile (also read from AXP_PROFILE; isolates saved session state).
    #[arg(long = "profile", value_name = "NAME", value_parser = validate_profile_name)]
    pub profile: Option<String>,
}

/// Shared agent-friendly execution flags flattened into client subcommands.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct ClientOpts {
    /// Disable automatic local session reopen/retry on `UNAUTHORIZED`.
    #[arg(long = "strict-session")]
    pub strict_session: bool,

    /// Optional request or stream timeout in seconds.
    #[arg(long = "timeout", value_name = "SECS")]
    pub timeout_secs: Option<u64>,
}

/// Arguments for `axp connect`.
#[derive(Debug, clap::Args)]
#[command(after_help = "\
Environment:
  AXP_CLI_STATE_DIR  Override the directory storing saved CLI session profiles.
  AXP_PROFILE        Default named profile when --profile is omitted.
                     Default profile path: <state-dir>/profile.json
                     Named profile path:   <state-dir>/profiles/<name>.json
")]
pub struct ConnectArgs {
    /// Remote or loopback AXP endpoint URL (e.g. `https://example.com/axp` or `unix:///path/to/axp.sock`).
    #[arg(value_name = "URL", conflicts_with = "local")]
    #[cfg_attr(unix, arg(conflicts_with = "socket"))]
    pub url: Option<String>,

    /// Discover and connect to a running local AXP app from the run directory.
    #[arg(long = "local", value_name = "APP", conflicts_with = "url")]
    #[cfg_attr(unix, arg(conflicts_with = "socket"))]
    pub local: Option<String>,

    /// Connect to an AXP server listening on a Unix domain socket.
    #[cfg(unix)]
    #[arg(
        long = "socket",
        value_name = "PATH",
        conflicts_with_all = ["url", "local"]
    )]
    pub socket: Option<PathBuf>,

    /// Path to a file containing the bootstrap bearer token (avoids leaking secrets in argv).
    #[arg(
        long = "token-file",
        value_name = "PATH",
        conflicts_with = "token_stdin"
    )]
    pub token_file: Option<PathBuf>,

    /// Read the bootstrap bearer token from stdin.
    #[arg(long = "token-stdin", conflicts_with = "token_file")]
    pub token_stdin: bool,

    /// Optional workspace path to request in `session.open` (omit to use server default).
    #[arg(long = "workspace", value_name = "PATH")]
    pub workspace: Option<String>,

    /// Optional sandbox tier to request (`kernel-lsm`, `container`, `process-token`, `dev-none`).
    #[arg(long = "sandbox-tier", value_name = "TIER")]
    pub sandbox_tier: Option<String>,

    /// Capability grant to request in `session.open` (repeatable; omit to use server defaults).
    #[arg(long = "capability", value_name = "CAP")]
    pub capabilities: Vec<String>,

    /// Explicit opt-in to allow cleartext `http://` for non-loopback hosts.
    #[arg(long = "allow-insecure-http")]
    pub allow_insecure_http: bool,

    /// Emit JSON output.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,
}

/// Arguments for `axp index`.
#[derive(Debug, clap::Args)]
pub struct IndexArgs {
    /// Optional provider namespace filter.
    #[arg(long)]
    pub namespace: Option<String>,

    /// Optional case-insensitive substring query.
    #[arg(long)]
    pub query: Option<String>,

    /// Maximum entries to return.
    #[arg(long)]
    pub limit: Option<usize>,

    /// Pagination cursor from a previous `axp index` call.
    #[arg(long)]
    pub cursor: Option<String>,

    /// Emit raw JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp describe`.
#[derive(Debug, clap::Args)]
pub struct DescribeArgs {
    /// Capability name to inspect.
    pub name: String,

    /// Emit raw JSON output.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp run`.
#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// Capability name to execute.
    pub capability: String,

    /// JSON object of capability parameters (default `{}`).
    #[arg(long = "params", default_value = "{}")]
    pub params: String,

    /// Initial inline wait window in milliseconds (default 10000; streams SSE if still running).
    #[arg(long = "wait-ms", default_value_t = 10_000)]
    pub wait_ms: u64,

    /// Validate parameters and emit planned effects without executing work.
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Optimistic-concurrency revision expected on the session before execution.
    #[arg(long = "expected-revision", value_name = "REV")]
    pub expected_revision: Option<String>,

    /// Client-supplied idempotency key scoped to the session.
    #[arg(long = "idempotency-key", value_name = "KEY")]
    pub idempotency_key: Option<String>,

    /// Return `job_id` and immediate `job.start` fields without opening the SSE stream.
    #[arg(long = "detach")]
    pub detach: bool,

    /// Stream each structured job event frame as one JSON object per line.
    #[arg(long = "jsonl")]
    pub jsonl: bool,

    /// Include raw `undo_token` values in output (redacted by default).
    #[arg(long = "expose-undo-token")]
    pub expose_undo_token: bool,

    /// Stay attached while awaiting approval until the job finishes.
    #[arg(long = "wait-approval")]
    pub wait_approval: bool,

    /// Never block waiting for human approval; exit with code 75 immediately on `awaiting_approval`.
    #[arg(long = "non-interactive")]
    pub non_interactive: bool,

    /// Emit raw JSON output.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp respond`.
#[derive(Debug, clap::Args)]
pub struct RespondArgs {
    /// Job identifier currently awaiting approval.
    pub job_id: String,

    /// Approval prompt identifier to resolve.
    pub approval_id: String,

    /// Approve the pending action.
    #[arg(
        long = "approve",
        conflicts_with = "reject",
        required_unless_present = "reject"
    )]
    pub approve: bool,

    /// Reject the pending action.
    #[arg(
        long = "reject",
        conflicts_with = "approve",
        required_unless_present = "approve"
    )]
    pub reject: bool,

    /// Optional JSON value matching the prompt's `input_schema`.
    #[arg(long = "input", value_name = "JSON")]
    pub input: Option<String>,

    /// Stay attached if the job triggers a subsequent approval prompt.
    #[arg(long = "wait-approval")]
    pub wait_approval: bool,

    /// Never block waiting for human approval; exit with code 75 immediately on `awaiting_approval`.
    #[arg(long = "non-interactive")]
    pub non_interactive: bool,

    /// Include raw `undo_token` values in output (redacted by default).
    #[arg(long = "expose-undo-token")]
    pub expose_undo_token: bool,

    /// Emit raw JSON output.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Subcommands under `axp artifact`.
#[derive(Debug, clap::Subcommand)]
pub enum ArtifactCommand {
    /// Stream an artifact by SHA-256 ID with end-to-end digest verification.
    Get(ArtifactGetArgs),
    /// Upload a local file as a content-addressed artifact.
    Put(ArtifactPutArgs),
}

/// Arguments for `axp artifact get`.
#[derive(Debug, clap::Args)]
pub struct ArtifactGetArgs {
    /// Content-addressed 64-character lowercase SHA-256 hex artifact ID.
    pub id: String,

    /// Output file path (writes atomically; refuses directories and symlinks).
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Optional HTTP `Range` header (e.g. `bytes=0-15`); skips whole-file SHA-256 verification.
    #[arg(long = "range", value_name = "RANGE")]
    pub range: Option<String>,

    /// Allow overwriting an existing `-o` file or writing binary bytes to a TTY stdout.
    #[arg(long = "force")]
    pub force: bool,

    /// Emit machine-readable JSON (when `-o` is used).
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp artifact put`.
#[derive(Debug, clap::Args)]
pub struct ArtifactPutArgs {
    /// Local file path to upload as an artifact.
    pub path: PathBuf,

    /// Media / MIME type stored with the artifact (default `application/octet-stream`).
    #[arg(
        long = "media-type",
        value_name = "MIME",
        default_value = "application/octet-stream"
    )]
    pub media_type: String,

    /// Optional suggested filename (`x-axp-filename`).
    #[arg(long = "filename", value_name = "NAME")]
    pub filename: Option<String>,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp disconnect`.
#[derive(Debug, clap::Args)]
pub struct DisconnectArgs {
    /// Suppress output.
    #[arg(long = "quiet")]
    pub quiet: bool,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedProfile {
    pub(crate) url: String,
    pub(crate) session_id: String,
    pub(crate) cap_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) local_app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sandbox_tier: Option<EnforcementTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) capabilities: Option<Vec<Capability>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) granted_tier: Option<EnforcementTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) host_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) resources: Option<Vec<ResourceRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) profiles: Option<BTreeMap<String, NegotiatedProfile>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) grants: Option<Vec<GrantReport>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) lifecycle: Option<SessionLifecycle>,
}

impl std::fmt::Debug for SavedProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedProfile")
            .field("url", &self.url)
            .field("session_id", &self.session_id)
            .field("cap_token", &"[REDACTED]")
            .field("protocol_version", &self.protocol_version)
            .field("local_app", &self.local_app)
            .field("workspace", &self.workspace)
            .field("sandbox_tier", &self.sandbox_tier)
            .field("capabilities", &self.capabilities)
            .field("granted_tier", &self.granted_tier)
            .field("host_id", &self.host_id)
            .field("resources", &self.resources)
            .field("profiles", &self.profiles)
            .field("grants", &self.grants)
            .field("lifecycle", &self.lifecycle)
            .finish()
    }
}

pub(crate) fn parse_enforcement_tier(raw: &str) -> Result<EnforcementTier, String> {
    match raw.trim() {
        "kernel-lsm" => Ok(EnforcementTier::KernelLsm),
        "container" => Ok(EnforcementTier::Container),
        "process-token" => Ok(EnforcementTier::ProcessToken),
        "dev-none" => Ok(EnforcementTier::DevNone),
        other => Err(format!(
            "unknown sandbox tier `{other}` (expected kernel-lsm, container, process-token, or dev-none)"
        )),
    }
}

fn state_base_dir() -> io::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("AXP_CLI_STATE_DIR")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }

    #[cfg(unix)]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join("axp"));
        }
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "neither AXP_CLI_STATE_DIR, XDG_STATE_HOME, nor HOME is set",
                )
            })?;
        #[cfg(target_os = "macos")]
        {
            Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("axp"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(PathBuf::from(home).join(".local").join("state").join("axp"))
        }
    }

    #[cfg(windows)]
    {
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "neither AXP_CLI_STATE_DIR nor LOCALAPPDATA is set",
                )
            })?;
        Ok(PathBuf::from(local_app_data).join("axp"))
    }
}

fn profile_path_in_base(base: &Path, profile: Option<&str>) -> PathBuf {
    match profile {
        None => base.join("profile.json"),
        Some(name) => base.join("profiles").join(format!("{name}.json")),
    }
}

pub(crate) fn profile_path(profile: Option<&str>) -> io::Result<PathBuf> {
    let base = state_base_dir()?;
    Ok(profile_path_in_base(&base, profile))
}

fn ensure_private_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing to use symlinked directory {}", path.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("path is not a directory: {}", path.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(path)?;
            }
        }
        Err(err) => return Err(err),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically write a user-specified output file without altering parent directory permissions.
///
/// Refuses symlinks and directories at `target`.
pub(crate) fn atomic_write_user_file(target: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to write through symlink {}", target.display()),
            ));
        }
        if meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("output path {} is a directory", target.display()),
            ));
        }
    }
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;
    Ok(())
}

fn atomic_write_private(target: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to write through symlink {}", target.display()),
        ));
    }
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "profile path has no parent"))?;
    ensure_private_dir(parent)?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;
    let nonce = PROFILE_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{nonce}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

pub(crate) fn save_profile(
    profile: &SavedProfile,
    profile_name: Option<&str>,
) -> io::Result<PathBuf> {
    let base = state_base_dir()?;
    ensure_private_dir(&base)?;
    let path = match profile_name {
        None => base.join("profile.json"),
        Some(name) => {
            let profiles_dir = base.join("profiles");
            ensure_private_dir(&profiles_dir)?;
            profiles_dir.join(format!("{name}.json"))
        }
    };
    let bytes = serde_json::to_vec_pretty(profile)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    atomic_write_private(&path, &bytes)?;
    Ok(path)
}

pub(crate) fn load_profile(
    profile_name: Option<&str>,
) -> Result<SavedProfile, Box<dyn std::error::Error>> {
    let path = profile_path(profile_name)?;
    let raw = fs::read(&path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            let msg = match profile_name {
                Some(name) => format!(
                    "no active AXP connection for profile '{name}'; run `axp connect --profile {name}` first"
                ),
                None => "no active AXP connection; run `axp connect`, `axp connect --socket <path>`, `axp connect <url>`, or `axp connect --local <app>` first".to_owned(),
            };
            io::Error::new(io::ErrorKind::NotFound, msg)
        } else {
            e
        }
    })?;
    Ok(serde_json::from_slice(&raw)?)
}

pub(crate) fn check_transport_security(url: &str, allow_insecure_http: bool) -> Result<(), String> {
    if url.starts_with("unix://") {
        #[cfg(unix)]
        {
            return Ok(());
        }
        #[cfg(not(unix))]
        {
            return Err("unix:// URLs are only supported on Unix platforms".to_owned());
        }
    }
    let rest = if let Some(r) = url.strip_prefix("https://") {
        let _ = r;
        return Ok(());
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        return Err("URL must use https://, http://, or unix://".to_owned());
    };
    if allow_insecure_http {
        return Ok(());
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        after_open.split_once(']').map_or("", |(ipv6, _)| ipv6)
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(
            "refusing cleartext http:// for non-loopback host (use https:// or pass --allow-insecure-http)"
                .to_owned(),
        );
    }
    Ok(())
}

fn resolve_connect_token(args: &ConnectArgs) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(path) = &args.token_file {
        let raw = fs::read_to_string(path)?;
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() {
            return Err("--token-file is empty".into());
        }
        return Ok(Some(trimmed));
    }
    if args.token_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let trimmed = buf.trim().to_owned();
        if trimmed.is_empty() {
            return Err("stdin token is empty".into());
        }
        return Ok(Some(trimmed));
    }
    for env_key in ["AXP_TOKEN", "AXP_BOOTSTRAP_TOKEN"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed));
            }
        }
    }
    Ok(None)
}

/// Execute `axp connect`.
pub async fn connect(args: ConnectArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let tier = args
        .sandbox_tier
        .as_deref()
        .map(parse_enforcement_tier)
        .transpose()?;
    let caps = if args.capabilities.is_empty() {
        None
    } else {
        Some(args.capabilities.iter().cloned().map(Capability).collect())
    };

    let (client, url, bootstrap_token, local_app) = if let Some(app) = &args.local {
        let conn = Client::connect_local(app)?;
        (
            conn.client,
            conn.manifest.url.clone(),
            conn.manifest.bootstrap_token,
            Some(app.clone()),
        )
    } else {
        #[cfg(unix)]
        let resolved_socket: Option<PathBuf> = if let Some(sock) = &args.socket {
            Some(sock.clone())
        } else if args.url.is_none() {
            Some(axp_client::default_local_run_dir()?.join("axp.sock"))
        } else {
            None
        };

        #[cfg(unix)]
        if let Some(sock) = resolved_socket {
            let sock_str = sock
                .to_str()
                .ok_or("Unix socket path must be valid UTF-8")?;
            let token = resolve_connect_token(&args)?;
            (
                Client::new_unix(&sock)?,
                format!("unix://{sock_str}"),
                token,
                None,
            )
        } else if let Some(url) = &args.url {
            check_transport_security(url, args.allow_insecure_http)?;
            let token = resolve_connect_token(&args)?;
            (Client::new(url)?, url.clone(), token, None)
        } else {
            unreachable!("resolved_socket is Some when url is None")
        }

        #[cfg(not(unix))]
        if let Some(url) = &args.url {
            check_transport_security(url, args.allow_insecure_http)?;
            let token = resolve_connect_token(&args)?;
            (Client::new(url)?, url.clone(), token, None)
        } else {
            return Err("provide either <URL> or --local <APP>".into());
        }
    };

    let discovery = client.discover().await?;
    let resources = args
        .workspace
        .as_ref()
        .map(|id| vec![ResourceRef::workspace(id.clone())]);
    let mut open_req = SessionOpenRequest::v1_0();
    if let Some(ver) = axp_client::select_protocol_version_from_discovery(&discovery) {
        open_req.protocol_version = Some(ver);
    }
    open_req.sandbox_tier = tier;
    open_req.capabilities = caps.clone();
    open_req.resources = resources;
    let session = match bootstrap_token.as_deref() {
        Some(tok) => client.open_session_with_token(&open_req, tok).await?,
        None => client.open_session(&open_req).await?,
    };

    let target_path = profile_path(profile_name.as_deref())?;
    let old_profile = fs::read(&target_path)
        .ok()
        .and_then(|raw| serde_json::from_slice::<SavedProfile>(&raw).ok());

    let profile = SavedProfile {
        url: url.clone(),
        session_id: session.session_id.0.clone(),
        cap_token: session.cap_token.clone(),
        protocol_version: session.protocol_version.clone(),
        local_app,
        workspace: args.workspace,
        sandbox_tier: tier,
        capabilities: caps,
        granted_tier: Some(session.granted_tier),
        host_id: session.host_id.clone(),
        resources: session.resources.clone(),
        profiles: session.profiles.clone(),
        grants: session.grants.clone(),
        lifecycle: session.lifecycle.clone(),
    };
    save_profile(&profile, profile_name.as_deref())?;

    // Close the old session only now: if the new profile cannot be saved, the old one still works.
    let replaced_session_id = old_profile.as_ref().map(|old| old.session_id.clone());
    if let Some(old) = old_profile
        && old.session_id != session.session_id.0
        && let Ok(builder) = Client::builder(&old.url)
        && let Ok(old_client) = builder.timeout(std::time::Duration::from_secs(2)).build()
    {
        if let Some(ver) = &old.protocol_version {
            old_client.register_session_version(&SessionId(old.session_id.clone()), ver);
        }
        let _ = old_client
            .close_session(&SessionCloseRequest::new(
                SessionId(old.session_id),
                old.cap_token,
            ))
            .await;
    }

    if args.json {
        let mut payload = serde_json::json!({
            "url": url,
            "title": discovery.title,
            "protocol_version": discovery.protocol_version,
            "session_id": session.session_id,
            "granted_tier": session.granted_tier,
        });
        if let Some(old_id) = &replaced_session_id {
            payload["replaced_session_id"] = serde_json::Value::String(old_id.clone());
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        if let Some(old_id) = &replaced_session_id {
            let label = profile_name.as_deref().unwrap_or("default");
            eprintln!("Replaced previous session {old_id} in profile {label}.");
        }
        println!(
            "Connected to {} (AXP {}) at {} — session {} ({})",
            discovery.title,
            discovery.protocol_version,
            url,
            session.session_id.0,
            session.granted_tier.as_str()
        );
    }
    Ok(())
}

pub(crate) async fn try_reopen_local_profile(
    profile: &SavedProfile,
    profile_name: Option<&str>,
) -> Result<Option<(Client, SavedProfile)>, Box<dyn std::error::Error>> {
    let Some(app) = &profile.local_app else {
        return Ok(None);
    };
    let conn = Client::connect_local(app)?;
    let discovery = conn.client.discover().await?;
    let resources = profile
        .workspace
        .as_ref()
        .map(|id| vec![ResourceRef::workspace(id.clone())]);
    let mut open_req = SessionOpenRequest::v1_0();
    if let Some(ver) = axp_client::select_protocol_version_from_discovery(&discovery) {
        open_req.protocol_version = Some(ver);
    }
    open_req.sandbox_tier = profile.sandbox_tier;
    open_req.capabilities = profile.capabilities.clone();
    open_req.resources = resources;
    let session = match conn.manifest.bootstrap_token.as_deref() {
        Some(tok) => conn.client.open_session_with_token(&open_req, tok).await?,
        None => conn.client.open_session(&open_req).await?,
    };
    let updated = SavedProfile {
        url: conn.manifest.url,
        session_id: session.session_id.0,
        cap_token: session.cap_token,
        protocol_version: session.protocol_version,
        local_app: profile.local_app.clone(),
        workspace: profile.workspace.clone(),
        sandbox_tier: profile.sandbox_tier,
        capabilities: profile.capabilities.clone(),
        granted_tier: Some(session.granted_tier),
        host_id: session.host_id,
        resources: session.resources,
        profiles: session.profiles,
        grants: session.grants,
        lifecycle: session.lifecycle,
    };
    save_profile(&updated, profile_name)?;
    Ok(Some((conn.client, updated)))
}

pub(crate) fn is_unauthorized(err: &axp_client::Error) -> bool {
    matches!(
        err,
        axp_client::Error::HttpStatus(401)
            | axp_client::Error::Rpc {
                code: axp_transport::UNAUTHORIZED,
                ..
            }
    )
}

pub(crate) fn client_from_profile(
    profile: &SavedProfile,
) -> Result<Client, Box<dyn std::error::Error>> {
    let client = Client::new(&profile.url)?;
    if let Some(ver) = &profile.protocol_version {
        client.register_session_version(&SessionId(profile.session_id.clone()), ver);
    }
    Ok(client)
}

fn can_reopen_job_start(args: &RunArgs) -> bool {
    !args.client_opts.strict_session
        && args.idempotency_key.is_none()
        && args.expected_revision.is_none()
}

/// Execute `axp index`.
pub async fn index(args: IndexArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        let mut req = IndexRequest::new(SessionId(p.session_id.clone()), p.cap_token.clone());
        req.namespace = args.namespace.clone();
        req.query = args.query.clone();
        req.limit = args.limit;
        req.cursor = args.cursor.clone();
        req
    };

    let resp = match with_timeout(
        args.client_opts.timeout_secs,
        "axp.index",
        client.index(&make_req(&profile)),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                && is_unauthorized(client_err)
            {
                if !args.client_opts.strict_session
                    && let Some((new_client, new_profile)) =
                        try_reopen_local_profile(&profile, profile_name.as_deref()).await?
                {
                    client = new_client;
                    profile = new_profile;
                    with_timeout(
                        args.client_opts.timeout_secs,
                        "axp.index",
                        client.index(&make_req(&profile)),
                    )
                    .await?
                } else {
                    let client_err = *err
                        .downcast::<axp_client::Error>()
                        .expect("downcast checked above");
                    return Err(Box::new(SessionExpiredError::from_client_error(
                        client_err,
                        "session expired or unauthorized",
                    )));
                }
            } else {
                return Err(err);
            }
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else if resp.entries.is_empty() {
        println!("(no authorized capabilities)");
    } else {
        for entry in &resp.entries {
            println!("{}: {}", entry.name, entry.desc);
        }
        if let Some(cursor) = &resp.next_cursor {
            println!("next_cursor: {cursor}");
        }
    }
    Ok(())
}

/// Execute `axp describe`.
pub async fn describe(args: DescribeArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        DescribeRequest::new(
            SessionId(p.session_id.clone()),
            p.cap_token.clone(),
            args.name.clone(),
        )
    };

    let detail = match with_timeout(
        args.client_opts.timeout_secs,
        "axp.describe",
        client.describe(&make_req(&profile)),
    )
    .await
    {
        Ok(d) => d,
        Err(err) => {
            if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                && is_unauthorized(client_err)
            {
                if !args.client_opts.strict_session
                    && let Some((new_client, new_profile)) =
                        try_reopen_local_profile(&profile, profile_name.as_deref()).await?
                {
                    client = new_client;
                    profile = new_profile;
                    with_timeout(
                        args.client_opts.timeout_secs,
                        "axp.describe",
                        client.describe(&make_req(&profile)),
                    )
                    .await?
                } else {
                    let client_err = *err
                        .downcast::<axp_client::Error>()
                        .expect("downcast checked above");
                    return Err(Box::new(SessionExpiredError::from_client_error(
                        client_err,
                        "session expired or unauthorized",
                    )));
                }
            } else {
                return Err(err);
            }
        }
    };

    println!("{}", serde_json::to_string_pretty(&detail)?);
    Ok(())
}

/// Execute `axp run`.
pub async fn run_capability(args: RunArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let params_val: serde_json::Value = serde_json::from_str(&args.params)
        .map_err(|e| CliUsageError(format!("invalid --params JSON: {e}")))?;
    if !params_val.is_object() {
        return Err(CliUsageError("--params must be a JSON object".to_owned()).into());
    }
    let deadline = resolve_timeout(args.client_opts.timeout_secs)?
        .map(|dur| (dur.as_secs(), tokio::time::Instant::now() + dur));
    let can_reopen = can_reopen_job_start(&args);
    let effective_wait_approval = args.wait_approval && !args.non_interactive;

    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        let mut req = JobStartRequest::new(
            SessionId(p.session_id.clone()),
            p.cap_token.clone(),
            JobPayload::Capability {
                name: args.capability.clone(),
                params: params_val.clone(),
            },
        )
        .with_wait_ms(args.wait_ms);
        if args.dry_run {
            req.dry_run = true;
        }
        if let Some(rev) = &args.expected_revision {
            req.expected_revision = Some(rev.clone());
        }
        if let Some(key) = &args.idempotency_key {
            req.idempotency_key = Some(key.clone());
        }
        req
    };

    let started = match with_timeout(
        args.client_opts.timeout_secs,
        "job.start",
        client.start_job(&make_req(&profile)),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                && is_unauthorized(client_err)
            {
                if can_reopen
                    && let Some((new_client, new_profile)) =
                        try_reopen_local_profile(&profile, profile_name.as_deref()).await?
                {
                    client = new_client;
                    profile = new_profile;
                    with_timeout(
                        args.client_opts.timeout_secs,
                        "job.start",
                        client.start_job(&make_req(&profile)),
                    )
                    .await?
                } else {
                    let client_err = *err
                        .downcast::<axp_client::Error>()
                        .expect("downcast checked above");
                    return Err(Box::new(SessionExpiredError::from_client_error(
                        client_err,
                        "session expired or unauthorized",
                    )));
                }
            } else {
                return Err(err);
            }
        }
    };

    stream_and_render_job(
        &client,
        &profile,
        started.job_id,
        started.status,
        started.result,
        started.revision,
        started.undo_token,
        started.artifacts,
        effective_wait_approval,
        None,
        args.json,
        args.jsonl,
        args.expose_undo_token,
        args.detach,
        profile_name.as_deref(),
        deadline,
        0,
    )
    .await
}

/// Execute `axp respond`.
pub async fn respond_job(args: RespondArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let input_val: Option<serde_json::Value> = match args.input.as_deref() {
        Some(raw) => Some(
            serde_json::from_str(raw)
                .map_err(|e| CliUsageError(format!("invalid --input JSON: {e}")))?,
        ),
        None => None,
    };
    let deadline = resolve_timeout(args.client_opts.timeout_secs)?
        .map(|dur| (dur.as_secs(), tokio::time::Instant::now() + dur));
    let effective_wait_approval = args.wait_approval && !args.non_interactive;

    let profile = load_profile(profile_name.as_deref())?;
    let client = client_from_profile(&profile)?;
    let decision = if args.approve {
        ApprovalDecision::Approve
    } else {
        ApprovalDecision::Reject
    };
    let job_id = JobId(args.job_id);
    let mut req = JobRespondRequest::new(
        SessionId(profile.session_id.clone()),
        profile.cap_token.clone(),
        job_id.clone(),
        args.approval_id.clone(),
        decision,
    );
    req.input = input_val;

    // Never reopen a local profile on Unauthorized: a new session cannot own the existing job_id.
    if let Err(err) = with_timeout(
        args.client_opts.timeout_secs,
        "job.respond",
        client.respond_job(&req),
    )
    .await
    {
        if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
            && is_unauthorized(client_err)
        {
            let client_err = *err
                .downcast::<axp_client::Error>()
                .expect("downcast checked above");
            return Err(Box::new(SessionExpiredError::from_client_error(
                client_err,
                "session expired or unauthorized",
            )));
        }
        return Err(err);
    }

    stream_and_render_job(
        &client,
        &profile,
        job_id,
        None,
        None,
        None,
        None,
        Vec::new(),
        effective_wait_approval,
        Some(args.approval_id.as_str()),
        args.json,
        false,
        args.expose_undo_token,
        false,
        profile_name.as_deref(),
        deadline,
        0,
    )
    .await
}

/// Execute `axp artifact get`.
pub async fn artifact_get(args: ArtifactGetArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    if args.id.len() != 64
        || !args
            .id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CliUsageError(
            "artifact ID must be a 64-character lowercase SHA-256 hex digest".to_owned(),
        )
        .into());
    }

    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    if let Some(range) = args.range.as_deref() {
        let (ct, bytes) = match with_timeout(
            args.client_opts.timeout_secs,
            "artifact.get",
            client.get_artifact_range(
                &SessionId(profile.session_id.clone()),
                &profile.cap_token,
                &args.id,
                range,
            ),
        )
        .await
        {
            Ok(ok) => ok,
            Err(err) => {
                if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                    && is_unauthorized(client_err)
                {
                    if !args.client_opts.strict_session
                        && let Some((new_client, new_profile)) =
                            try_reopen_local_profile(&profile, profile_name.as_deref()).await?
                    {
                        client = new_client;
                        profile = new_profile;
                        with_timeout(
                            args.client_opts.timeout_secs,
                            "artifact.get",
                            client.get_artifact_range(
                                &SessionId(profile.session_id.clone()),
                                &profile.cap_token,
                                &args.id,
                                range,
                            ),
                        )
                        .await?
                    } else {
                        let client_err = *err
                            .downcast::<axp_client::Error>()
                            .expect("downcast checked above");
                        return Err(Box::new(SessionExpiredError::from_client_error(
                            client_err,
                            "session expired or unauthorized",
                        )));
                    }
                } else {
                    return Err(err);
                }
            }
        };

        if let Some(out_path) = &args.output {
            write_artifact_output_file(out_path, args.force, &bytes)?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "id": args.id,
                        "path": out_path.display().to_string(),
                        "content_type": ct,
                        "bytes": bytes.len(),
                        "range": range,
                        "sha256_verified": false,
                    }))?
                );
            } else {
                eprintln!(
                    "Saved {} ({ct}, {} bytes, range={range})",
                    out_path.display(),
                    bytes.len()
                );
            }
        } else {
            if io::stdout().is_terminal() && !args.force {
                return Err(
                    "refusing to write raw artifact bytes to a terminal (pass -o <PATH> or --force)"
                        .into(),
                );
            }
            let mut stdout = io::stdout().lock();
            stdout.write_all(&bytes)?;
            stdout.flush()?;
        }
        return Ok(());
    }

    if let Some(out_path) = &args.output {
        if let Ok(meta) = fs::symlink_metadata(out_path) {
            if meta.file_type().is_symlink() {
                return Err(
                    format!("refusing to write through symlink {}", out_path.display()).into(),
                );
            }
            if meta.is_dir() {
                return Err(format!("output path {} is a directory", out_path.display()).into());
            }
            if !args.force {
                return Err(format!(
                    "output path {} already exists (pass --force to overwrite)",
                    out_path.display()
                )
                .into());
            }
        }
        let parent = out_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = out_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid output filename")?;
        let nonce = PROFILE_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{name}.tmp.{}.{nonce}", std::process::id()));

        let open_tmp = || -> io::Result<fs::File> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&tmp_path)
        };

        let mut tmp_file = open_tmp()?;
        let first_res = with_timeout(
            args.client_opts.timeout_secs,
            "artifact.get",
            client.download_artifact_to_writer(
                &SessionId(profile.session_id.clone()),
                &profile.cap_token,
                &args.id,
                &mut tmp_file,
            ),
        )
        .await;
        let dl_res = match first_res {
            Ok(ok) => Ok(ok),
            Err(err) => {
                if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                    && is_unauthorized(client_err)
                {
                    drop(tmp_file);
                    let _ = fs::remove_file(&tmp_path);
                    if !args.client_opts.strict_session
                        && let Some((new_client, new_profile)) =
                            try_reopen_local_profile(&profile, profile_name.as_deref()).await?
                    {
                        client = new_client;
                        profile = new_profile;
                        tmp_file = open_tmp()?;
                        with_timeout(
                            args.client_opts.timeout_secs,
                            "artifact.get",
                            client.download_artifact_to_writer(
                                &SessionId(profile.session_id.clone()),
                                &profile.cap_token,
                                &args.id,
                                &mut tmp_file,
                            ),
                        )
                        .await
                    } else {
                        let client_err = *err
                            .downcast::<axp_client::Error>()
                            .expect("downcast checked above");
                        return Err(Box::new(SessionExpiredError::from_client_error(
                            client_err,
                            "session expired or unauthorized",
                        )));
                    }
                } else {
                    Err(err)
                }
            }
        };

        match dl_res {
            Ok((ct, len)) => {
                tmp_file.sync_all()?;
                drop(tmp_file);
                if let Err(err) = fs::rename(&tmp_path, out_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err.into());
                }
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "id": args.id,
                            "path": out_path.display().to_string(),
                            "content_type": ct,
                            "bytes": len,
                            "sha256_verified": true,
                        }))?
                    );
                } else {
                    eprintln!(
                        "Saved {} ({ct}, {len} bytes, sha256 verified)",
                        out_path.display()
                    );
                }
                Ok(())
            }
            Err(err) => {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    } else {
        if io::stdout().is_terminal() && !args.force {
            return Err(
                "refusing to write raw artifact bytes to a terminal (pass -o <PATH> or --force)"
                    .into(),
            );
        }
        let mut stdout = io::stdout().lock();
        match with_timeout(
            args.client_opts.timeout_secs,
            "artifact.get",
            client.download_artifact_to_writer(
                &SessionId(profile.session_id.clone()),
                &profile.cap_token,
                &args.id,
                &mut stdout,
            ),
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(err) => {
                if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                    && is_unauthorized(client_err)
                {
                    if !args.client_opts.strict_session
                        && let Some((new_client, new_profile)) =
                            try_reopen_local_profile(&profile, profile_name.as_deref()).await?
                    {
                        client = new_client;
                        profile = new_profile;
                        with_timeout(
                            args.client_opts.timeout_secs,
                            "artifact.get",
                            client.download_artifact_to_writer(
                                &SessionId(profile.session_id),
                                &profile.cap_token,
                                &args.id,
                                &mut stdout,
                            ),
                        )
                        .await?;
                        Ok(())
                    } else {
                        let client_err = *err
                            .downcast::<axp_client::Error>()
                            .expect("downcast checked above");
                        Err(Box::new(SessionExpiredError::from_client_error(
                            client_err,
                            "session expired or unauthorized",
                        )))
                    }
                } else {
                    Err(err)
                }
            }
        }
    }
}

fn write_artifact_output_file(
    out_path: &Path,
    force: bool,
    bytes: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    if let Ok(meta) = fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to write through symlink {}", out_path.display()).into());
        }
        if meta.is_dir() {
            return Err(format!("output path {} is a directory", out_path.display()).into());
        }
        if !force {
            return Err(format!(
                "output path {} already exists (pass --force to overwrite)",
                out_path.display()
            )
            .into());
        }
    }
    atomic_write_user_file(out_path, bytes)?;
    Ok(())
}

async fn send_artifact_put(
    client: &Client,
    profile: &SavedProfile,
    media_type: &str,
    filename: Option<&str>,
    data: Vec<u8>,
) -> Result<axp_proto::ArtifactMeta, axp_client::Error> {
    let session_id = SessionId(profile.session_id.clone());
    match filename {
        Some(name) => {
            client
                .put_artifact_with_filename(
                    &session_id,
                    &profile.cap_token,
                    media_type,
                    Some(name),
                    data,
                )
                .await
        }
        None => {
            client
                .put_artifact(&session_id, &profile.cap_token, media_type, data)
                .await
        }
    }
}

fn read_regular_artifact_file(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let meta = fs::metadata(path).map_err(|e| {
        CliUsageError(format!(
            "cannot inspect artifact input `{}`: {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(Box::new(CliUsageError(format!(
            "artifact input `{}` is not a regular file",
            path.display()
        ))));
    }
    Ok(fs::read(path)?)
}

/// Execute `axp artifact put`.
pub async fn artifact_put(args: ArtifactPutArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let data = read_regular_artifact_file(&args.path)?;
    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let meta = match with_timeout(
        args.client_opts.timeout_secs,
        "artifact.put",
        send_artifact_put(
            &client,
            &profile,
            &args.media_type,
            args.filename.as_deref(),
            data,
        ),
    )
    .await
    {
        Ok(m) => m,
        Err(err) => {
            if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                && is_unauthorized(client_err)
            {
                if !args.client_opts.strict_session
                    && let Some((new_client, new_profile)) =
                        try_reopen_local_profile(&profile, profile_name.as_deref()).await?
                {
                    client = new_client;
                    profile = new_profile;
                    let retry_data = read_regular_artifact_file(&args.path)?;
                    with_timeout(
                        args.client_opts.timeout_secs,
                        "artifact.put",
                        send_artifact_put(
                            &client,
                            &profile,
                            &args.media_type,
                            args.filename.as_deref(),
                            retry_data,
                        ),
                    )
                    .await?
                } else {
                    let client_err = *err
                        .downcast::<axp_client::Error>()
                        .expect("downcast checked above");
                    return Err(Box::new(SessionExpiredError::from_client_error(
                        client_err,
                        "session expired or unauthorized",
                    )));
                }
            } else {
                return Err(err);
            }
        }
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&meta)?);
    } else {
        println!("{} ({}, {} bytes)", meta.id, meta.media_type, meta.byte_len);
    }
    Ok(())
}

async fn close_profile_session_best_effort(profile: &SavedProfile) {
    const CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
    if let Ok(builder) = Client::builder(&profile.url)
        && let Ok(client) = builder.timeout(CLOSE_TIMEOUT).build()
    {
        if let Some(ver) = &profile.protocol_version {
            client.register_session_version(&SessionId(profile.session_id.clone()), ver);
        }
        let _ = tokio::time::timeout(
            CLOSE_TIMEOUT,
            client.close_session(&SessionCloseRequest::new(
                SessionId(profile.session_id.clone()),
                profile.cap_token.clone(),
            )),
        )
        .await;
    }
}

/// Execute `axp disconnect`.
pub async fn disconnect(args: DisconnectArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let path = profile_path(profile_name.as_deref())?;
    if let Ok(raw) = fs::read(&path)
        && let Ok(profile) = serde_json::from_slice::<SavedProfile>(&raw)
    {
        close_profile_session_best_effort(&profile).await;
    }
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    if args.json && !args.quiet {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "disconnected": true,
            }))?
        );
    } else if !args.quiet {
        println!("Disconnected.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestConnectCli {
        #[command(flatten)]
        args: ConnectArgs,
    }

    #[cfg(unix)]
    #[test]
    fn connect_args_accepts_socket_unix_url_and_bare() {
        let sock = TestConnectCli::try_parse_from(["connect", "--socket", "/tmp/axp.sock"])
            .expect("--socket parses");
        assert_eq!(sock.args.socket, Some(PathBuf::from("/tmp/axp.sock")));
        assert!(sock.args.url.is_none());
        assert!(sock.args.local.is_none());

        let unix_url = TestConnectCli::try_parse_from(["connect", "unix:///tmp/axp.sock"])
            .expect("unix:// URL parses");
        assert_eq!(unix_url.args.url.as_deref(), Some("unix:///tmp/axp.sock"));
        assert!(unix_url.args.socket.is_none());

        let bare = TestConnectCli::try_parse_from(["connect"]).expect("bare connect parses");
        assert!(bare.args.socket.is_none());
        assert!(bare.args.url.is_none());
        assert!(bare.args.local.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn connect_args_rejects_socket_conflicts() {
        assert!(
            TestConnectCli::try_parse_from([
                "connect",
                "--socket",
                "/tmp/axp.sock",
                "http://127.0.0.1:8080",
            ])
            .is_err()
        );
        assert!(
            TestConnectCli::try_parse_from([
                "connect",
                "--socket",
                "/tmp/axp.sock",
                "--local",
                "myapp",
            ])
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn check_transport_security_allows_unix_scheme() {
        assert!(check_transport_security("unix:///tmp/axp.sock", false).is_ok());
    }

    fn same_exit(actual: std::process::ExitCode, expected: u8) -> bool {
        format!("{actual:?}") == format!("{:?}", std::process::ExitCode::from(expected))
    }

    #[test]
    fn run_exits_with_the_job_exit_code_from_1_to_255() {
        for (code, expected) in [
            (1, 1),
            (2, 2),
            (42, 42),
            (255, 255),
            (0, 1),
            (256, 1),
            (-1, 1),
        ] {
            let err: Box<dyn std::error::Error> = Box::new(JobExited {
                job_id: "j_1".to_owned(),
                code,
            });
            assert!(
                same_exit(run_exit_code(err.as_ref()), expected),
                "job code {code} must give exit code {expected}"
            );
        }
    }

    #[test]
    fn run_exits_with_1_for_errors_that_are_not_a_job_exit() {
        let err: Box<dyn std::error::Error> = "connection refused".into();
        assert!(same_exit(run_exit_code(err.as_ref()), 1));
    }

    #[test]
    fn cli_usage_error_returns_exit_code_2_from_run_exit_code() {
        let err: Box<dyn std::error::Error> = Box::new(CliUsageError("bad profile".to_owned()));
        assert!(is_cli_usage_error(err.as_ref()));
        assert!(same_exit(run_exit_code(err.as_ref()), 2));
    }

    #[test]
    fn validate_profile_name_accepts_valid_and_rejects_invalid() {
        for valid in ["alpha", "work-1", "dev.local", "A_B-9.0"] {
            assert_eq!(
                validate_profile_name(valid).as_deref(),
                Ok(valid),
                "expected '{valid}' to be valid"
            );
        }

        let max_len = "a".repeat(64);
        assert_eq!(
            validate_profile_name(&max_len).as_deref(),
            Ok(max_len.as_str())
        );

        let too_long = "a".repeat(65);
        for invalid in [
            "",
            "..",
            "a/b",
            "a\\b",
            ".hidden",
            "-flag",
            "CON",
            "con",
            "nul.txt",
            "PRN.json",
            "AUX",
            "COM1",
            "COM9.log",
            "LPT1",
            "LPT9.err",
            "has space",
            "bad@name",
            too_long.as_str(),
        ] {
            assert!(
                validate_profile_name(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn cli_rejects_empty_profile_flag() {
        assert!(TestConnectCli::try_parse_from(["connect", "--profile", ""]).is_err());
        assert!(TestConnectCli::try_parse_from(["connect", "--profile", "../escape"]).is_err());
        let parsed = TestConnectCli::try_parse_from(["connect", "--profile", "alpha"])
            .expect("valid --profile parses");
        assert_eq!(parsed.args.profile.profile.as_deref(), Some("alpha"));
    }

    #[test]
    fn profile_path_and_resolve_respect_default_named_and_env() {
        let base = Path::new("/tmp/axp-state-test");
        assert_eq!(profile_path_in_base(base, None), base.join("profile.json"));
        assert_eq!(
            profile_path_in_base(base, Some("alpha")),
            base.join("profiles").join("alpha.json")
        );

        assert_eq!(
            resolve_profile_name_with_env(None, Err(std::env::VarError::NotPresent))
                .expect("unset AXP_PROFILE"),
            None
        );
        assert_eq!(
            resolve_profile_name_with_env(None, Ok(String::new())).expect("empty AXP_PROFILE"),
            None
        );
        assert_eq!(
            resolve_profile_name_with_env(None, Ok("beta".to_owned())).expect("valid AXP_PROFILE"),
            Some("beta".to_owned())
        );
        assert_eq!(
            resolve_profile_name_with_env(Some("alpha"), Ok("beta".to_owned()))
                .expect("--profile overrides env"),
            Some("alpha".to_owned())
        );
        assert!(resolve_profile_name_with_env(None, Ok("../bad".to_owned())).is_err());
        assert!(
            resolve_profile_name_with_env(
                None,
                Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
                    "invalid"
                )))
            )
            .is_err()
        );
    }

    #[test]
    fn saved_profile_is_backward_compatible_and_redacts_cap_token() {
        let legacy = r#"{
            "url": "http://127.0.0.1:7300",
            "session_id": "s_legacy",
            "cap_token": "super-secret-token"
        }"#;
        let parsed: SavedProfile = serde_json::from_str(legacy).expect("legacy profile parses");
        assert_eq!(parsed.session_id, "s_legacy");
        assert_eq!(parsed.cap_token, "super-secret-token");
        assert!(parsed.granted_tier.is_none());
        assert!(parsed.host_id.is_none());
        assert!(parsed.resources.is_none());
        assert!(parsed.profiles.is_none());
        assert!(parsed.grants.is_none());
        assert!(parsed.lifecycle.is_none());

        let dbg = format!("{parsed:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-token"));
    }

    #[test]
    fn job_start_never_reopens_when_strict_or_idempotent_or_expected_revision() {
        #[derive(Debug, Parser)]
        struct TestRunCli {
            #[command(flatten)]
            args: RunArgs,
        }

        let plain = TestRunCli::try_parse_from(["run", "echo"]).expect("parse plain run");
        assert!(can_reopen_job_start(&plain.args));

        let strict =
            TestRunCli::try_parse_from(["run", "echo", "--strict-session"]).expect("parse strict");
        assert!(!can_reopen_job_start(&strict.args));

        let idem = TestRunCli::try_parse_from(["run", "echo", "--idempotency-key", "k1"])
            .expect("parse idempotency");
        assert!(!can_reopen_job_start(&idem.args));

        let rev = TestRunCli::try_parse_from(["run", "echo", "--expected-revision", "r1"])
            .expect("parse expected revision");
        assert!(!can_reopen_job_start(&rev.args));
    }

    #[test]
    fn undo_token_redacted_by_default_and_exposed_with_flag() {
        use axp_proto::JobEventFrame;

        let mut obj = serde_json::Map::new();
        crate::client_job_cmd::apply_undo_token_policy(&mut obj, Some("undo-secret"), false);
        assert_eq!(
            obj.get("undo_token_present"),
            Some(&serde_json::Value::Bool(true))
        );
        assert!(!obj.contains_key("undo_token"));

        let mut exposed = serde_json::Map::new();
        crate::client_job_cmd::apply_undo_token_policy(&mut exposed, Some("undo-secret"), true);
        assert_eq!(
            exposed.get("undo_token_present"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            exposed.get("undo_token"),
            Some(&serde_json::Value::String("undo-secret".to_owned()))
        );

        let frame = JobEventFrame::Result {
            job_id: JobId("j_1".to_owned()),
            seq: 1,
            ts_millis: 100,
            value: serde_json::json!({ "ok": true }),
            revision: Some("rev-2".to_owned()),
            undo_token: Some("undo-secret".to_owned()),
        };
        let redacted_frame =
            crate::client_job_cmd::job_event_frame_to_json(&frame, false).expect("serialize");
        assert_eq!(redacted_frame["revision"], "rev-2");
        assert_eq!(redacted_frame["undo_token_present"], true);
        assert!(redacted_frame.get("undo_token").is_none());

        let exposed_frame =
            crate::client_job_cmd::job_event_frame_to_json(&frame, true).expect("serialize");
        assert_eq!(exposed_frame["revision"], "rev-2");
        assert_eq!(exposed_frame["undo_token"], "undo-secret");
    }

    #[test]
    fn structured_json_errors_preserve_protocol_fields() {
        use crate::client_error::{TimeoutError, structured_cli_error};

        let detail = axp_proto::ErrorDetail::new(axp_proto::ErrorKind::Conflict)
            .with_retryable(true)
            .with_details(serde_json::json!({ "current_revision": "r5" }));
        let rpc_err = axp_client::Error::Rpc {
            code: axp_transport::CONFLICT,
            message: "revision mismatch".to_owned(),
            data: Some(serde_json::to_value(&detail).expect("detail json")),
        };
        let structured = structured_cli_error(&rpc_err);
        assert_eq!(structured.code, Some(axp_transport::CONFLICT));
        assert_eq!(structured.kind, "conflict");
        assert!(structured.retryable);
        assert_eq!(structured.message, "revision mismatch");
        assert_eq!(
            structured.details,
            Some(serde_json::json!({ "current_revision": "r5" }))
        );

        let wrapped = SessionExpiredError::from_client_error(
            axp_client::Error::Rpc {
                code: axp_transport::UNAUTHORIZED,
                message: "unauthorized".to_owned(),
                data: Some(
                    serde_json::to_value(axp_proto::ErrorDetail::new(
                        axp_proto::ErrorKind::Unauthorized,
                    ))
                    .expect("detail json"),
                ),
            },
            "session expired",
        );
        let wrapped_s = structured_cli_error(&wrapped);
        assert_eq!(wrapped_s.code, Some(axp_transport::UNAUTHORIZED));
        assert_eq!(wrapped_s.kind, "unauthorized");
        assert!(!wrapped_s.retryable);

        let timeout = TimeoutError {
            secs: 5,
            operation: "state.list",
        };
        let timeout_s = structured_cli_error(&timeout);
        assert_eq!(timeout_s.kind, "timeout");
        assert!(timeout_s.retryable);

        let usage = CliUsageError("bad flag".to_owned());
        let usage_s = structured_cli_error(&usage);
        assert_eq!(usage_s.kind, "invalid_params");
        assert!(!usage_s.retryable);
    }

    #[test]
    fn cli_parses_all_new_v1_subcommands() {
        use crate::{Cli, Command, StateCommand};
        use clap::CommandFactory;

        Cli::command().debug_assert();

        assert!(matches!(
            Cli::try_parse_from(["axp", "discover", "http://127.0.0.1:7300", "--json"])
                .expect("discover")
                .command,
            Some(Command::Discover(_))
        ));
        assert!(matches!(
            Cli::try_parse_from(["axp", "session", "info", "--json"])
                .expect("session info")
                .command,
            Some(Command::Session { .. })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "axp",
                "session",
                "audit",
                "--after-seq",
                "2",
                "--limit",
                "10",
                "--strict-session",
                "--timeout",
                "5",
                "--json"
            ])
            .expect("session audit")
            .command,
            Some(Command::Session { .. })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "axp",
                "session",
                "delegate",
                "--capability",
                "tool:echo",
                "--resource",
                "workspace:ws1",
                "--ttl-secs",
                "60",
                "--allow-in-process-providers",
                "--save-profile",
                "child",
                "--json"
            ])
            .expect("session delegate")
            .command,
            Some(Command::Session { .. })
        ));
        assert!(matches!(
            Cli::try_parse_from(["axp", "describe-batch", "a", "b", "--json"])
                .expect("describe-batch")
                .command,
            Some(Command::DescribeBatch(_))
        ));
        assert!(matches!(
            Cli::try_parse_from(["axp", "state", "list", "--prefix", "state://", "--json"])
                .expect("state list")
                .command,
            Some(Command::State {
                command: StateCommand::List(_)
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["axp", "state", "read", "state://app/x", "--json"])
                .expect("state read")
                .command,
            Some(Command::State {
                command: StateCommand::Read(_)
            })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "axp",
                "state",
                "read-batch",
                "state://app/x",
                "state://app/y",
                "--json"
            ])
            .expect("state read-batch")
            .command,
            Some(Command::State {
                command: StateCommand::ReadBatch(_)
            })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "axp",
                "state",
                "watch",
                "--prefix",
                "state://",
                "--from-seq",
                "0",
                "--limit",
                "1",
                "--timeout",
                "2",
                "--jsonl"
            ])
            .expect("state watch")
            .command,
            Some(Command::State {
                command: StateCommand::Watch(_)
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["axp", "job", "status", "j_1", "--json"])
                .expect("job status")
                .command,
            Some(Command::Job { .. })
        ));
        assert!(matches!(
            Cli::try_parse_from(["axp", "job", "cancel", "j_1", "--json"])
                .expect("job cancel")
                .command,
            Some(Command::Job { .. })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "axp",
                "job",
                "attach",
                "j_1",
                "--from-offset",
                "0",
                "--wait-approval",
                "--non-interactive",
                "--expose-undo-token",
                "--timeout",
                "5",
                "--jsonl"
            ])
            .expect("job attach")
            .command,
            Some(Command::Job { .. })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "axp",
                "artifact",
                "put",
                "file.bin",
                "--media-type",
                "text/plain",
                "--filename",
                "hello.txt",
                "--strict-session",
                "--timeout",
                "5",
                "--json"
            ])
            .expect("artifact put")
            .command,
            Some(Command::Artifact { .. })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "axp",
                "artifact",
                "get",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--range",
                "bytes=0-3",
                "--strict-session",
                "--timeout",
                "5"
            ])
            .expect("artifact get range")
            .command,
            Some(Command::Artifact { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn write_artifact_output_file_preserves_parent_dir_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("public_out");
        fs::create_dir(&target_dir).unwrap();
        fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let out_file = target_dir.join("artifact.bin");
        write_artifact_output_file(&out_file, false, b"hello").unwrap();

        let mode = fs::metadata(&target_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "parent directory mode must remain 0o755");
        assert_eq!(fs::read(&out_file).unwrap(), b"hello");
    }

    #[test]
    fn atomic_write_user_file_refuses_symlink_and_directory() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).unwrap();
        let dir_err = atomic_write_user_file(&sub, b"x").unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);

        #[cfg(unix)]
        {
            let target = dir.path().join("real.bin");
            fs::write(&target, b"orig").unwrap();
            let link = dir.path().join("link.bin");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let sym_err = atomic_write_user_file(&link, b"new").unwrap_err();
            assert_eq!(sym_err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(fs::read(&target).unwrap(), b"orig");
        }
    }

    #[test]
    fn read_regular_artifact_file_rejects_directory() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_regular_artifact_file(dir.path()).unwrap_err();
        assert!(
            is_cli_usage_error(err.as_ref()),
            "expected CliUsageError, got: {err}"
        );
    }

    #[tokio::test]
    async fn disconnect_times_out_cleanly_on_hung_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            // Accept connection and hold it open without responding.
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
        });

        let saved = SavedProfile {
            url: format!("http://{addr}"),
            session_id: "s_hung".to_owned(),
            cap_token: "cap_test".to_owned(),
            protocol_version: Some("1.0.0".to_owned()),
            local_app: None,
            workspace: None,
            sandbox_tier: None,
            capabilities: None,
            granted_tier: Some(EnforcementTier::DevNone),
            host_id: None,
            resources: None,
            profiles: None,
            grants: None,
            lifecycle: None,
        };

        let start = std::time::Instant::now();
        close_profile_session_best_effort(&saved).await;
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        accept_task.abort();
    }
}
