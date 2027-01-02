//! Shared error types, exit code mapping, timeout helper, and structured JSON error output
//! for AXP CLI client commands.

use std::future::Future;
use std::time::Duration;

use axp_proto::ErrorDetail;
use serde::Serialize;

/// Process exit code returned when a job pauses awaiting approval without blocking.
pub const EXIT_CODE_AWAITING_APPROVAL: u8 = 75;

/// CLI usage or argument validation error mapped to process exit code `2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliUsageError(pub String);

impl std::fmt::Display for CliUsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliUsageError {}

/// Session authentication failure that keeps the underlying [`axp_client::Error`] for structured
/// error reporting.
#[derive(Debug)]
pub struct SessionExpiredError {
    /// Human-readable guidance for the caller.
    pub message: String,
    /// Underlying client error returned by the server, if any.
    pub source: Option<axp_client::Error>,
}

impl SessionExpiredError {
    /// Wrap an unauthorized [`axp_client::Error`] with a clear re-authentication message.
    pub fn from_client_error(err: axp_client::Error, reason: &str) -> Self {
        let message = format!("{reason} ({err}); run `axp connect` to re-authenticate");
        Self {
            message,
            source: Some(err),
        }
    }
}

impl std::fmt::Display for SessionExpiredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SessionExpiredError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// Request or stream timeout triggered by `--timeout <secs>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeoutError {
    /// Configured timeout in seconds.
    pub secs: u64,
    /// Operation that timed out.
    pub operation: &'static str,
}

impl std::fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} timed out after {}s", self.operation, self.secs)
    }
}

impl std::error::Error for TimeoutError {}

/// A job that exited with a non-zero `code`. `axp run` exits with `code` when it is 1 to 255.
#[derive(Debug)]
pub struct JobExited {
    /// Job identifier.
    pub job_id: String,
    /// Exit code the job reported.
    pub code: i32,
}

impl std::fmt::Display for JobExited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "job {} exited with code {}", self.job_id, self.code)
    }
}

impl std::error::Error for JobExited {}

impl JobExited {
    /// Process exit code for this job: its own code from 1 to 255, else `1`.
    pub fn process_exit_code(&self) -> std::process::ExitCode {
        match u8::try_from(self.code) {
            Ok(code) if code != 0 => std::process::ExitCode::from(code),
            _ => std::process::ExitCode::FAILURE,
        }
    }
}

/// A job paused in `awaiting_approval`. Maps to [`EXIT_CODE_AWAITING_APPROVAL`] (`75`).
#[derive(Debug, Clone)]
pub struct JobAwaitingApproval {
    /// Job identifier.
    pub job_id: String,
    /// Pending approval prompt identifier.
    pub approval_id: String,
    /// Human-readable summary of the pending action.
    pub summary: String,
    /// Active named CLI profile, if any.
    pub profile_name: Option<String>,
    /// When `true` (`--json` / `--jsonl` mode), the CLI suppresses the duplicate stderr error line.
    pub silent: bool,
}

pub(crate) fn format_awaiting_approval_notice(
    job_id: &str,
    approval_id: &str,
    summary: &str,
    profile_name: Option<&str>,
) -> String {
    let profile_flag = match profile_name {
        Some(name) => format!(" --profile {name}"),
        None => String::new(),
    };
    format!(
        "job {job_id} paused awaiting approval (approval_id={approval_id}): {summary}; respond with `axp respond {job_id} {approval_id}{profile_flag} --approve` or `--reject`"
    )
}

impl std::fmt::Display for JobAwaitingApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&format_awaiting_approval_notice(
            &self.job_id,
            &self.approval_id,
            &self.summary,
            self.profile_name.as_deref(),
        ))
    }
}

impl std::error::Error for JobAwaitingApproval {}

/// A `axp state diff` run whose assertions failed after emitting its report.
#[derive(Debug, Clone)]
pub struct StateDiffFailed {
    /// Summary of failed diff checks.
    pub summary: String,
    /// When `true`, the full report was already emitted to stdout and stderr stays quiet.
    pub silent: bool,
}

impl std::fmt::Display for StateDiffFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.summary)
    }
}

impl std::error::Error for StateDiffFailed {}

/// Returns `true` when `err` is a [`CliUsageError`].
pub fn is_cli_usage_error(err: &(dyn std::error::Error + 'static)) -> bool {
    err.downcast_ref::<CliUsageError>().is_some()
}

/// Returns `true` when `err` should exit without printing a duplicate stderr error prefix.
pub fn is_silent_exit_error(err: &(dyn std::error::Error + 'static)) -> bool {
    err.downcast_ref::<JobAwaitingApproval>()
        .is_some_and(|e| e.silent)
        || err
            .downcast_ref::<StateDiffFailed>()
            .is_some_and(|e| e.silent)
}

/// Process exit code for an `axp run`, `axp respond`, or `axp job attach` error:
/// `2` for usage errors, `75` when paused awaiting approval, the job's own code when it exited,
/// else `1`.
pub fn run_exit_code(err: &(dyn std::error::Error + 'static)) -> std::process::ExitCode {
    if is_cli_usage_error(err) {
        return std::process::ExitCode::from(2);
    }
    if err.downcast_ref::<JobAwaitingApproval>().is_some() {
        return std::process::ExitCode::from(EXIT_CODE_AWAITING_APPROVAL);
    }
    err.downcast_ref::<JobExited>().map_or(
        std::process::ExitCode::FAILURE,
        JobExited::process_exit_code,
    )
}

/// Validate `--timeout <secs>` and convert it to a [`Duration`].
pub fn resolve_timeout(timeout_secs: Option<u64>) -> Result<Option<Duration>, CliUsageError> {
    match timeout_secs {
        None => Ok(None),
        Some(0) => Err(CliUsageError("--timeout must be greater than 0".to_owned())),
        Some(secs) => Ok(Some(Duration::from_secs(secs))),
    }
}

/// Run `fut` bounded by an optional timeout in seconds.
pub async fn with_timeout<T, E, F>(
    timeout_secs: Option<u64>,
    operation: &'static str,
    fut: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: Future<Output = Result<T, E>>,
    E: Into<Box<dyn std::error::Error>>,
{
    let Some(dur) = resolve_timeout(timeout_secs)? else {
        return fut.await.map_err(Into::into);
    };
    let secs = dur.as_secs();
    match tokio::time::timeout(dur, fut).await {
        Ok(res) => res.map_err(Into::into),
        Err(_) => Err(Box::new(TimeoutError { secs, operation })),
    }
}

/// Structured JSON error payload emitted to stderr when `--json` or `--jsonl` is active.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StructuredCliError {
    /// Numeric JSON-RPC protocol error code when the failure came from an RPC error.
    pub code: Option<i64>,
    /// Machine-readable error classification.
    pub kind: String,
    /// Whether retrying the request later can succeed.
    pub retryable: bool,
    /// Human-readable error message.
    pub message: String,
    /// Optional backoff hint in milliseconds before retrying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// RFC 6901 JSON Pointer to the failing input field on schema errors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_path: Option<String>,
    /// Optional structured protocol error details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

fn kind_from_rpc_code(code: i64) -> &'static str {
    match code {
        axp_transport::UNAUTHORIZED => "unauthorized",
        axp_transport::CONFLICT => "conflict",
        axp_transport::DENIED => "forbidden",
        axp_transport::NOT_FOUND => "not_found",
        axp_transport::NOT_IMPLEMENTED => "not_implemented",
        axp_transport::PARSE_ERROR
        | axp_transport::INVALID_REQUEST
        | axp_transport::INVALID_PARAMS => "invalid_params",
        _ => "internal",
    }
}

fn kind_from_http_status(status: u16) -> (&'static str, bool) {
    match status {
        400 => ("invalid_params", false),
        401 => ("unauthorized", false),
        403 => ("forbidden", false),
        404 => ("not_found", false),
        409 => ("conflict", false),
        429 => ("rate_limited", true),
        502..=504 => ("internal", true),
        500..=599 => ("internal", false),
        _ => ("http_error", false),
    }
}

fn extract_from_client_error(
    err: &axp_client::Error,
    message_override: Option<&str>,
) -> StructuredCliError {
    let message = message_override
        .map(str::to_owned)
        .unwrap_or_else(|| err.to_string());
    match err {
        axp_client::Error::Rpc {
            code,
            message: rpc_msg,
            data,
        } => {
            let final_msg = message_override.unwrap_or(rpc_msg).to_owned();
            if let Some(raw_data) = data
                && let Ok(detail) = serde_json::from_value::<ErrorDetail>(raw_data.clone())
            {
                let kind = serde_json::to_value(detail.kind)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| kind_from_rpc_code(*code).to_owned());
                StructuredCliError {
                    code: Some(*code),
                    kind,
                    retryable: detail.retryable,
                    message: final_msg,
                    retry_after_ms: detail.retry_after_ms,
                    field_path: detail.field_path,
                    details: detail.details,
                }
            } else {
                StructuredCliError {
                    code: Some(*code),
                    kind: kind_from_rpc_code(*code).to_owned(),
                    retryable: false,
                    message: final_msg,
                    retry_after_ms: None,
                    field_path: None,
                    details: data.clone(),
                }
            }
        }
        axp_client::Error::HttpStatus(status) => {
            let (kind, retryable) = kind_from_http_status(*status);
            StructuredCliError {
                code: None,
                kind: kind.to_owned(),
                retryable,
                message,
                retry_after_ms: None,
                field_path: None,
                details: Some(serde_json::json!({ "http_status": status })),
            }
        }
        axp_client::Error::Http { status, .. } => {
            let (kind, retryable) = match status {
                Some(code) => kind_from_http_status(*code),
                None => ("http_error", false),
            };
            let details = status.map(|s| serde_json::json!({ "http_status": s }));
            StructuredCliError {
                code: None,
                kind: kind.to_owned(),
                retryable,
                message,
                retry_after_ms: None,
                field_path: None,
                details,
            }
        }
        axp_client::Error::RedirectRefused { status, location } => StructuredCliError {
            code: None,
            kind: "redirect_refused".to_owned(),
            retryable: false,
            message,
            retry_after_ms: None,
            field_path: None,
            details: Some(serde_json::json!({
                "http_status": status,
                "location": location,
            })),
        },
        axp_client::Error::InvalidBaseUrl(_) | axp_client::Error::Url(_) => StructuredCliError {
            code: None,
            kind: "invalid_params".to_owned(),
            retryable: false,
            message,
            retry_after_ms: None,
            field_path: None,
            details: None,
        },
        axp_client::Error::UnsupportedByServer(_) => StructuredCliError {
            code: None,
            kind: "not_implemented".to_owned(),
            retryable: false,
            message,
            retry_after_ms: None,
            field_path: None,
            details: None,
        },
        axp_client::Error::LocalDiscovery(_) => StructuredCliError {
            code: None,
            kind: "not_found".to_owned(),
            retryable: false,
            message,
            retry_after_ms: None,
            field_path: None,
            details: None,
        },
        _ => StructuredCliError {
            code: None,
            kind: "error".to_owned(),
            retryable: false,
            message,
            retry_after_ms: None,
            field_path: None,
            details: None,
        },
    }
}

/// Convert any CLI error into a [`StructuredCliError`] payload for `--json` / `--jsonl` stderr.
pub fn structured_cli_error(err: &(dyn std::error::Error + 'static)) -> StructuredCliError {
    if let Some(session_err) = err.downcast_ref::<SessionExpiredError>() {
        if let Some(client_err) = &session_err.source {
            return extract_from_client_error(client_err, Some(&session_err.message));
        }
        return StructuredCliError {
            code: Some(axp_transport::UNAUTHORIZED),
            kind: "unauthorized".to_owned(),
            retryable: false,
            message: session_err.message.clone(),
            retry_after_ms: None,
            field_path: None,
            details: None,
        };
    }
    if let Some(client_err) = err.downcast_ref::<axp_client::Error>() {
        return extract_from_client_error(client_err, None);
    }
    if let Some(usage_err) = err.downcast_ref::<CliUsageError>() {
        return StructuredCliError {
            code: None,
            kind: "invalid_params".to_owned(),
            retryable: false,
            message: usage_err.0.clone(),
            retry_after_ms: None,
            field_path: None,
            details: None,
        };
    }
    if let Some(timeout_err) = err.downcast_ref::<TimeoutError>() {
        return StructuredCliError {
            code: None,
            kind: "timeout".to_owned(),
            retryable: true,
            message: timeout_err.to_string(),
            retry_after_ms: None,
            field_path: None,
            details: Some(serde_json::json!({
                "timeout_secs": timeout_err.secs,
                "operation": timeout_err.operation,
            })),
        };
    }
    if let Some(exited) = err.downcast_ref::<JobExited>() {
        return StructuredCliError {
            code: None,
            kind: "job_exited".to_owned(),
            retryable: false,
            message: exited.to_string(),
            retry_after_ms: None,
            field_path: None,
            details: Some(serde_json::json!({
                "job_id": exited.job_id,
                "exit_code": exited.code,
            })),
        };
    }
    if let Some(awaiting) = err.downcast_ref::<JobAwaitingApproval>() {
        return StructuredCliError {
            code: None,
            kind: "awaiting_approval".to_owned(),
            retryable: false,
            message: awaiting.to_string(),
            retry_after_ms: None,
            field_path: None,
            details: Some(serde_json::json!({
                "job_id": awaiting.job_id,
                "approval_id": awaiting.approval_id,
                "summary": awaiting.summary,
            })),
        };
    }
    if let Some(diff_failed) = err.downcast_ref::<StateDiffFailed>() {
        return StructuredCliError {
            code: None,
            kind: "state_diff_failed".to_owned(),
            retryable: false,
            message: diff_failed.summary.clone(),
            retry_after_ms: None,
            field_path: None,
            details: None,
        };
    }
    StructuredCliError {
        code: None,
        kind: "error".to_owned(),
        retryable: false,
        message: err.to_string(),
        retry_after_ms: None,
        field_path: None,
        details: None,
    }
}

/// Format `err` as a single JSON object line for stderr in `--json` / `--jsonl` modes.
pub fn format_structured_error_json(err: &(dyn std::error::Error + 'static)) -> String {
    let payload = structured_cli_error(err);
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        format!(
            "{{\"code\":null,\"kind\":\"error\",\"retryable\":false,\"message\":{:?}}}",
            payload.message
        )
    })
}
