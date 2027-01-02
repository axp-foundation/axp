//! CLI subcommands under `axp job` (`status`, `cancel`, `attach`) and shared job-event
//! rendering / undo-token redaction helpers.

use std::io::{self, Write};

use axp_proto::{
    JobAttachRequest, JobCancelRequest, JobEventFrame, JobId, JobStatusProto, JobStatusRequest,
    SessionId,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::client_cmd::{
    ClientOpts, ProfileArg, SavedProfile, client_from_profile, is_unauthorized, load_profile,
    resolve_profile_name,
};
use crate::client_error::{
    JobAwaitingApproval, JobExited, SessionExpiredError, TimeoutError,
    format_awaiting_approval_notice, resolve_timeout, with_timeout,
};

/// Subcommands under `axp job`.
#[derive(Debug, clap::Subcommand)]
pub enum JobCommand {
    /// Fetch the current status of a job.
    Status(JobStatusArgs),
    /// Cancel a running job.
    Cancel(JobCancelArgs),
    /// Attach to a job's structured SSE event stream.
    Attach(JobAttachArgs),
}

/// Arguments for `axp job status`.
#[derive(Debug, clap::Args)]
pub struct JobStatusArgs {
    /// Job identifier to query.
    pub job_id: String,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp job cancel`.
#[derive(Debug, clap::Args)]
pub struct JobCancelArgs {
    /// Job identifier to cancel.
    pub job_id: String,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp job attach`.
#[derive(Debug, clap::Args)]
pub struct JobAttachArgs {
    /// Job identifier to attach to.
    pub job_id: String,

    /// Optional byte/sequence offset cursor to resume from.
    #[arg(long = "from-offset", value_name = "N")]
    pub from_offset: Option<u64>,

    /// Stay attached while awaiting approval until the job finishes.
    #[arg(long = "wait-approval")]
    pub wait_approval: bool,

    /// Never block waiting for human approval; exit with code 75 immediately on `awaiting_approval`.
    #[arg(long = "non-interactive")]
    pub non_interactive: bool,

    /// Include raw `undo_token` values in output (redacted by default).
    #[arg(long = "expose-undo-token")]
    pub expose_undo_token: bool,

    /// Stream each structured job event frame as one JSON object per line.
    #[arg(long = "jsonl")]
    pub jsonl: bool,

    /// Emit machine-readable JSON summary output.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Apply undo-token redaction policy to a JSON object representing a result or job payload.
///
/// When `undo_token` is present:
/// - Always sets `"undo_token_present": true`.
/// - Removes `"undo_token"` unless `expose_undo_token` is `true`.
pub(crate) fn apply_undo_token_policy(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    undo_token: Option<&str>,
    expose_undo_token: bool,
) {
    if let Some(tok) = undo_token {
        obj.insert(
            "undo_token_present".to_owned(),
            serde_json::Value::Bool(true),
        );
        if expose_undo_token {
            obj.insert(
                "undo_token".to_owned(),
                serde_json::Value::String(tok.to_owned()),
            );
        } else {
            obj.remove("undo_token");
        }
    }
}

/// Convert a [`JobEventFrame`] to JSON while applying the undo-token redaction policy.
pub(crate) fn job_event_frame_to_json(
    frame: &JobEventFrame,
    expose_undo_token: bool,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut val = serde_json::to_value(frame)?;
    if let JobEventFrame::Result { undo_token, .. } = frame
        && let Some(obj) = val.as_object_mut()
    {
        apply_undo_token_policy(obj, undo_token.as_deref(), expose_undo_token);
    }
    Ok(val)
}

/// Write a single JSON line to stdout and flush immediately.
pub(crate) fn emit_jsonl(value: &serde_json::Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Execute `axp job status`.
pub async fn job_status(args: JobStatusArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let profile = load_profile(profile_name.as_deref())?;
    let client = client_from_profile(&profile)?;
    let req = JobStatusRequest::new(
        SessionId(profile.session_id.clone()),
        profile.cap_token.clone(),
        JobId(args.job_id.clone()),
    );

    // Never reopen a local profile on Unauthorized: a new session cannot own this job_id.
    let resp = match with_timeout(
        args.client_opts.timeout_secs,
        "job.status",
        client.job_status(&req),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return Err(maybe_wrap_unauthorized(err)),
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("{}: {:?}", args.job_id, resp.status);
    }
    Ok(())
}

/// Execute `axp job cancel`.
pub async fn job_cancel(args: JobCancelArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let profile = load_profile(profile_name.as_deref())?;
    let client = client_from_profile(&profile)?;
    let req = JobCancelRequest::new(
        SessionId(profile.session_id.clone()),
        profile.cap_token.clone(),
        JobId(args.job_id.clone()),
    );

    // Never reopen a local profile on Unauthorized: a new session cannot own this job_id.
    let resp = match with_timeout(
        args.client_opts.timeout_secs,
        "job.cancel",
        client.cancel_job(&req),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return Err(maybe_wrap_unauthorized(err)),
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else if resp.ok {
        println!("Cancelled job {}.", args.job_id);
    } else {
        println!("Job {} was already finished.", args.job_id);
    }
    Ok(())
}

/// Execute `axp job attach`.
pub async fn job_attach(args: JobAttachArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let profile = load_profile(profile_name.as_deref())?;
    let client = client_from_profile(&profile)?;
    let effective_wait_approval = args.wait_approval && !args.non_interactive;

    let mut req = JobAttachRequest::new(
        SessionId(profile.session_id.clone()),
        profile.cap_token.clone(),
        JobId(args.job_id.clone()),
    );
    if let Some(offset) = args.from_offset {
        req = req.with_from_offset(offset);
    }

    let deadline = resolve_timeout(args.client_opts.timeout_secs)?
        .map(|dur| (dur.as_secs(), tokio::time::Instant::now() + dur));

    stream_and_render_job(
        &client,
        &profile,
        JobId(args.job_id),
        None,
        None,
        None,
        None,
        Vec::new(),
        effective_wait_approval,
        None,
        args.json,
        args.jsonl,
        args.expose_undo_token,
        false,
        profile_name.as_deref(),
        deadline,
        req.from_offset,
    )
    .await
}

fn maybe_wrap_unauthorized(err: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    match err.downcast::<axp_client::Error>() {
        Ok(client_err) if is_unauthorized(&client_err) => Box::new(
            SessionExpiredError::from_client_error(*client_err, "session expired or unauthorized"),
        ),
        Ok(client_err) => client_err,
        Err(other) => other,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_and_render_job(
    client: &axp_client::Client,
    profile: &SavedProfile,
    job_id: JobId,
    mut final_status: Option<JobStatusProto>,
    mut result_value: Option<serde_json::Value>,
    mut revision: Option<String>,
    mut undo_token: Option<String>,
    mut artifacts: Vec<axp_proto::ArtifactRef>,
    wait_approval: bool,
    skip_approval_id: Option<&str>,
    json: bool,
    jsonl: bool,
    expose_undo_token: bool,
    detach: bool,
    profile_name: Option<&str>,
    deadline: Option<(u64, tokio::time::Instant)>,
    from_offset: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let silent_approval = json || jsonl;

    // `--detach` returns immediately with the job_id and whatever inline fields `job.start` sent.
    if detach {
        if jsonl {
            let mut obj = serde_json::Map::new();
            obj.insert("kind".to_owned(), serde_json::json!("detached"));
            obj.insert("job_id".to_owned(), serde_json::json!(job_id));
            if let Some(status) = &final_status {
                obj.insert("status".to_owned(), serde_json::json!(status));
            }
            if let Some(val) = &result_value {
                obj.insert("result".to_owned(), val.clone());
            }
            if let Some(rev) = &revision {
                obj.insert("revision".to_owned(), serde_json::json!(rev));
            }
            apply_undo_token_policy(&mut obj, undo_token.as_deref(), expose_undo_token);
            if !artifacts.is_empty() {
                obj.insert("artifacts".to_owned(), serde_json::json!(artifacts));
            }
            emit_jsonl(&serde_json::Value::Object(obj))?;
        } else if json {
            let mut obj = serde_json::Map::new();
            obj.insert("job_id".to_owned(), serde_json::json!(job_id));
            if let Some(status) = &final_status {
                obj.insert("status".to_owned(), serde_json::json!(status));
            }
            if let Some(val) = &result_value {
                obj.insert("result".to_owned(), val.clone());
            }
            if let Some(rev) = &revision {
                obj.insert("revision".to_owned(), serde_json::json!(rev));
            }
            apply_undo_token_policy(&mut obj, undo_token.as_deref(), expose_undo_token);
            if !artifacts.is_empty() {
                obj.insert("artifacts".to_owned(), serde_json::json!(artifacts));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::Value::Object(obj))?
            );
        } else {
            println!("{}", job_id.0);
        }
        return Ok(());
    }

    let mut logs = Vec::new();
    let mut last_notified_approval_id: Option<String> = None;

    let needs_stream = final_status.is_none()
        || (result_value.is_none()
            && !matches!(final_status, Some(JobStatusProto::AwaitingApproval { .. })))
        || (wait_approval && matches!(final_status, Some(JobStatusProto::AwaitingApproval { .. })));

    if wait_approval
        && !silent_approval
        && let Some(JobStatusProto::AwaitingApproval {
            approval_id,
            summary,
        }) = &final_status
    {
        eprintln!(
            "{}",
            format_awaiting_approval_notice(&job_id.0, approval_id, summary, profile_name)
        );
        last_notified_approval_id = Some(approval_id.clone());
    }

    // If `--jsonl` is active and the job completed inline (no SSE stream opened), emit
    // synthetic JSONL frames matching the wire format so consumers see a uniform stream.
    if jsonl && !needs_stream {
        let mut seq = 0u64;
        if let Some(val) = &result_value {
            let mut obj = serde_json::Map::new();
            obj.insert("kind".to_owned(), serde_json::json!("result"));
            obj.insert("job_id".to_owned(), serde_json::json!(job_id));
            obj.insert("seq".to_owned(), serde_json::json!(seq));
            seq += 1;
            obj.insert("value".to_owned(), val.clone());
            if let Some(rev) = &revision {
                obj.insert("revision".to_owned(), serde_json::json!(rev));
            }
            apply_undo_token_policy(&mut obj, undo_token.as_deref(), expose_undo_token);
            emit_jsonl(&serde_json::Value::Object(obj))?;
        }
        for art in &artifacts {
            let val = serde_json::json!({
                "kind": "artifact",
                "job_id": job_id,
                "seq": seq,
                "artifact_id": art.artifact_id,
                "media_type": art.media_type,
                "byte_len": art.byte_len,
            });
            seq += 1;
            emit_jsonl(&val)?;
        }
        if let Some(JobStatusProto::AwaitingApproval {
            approval_id,
            summary,
        }) = &final_status
        {
            let val = serde_json::json!({
                "kind": "awaiting_approval",
                "job_id": job_id,
                "seq": seq,
                "approval_id": approval_id,
                "summary": summary,
            });
            emit_jsonl(&val)?;
        } else if let Some(status) = &final_status {
            let val = serde_json::json!({
                "kind": "terminal",
                "job_id": job_id,
                "seq": seq,
                "status": status,
            });
            emit_jsonl(&val)?;
        }
    }

    if needs_stream {
        let attach_req = JobAttachRequest::new(
            SessionId(profile.session_id.clone()),
            profile.cap_token.clone(),
            job_id.clone(),
        )
        .with_from_offset(from_offset);
        let attach_fut = client.attach_job_events_stream(&attach_req);
        let mut stream = match deadline {
            Some((secs, at)) => match tokio::time::timeout_at(at, attach_fut).await {
                Ok(Ok(s)) => s,
                Ok(Err(err)) if is_unauthorized(&err) => {
                    return Err(Box::new(SessionExpiredError::from_client_error(
                        err,
                        "session expired or unauthorized",
                    )));
                }
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => {
                    return Err(Box::new(TimeoutError {
                        secs,
                        operation: "job.attach",
                    }));
                }
            },
            None => match attach_fut.await {
                Ok(s) => s,
                Err(err) if is_unauthorized(&err) => {
                    return Err(Box::new(SessionExpiredError::from_client_error(
                        err,
                        "session expired or unauthorized",
                    )));
                }
                Err(err) => return Err(err.into()),
            },
        };

        loop {
            let next_res = match deadline {
                Some((secs, at)) => match tokio::time::timeout_at(at, stream.next_event()).await {
                    Ok(res) => res,
                    Err(_) => {
                        return Err(Box::new(TimeoutError {
                            secs,
                            operation: "job.attach",
                        }));
                    }
                },
                None => stream.next_event().await,
            };
            let Some(frame) = next_res? else {
                break;
            };
            if jsonl {
                emit_jsonl(&job_event_frame_to_json(&frame, expose_undo_token)?)?;
            }
            match frame {
                JobEventFrame::Log { data, .. } => {
                    let bytes = STANDARD
                        .decode(&data)
                        .map_err(|e| format!("job {} sent unreadable output: {e}", job_id.0))?;
                    logs.extend_from_slice(&bytes);
                }
                JobEventFrame::Result {
                    value,
                    revision: frame_rev,
                    undo_token: frame_undo,
                    ..
                } => {
                    result_value = Some(value);
                    if frame_rev.is_some() {
                        revision = frame_rev;
                    }
                    if frame_undo.is_some() {
                        undo_token = frame_undo;
                    }
                }
                JobEventFrame::Artifact {
                    artifact_id,
                    media_type,
                    byte_len,
                    ..
                } => {
                    if !artifacts.iter().any(|a| a.artifact_id == artifact_id) {
                        artifacts.push(axp_proto::ArtifactRef::new(
                            artifact_id,
                            media_type,
                            byte_len,
                        ));
                    }
                }
                JobEventFrame::AwaitingApproval {
                    approval_id,
                    summary,
                    ..
                } => {
                    if skip_approval_id == Some(approval_id.as_str()) {
                        continue;
                    }
                    if skip_approval_id.is_some() && !wait_approval {
                        let status_req = JobStatusRequest::new(
                            SessionId(profile.session_id.clone()),
                            profile.cap_token.clone(),
                            job_id.clone(),
                        );
                        let status_resp = match deadline {
                            Some((secs, at)) => {
                                match tokio::time::timeout_at(at, client.job_status(&status_req))
                                    .await
                                {
                                    Ok(res) => res?,
                                    Err(_) => {
                                        return Err(Box::new(TimeoutError {
                                            secs,
                                            operation: "job.status",
                                        }));
                                    }
                                }
                            }
                            None => client.job_status(&status_req).await?,
                        };
                        let still_awaiting = matches!(
                            &status_resp.status,
                            JobStatusProto::AwaitingApproval {
                                approval_id: cur,
                                ..
                            } if cur == &approval_id
                        );
                        if !still_awaiting {
                            continue;
                        }
                    }
                    if wait_approval {
                        if !silent_approval
                            && last_notified_approval_id.as_deref() != Some(approval_id.as_str())
                        {
                            eprintln!(
                                "{}",
                                format_awaiting_approval_notice(
                                    &job_id.0,
                                    &approval_id,
                                    &summary,
                                    profile_name
                                )
                            );
                            last_notified_approval_id = Some(approval_id);
                        }
                        continue;
                    }
                    final_status = Some(JobStatusProto::AwaitingApproval {
                        approval_id,
                        summary,
                    });
                    break;
                }
                JobEventFrame::Terminal { status, .. } => {
                    final_status = Some(status);
                    break;
                }
                _ => {}
            }
        }
    }

    if let Some(JobStatusProto::AwaitingApproval {
        approval_id,
        summary,
    }) = &final_status
    {
        if json && !jsonl {
            let mut obj = serde_json::Map::new();
            obj.insert("job_id".to_owned(), serde_json::json!(job_id));
            obj.insert("status".to_owned(), serde_json::json!(final_status));
            obj.insert("approval_id".to_owned(), serde_json::json!(approval_id));
            obj.insert("summary".to_owned(), serde_json::json!(summary));
            obj.insert("result".to_owned(), serde_json::json!(result_value));
            if let Some(rev) = &revision {
                obj.insert("revision".to_owned(), serde_json::json!(rev));
            }
            apply_undo_token_policy(&mut obj, undo_token.as_deref(), expose_undo_token);
            obj.insert("artifacts".to_owned(), serde_json::json!(artifacts));
            obj.insert(
                "logs".to_owned(),
                serde_json::json!(String::from_utf8_lossy(&logs)),
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::Value::Object(obj))?
            );
        } else if !jsonl {
            if !logs.is_empty() {
                print!("{}", String::from_utf8_lossy(&logs));
            }
            for art in &artifacts {
                println!(
                    "artifact: {} ({}, {} bytes)",
                    art.artifact_id, art.media_type, art.byte_len
                );
            }
        }
        return Err(JobAwaitingApproval {
            job_id: job_id.0,
            approval_id: approval_id.clone(),
            summary: summary.clone(),
            profile_name: profile_name.map(str::to_owned),
            silent: silent_approval,
        }
        .into());
    }

    if json && !jsonl {
        let mut obj = serde_json::Map::new();
        obj.insert("job_id".to_owned(), serde_json::json!(job_id));
        obj.insert("status".to_owned(), serde_json::json!(final_status));
        obj.insert("result".to_owned(), serde_json::json!(result_value));
        if let Some(rev) = &revision {
            obj.insert("revision".to_owned(), serde_json::json!(rev));
        }
        apply_undo_token_policy(&mut obj, undo_token.as_deref(), expose_undo_token);
        obj.insert("artifacts".to_owned(), serde_json::json!(artifacts));
        obj.insert(
            "logs".to_owned(),
            serde_json::json!(String::from_utf8_lossy(&logs)),
        );
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::Value::Object(obj))?
        );
    } else if !jsonl {
        if !logs.is_empty() {
            print!("{}", String::from_utf8_lossy(&logs));
        }
        if let Some(val) = &result_value {
            println!("{}", serde_json::to_string_pretty(val)?);
        }
        if let Some(rev) = &revision {
            eprintln!("revision: {rev}");
        }
        if undo_token.is_some() {
            if expose_undo_token {
                eprintln!("undo_token: {}", undo_token.as_deref().unwrap_or_default());
            } else {
                eprintln!("undo_token_present: true");
            }
        }
        for art in &artifacts {
            println!(
                "artifact: {} ({}, {} bytes)",
                art.artifact_id, art.media_type, art.byte_len
            );
        }
    }

    match final_status {
        Some(JobStatusProto::Exited { code: 0 }) => Ok(()),
        Some(JobStatusProto::Exited { code }) => Err(JobExited {
            job_id: job_id.0,
            code,
        }
        .into()),
        Some(JobStatusProto::Failed { reason, .. }) => {
            Err(format!("job {} failed: {reason}", job_id.0).into())
        }
        Some(JobStatusProto::Killed) => Err(format!("job {} was killed", job_id.0).into()),
        Some(JobStatusProto::Interrupted) => {
            Err(format!("job {} was interrupted with unknown outcome", job_id.0).into())
        }
        other => Err(format!("job {} ended in unexpected state: {other:?}", job_id.0).into()),
    }
}
