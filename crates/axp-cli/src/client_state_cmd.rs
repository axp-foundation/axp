//! Client subcommands under `axp state` (`list`, `read`, `read-batch`, `watch`, `snapshot`, `diff`).

use axp_proto::{SessionId, StateListRequest, StateReadRequest, StateSubscribeRequest};

use crate::client_cmd::{
    ClientOpts, ProfileArg, SavedProfile, client_from_profile, is_unauthorized, load_profile,
    resolve_profile_name, try_reopen_local_profile,
};
use crate::client_error::{SessionExpiredError, resolve_timeout, with_timeout};
use crate::client_job_cmd::emit_jsonl;

pub use crate::client_state_diff::{StateDiffArgs, StateSnapshotArgs, state_diff, state_snapshot};

/// Arguments for `axp state list`.
#[derive(Debug, clap::Args)]
pub struct StateListArgs {
    /// Optional URI prefix filter.
    #[arg(long = "prefix", value_name = "PREFIX")]
    pub prefix: Option<String>,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp state read`.
#[derive(Debug, clap::Args)]
pub struct StateReadArgs {
    /// State entry URI to read.
    pub uri: String,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp state read-batch`.
#[derive(Debug, clap::Args)]
pub struct StateReadBatchArgs {
    /// State entry URIs to read in one batch.
    #[arg(required = true)]
    pub uris: Vec<String>,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp state watch`.
#[derive(Debug, clap::Args)]
pub struct StateWatchArgs {
    /// Optional URI prefix filter.
    #[arg(long = "prefix", value_name = "PREFIX")]
    pub prefix: Option<String>,

    /// Inclusive sequence cursor to resume from (default `0`).
    #[arg(long = "from-seq", value_name = "N")]
    pub from_seq: Option<u64>,

    /// Stop cleanly after receiving `N` events.
    #[arg(long = "limit", value_name = "N")]
    pub limit: Option<usize>,

    /// Stream each state change event as one JSON object per line.
    #[arg(long = "jsonl")]
    pub jsonl: bool,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Execute `axp state list`.
pub async fn state_list(args: StateListArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        let mut req = StateListRequest::new(SessionId(p.session_id.clone()), p.cap_token.clone());
        if let Some(prefix) = &args.prefix {
            req = req.with_prefix(prefix.clone());
        }
        req
    };

    let resp = match with_timeout(
        args.client_opts.timeout_secs,
        "state.list",
        client.list_state(&make_req(&profile)),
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
                        "state.list",
                        client.list_state(&make_req(&profile)),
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
        println!("(no state entries)");
    } else {
        for entry in &resp.entries {
            println!(
                "{} (rev={}, content_type={})",
                entry.uri, entry.revision, entry.content_type
            );
        }
    }
    Ok(())
}

/// Execute `axp state read`.
pub async fn state_read(args: StateReadArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        StateReadRequest::new(
            SessionId(p.session_id.clone()),
            p.cap_token.clone(),
            args.uri.clone(),
        )
    };

    let entry = match with_timeout(
        args.client_opts.timeout_secs,
        "state.read",
        client.read_state(&make_req(&profile)),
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
                        "state.read",
                        client.read_state(&make_req(&profile)),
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

    println!("{}", serde_json::to_string_pretty(&entry)?);
    Ok(())
}

/// Execute `axp state read-batch`.
pub async fn state_read_batch(args: StateReadBatchArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let resp = match with_timeout(
        args.client_opts.timeout_secs,
        "state.read_batch",
        client.read_state_batch(
            &SessionId(profile.session_id.clone()),
            &profile.cap_token,
            args.uris.clone(),
        ),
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
                        "state.read_batch",
                        client.read_state_batch(
                            &SessionId(profile.session_id.clone()),
                            &profile.cap_token,
                            args.uris.clone(),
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

    println!("{}", serde_json::to_string_pretty(&resp)?);
    Ok(())
}

/// Execute `axp state watch`.
pub async fn state_watch(args: StateWatchArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let deadline = resolve_timeout(args.client_opts.timeout_secs)?
        .map(|dur| tokio::time::Instant::now() + dur);

    if args.limit == Some(0) {
        if args.json && !args.jsonl {
            println!("[]");
        }
        return Ok(());
    }

    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        let mut req =
            StateSubscribeRequest::new(SessionId(p.session_id.clone()), p.cap_token.clone());
        if let Some(prefix) = &args.prefix {
            req = req.with_prefix(prefix.clone());
        }
        if let Some(from_seq) = args.from_seq {
            req = req.with_from_seq(from_seq);
        }
        req
    };

    let mut stream = match open_state_stream(&client, &make_req(&profile), deadline).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            if args.json && !args.jsonl {
                println!("[]");
            }
            return Ok(());
        }
        Err(err) => {
            if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                && is_unauthorized(client_err)
            {
                if !args.client_opts.strict_session
                    && args.from_seq.is_none_or(|seq| seq == 0)
                    && let Some((new_client, new_profile)) =
                        try_reopen_local_profile(&profile, profile_name.as_deref()).await?
                {
                    client = new_client;
                    profile = new_profile;
                    match open_state_stream(&client, &make_req(&profile), deadline).await? {
                        Some(s) => s,
                        None => {
                            if args.json && !args.jsonl {
                                println!("[]");
                            }
                            return Ok(());
                        }
                    }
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

    let collect_json_array = args.json
        && !args.jsonl
        && (args.limit.is_some() || args.client_opts.timeout_secs.is_some());
    let mut collected: Vec<axp_proto::StateChangeEvent> = Vec::new();
    let mut received = 0usize;

    loop {
        if args.limit.is_some_and(|max| received >= max) {
            break;
        }
        let next_res = match deadline {
            Some(at) => match tokio::time::timeout_at(at, stream.next_event()).await {
                Ok(res) => res,
                Err(_) => break, // Clean timeout exit for `state watch`.
            },
            None => stream.next_event().await,
        };
        let Some(event) = next_res? else {
            break;
        };
        received += 1;
        if collect_json_array {
            collected.push(event);
        } else if args.jsonl || args.json {
            emit_jsonl(&serde_json::to_value(&event)?)?;
        } else {
            println!(
                "seq={} uri={} rev={} kind={:?}",
                event.seq, event.uri, event.revision, event.kind
            );
        }
    }

    if collect_json_array {
        println!("{}", serde_json::to_string_pretty(&collected)?);
    }
    Ok(())
}

async fn open_state_stream(
    client: &axp_client::Client,
    req: &StateSubscribeRequest,
    deadline: Option<tokio::time::Instant>,
) -> Result<Option<axp_client::StateSubscription>, Box<dyn std::error::Error>> {
    match deadline {
        Some(at) => match tokio::time::timeout_at(at, client.subscribe_state(req)).await {
            Ok(Ok(stream)) => Ok(Some(stream)),
            Ok(Err(err)) => Err(err.into()),
            Err(_) => Ok(None),
        },
        None => client
            .subscribe_state(req)
            .await
            .map(Some)
            .map_err(Into::into),
    }
}
