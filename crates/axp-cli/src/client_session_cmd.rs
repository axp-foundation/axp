//! CLI subcommands for `discover`, `session` (`info`, `audit`, `delegate`), and `describe-batch`.

use std::path::PathBuf;

use axp_client::Client;
use axp_proto::{Capability, ResourceRef, SessionAuditRequest, SessionDelegateRequest, SessionId};

use crate::client_cmd::{
    ClientOpts, ProfileArg, SavedProfile, check_transport_security, client_from_profile,
    is_unauthorized, load_profile, resolve_profile_name, save_profile, try_reopen_local_profile,
    validate_profile_name,
};
use crate::client_error::{CliUsageError, SessionExpiredError, with_timeout};

/// Arguments for `axp discover`.
#[derive(Debug, clap::Args)]
pub struct DiscoverArgs {
    /// Remote or loopback AXP endpoint URL (e.g. `https://example.com/axp` or `unix:///path/to/axp.sock`).
    #[arg(value_name = "URL", conflicts_with = "local")]
    #[cfg_attr(unix, arg(conflicts_with = "socket"))]
    pub url: Option<String>,

    /// Discover a running local AXP app from the run directory.
    #[arg(long = "local", value_name = "APP", conflicts_with = "url")]
    #[cfg_attr(unix, arg(conflicts_with = "socket"))]
    pub local: Option<String>,

    /// Discover an AXP server listening on a Unix domain socket.
    #[cfg(unix)]
    #[arg(
        long = "socket",
        value_name = "PATH",
        conflicts_with_all = ["url", "local"]
    )]
    pub socket: Option<PathBuf>,

    /// Explicit opt-in to allow cleartext `http://` for non-loopback hosts.
    #[arg(long = "allow-insecure-http")]
    pub allow_insecure_http: bool,

    /// Optional request timeout in seconds.
    #[arg(long = "timeout", value_name = "SECS")]
    pub timeout_secs: Option<u64>,

    /// Emit raw JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

/// Subcommands under `axp session`.
#[derive(Debug, clap::Subcommand)]
pub enum SessionCommand {
    /// Display negotiated metadata for the active saved session (never prints `cap_token`).
    Info(SessionInfoArgs),
    /// Fetch audit events for the active session.
    Audit(SessionAuditArgs),
    /// Delegate an attenuated child session from the active session.
    Delegate(SessionDelegateArgs),
}

/// Arguments for `axp session info`.
#[derive(Debug, clap::Args)]
pub struct SessionInfoArgs {
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,
}

/// Arguments for `axp session audit`.
#[derive(Debug, clap::Args)]
pub struct SessionAuditArgs {
    /// Return only events with `seq` strictly greater than `N`.
    #[arg(long = "after-seq", value_name = "N")]
    pub after_seq: Option<u64>,

    /// Maximum number of audit events to return.
    #[arg(long = "limit", value_name = "N")]
    pub limit: Option<u64>,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp session delegate`.
#[derive(Debug, clap::Args)]
pub struct SessionDelegateArgs {
    /// Capability grant for the delegated child session (repeatable).
    #[arg(long = "capability", value_name = "CAP")]
    pub capabilities: Vec<String>,

    /// Attenuated resource reference as `<kind:id>` (repeatable).
    #[arg(long = "resource", value_name = "kind:id")]
    pub resources: Vec<String>,

    /// Optional lifetime in seconds from delegation time.
    #[arg(long = "ttl-secs", value_name = "N")]
    pub ttl_secs: Option<u64>,

    /// Request in-process provider execution on the delegated child session.
    #[arg(long = "allow-in-process-providers")]
    pub allow_in_process_providers: bool,

    /// Save the delegated child session into a named CLI profile.
    #[arg(long = "save-profile", value_name = "NAME", value_parser = validate_profile_name)]
    pub save_profile: Option<String>,

    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp describe-batch`.
#[derive(Debug, clap::Args)]
pub struct DescribeBatchArgs {
    /// Capability names to inspect in one batch.
    #[arg(required = true)]
    pub names: Vec<String>,

    /// Emit raw JSON output.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

fn parse_resource_ref(raw: &str) -> Result<ResourceRef, CliUsageError> {
    let Some((kind, id)) = raw.split_once(':') else {
        return Err(CliUsageError(format!(
            "invalid --resource `{raw}`: expected `<kind:id>`"
        )));
    };
    let kind = kind.trim();
    let id = id.trim();
    if kind.is_empty() || id.is_empty() {
        return Err(CliUsageError(format!(
            "invalid --resource `{raw}`: both kind and id must be non-empty"
        )));
    }
    Ok(ResourceRef::new(kind, id))
}

/// Execute `axp discover`.
pub async fn discover(args: DiscoverArgs) -> Result<(), Box<dyn std::error::Error>> {
    let (client, url) = if let Some(app) = &args.local {
        let conn = Client::connect_local(app)?;
        (conn.client, conn.manifest.url)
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
            (Client::new_unix(&sock)?, format!("unix://{sock_str}"))
        } else if let Some(url) = &args.url {
            check_transport_security(url, args.allow_insecure_http).map_err(CliUsageError)?;
            (Client::new(url)?, url.clone())
        } else {
            unreachable!("resolved_socket is Some when url is None")
        }

        #[cfg(not(unix))]
        if let Some(url) = &args.url {
            check_transport_security(url, args.allow_insecure_http).map_err(CliUsageError)?;
            (Client::new(url)?, url.clone())
        } else {
            return Err(CliUsageError("provide either <URL> or --local <APP>".to_owned()).into());
        }
    };

    let doc = with_timeout(args.timeout_secs, "discover", client.discover()).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        println!("{} (AXP {}) at {url}", doc.title, doc.protocol_version);
        if !doc.summary.is_empty() {
            println!("{}", doc.summary);
        }
        if !doc.supported_versions.is_empty() {
            println!("supported_versions: {}", doc.supported_versions.join(", "));
        }
    }
    Ok(())
}

/// Execute `axp session info`.
pub async fn session_info(args: SessionInfoArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let profile = load_profile(profile_name.as_deref())?;

    let payload = serde_json::json!({
        "session_id": profile.session_id,
        "url": profile.url,
        "protocol_version": profile.protocol_version,
        "host_id": profile.host_id,
        "granted_tier": profile.granted_tier,
        "resources": profile.resources,
        "profiles": profile.profiles,
        "grants": profile.grants,
        "lifecycle": profile.lifecycle,
    });

    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("session_id: {}", profile.session_id);
        println!("url: {}", profile.url);
        if let Some(ver) = &profile.protocol_version {
            println!("protocol_version: {ver}");
        }
        if let Some(host_id) = &profile.host_id {
            println!("host_id: {host_id}");
        }
        if let Some(tier) = &profile.granted_tier {
            println!("granted_tier: {}", tier.as_str());
        }
        if let Some(resources) = &profile.resources {
            println!("resources: {}", serde_json::to_string(resources)?);
        }
        if let Some(profiles) = &profile.profiles {
            println!("profiles: {}", serde_json::to_string(profiles)?);
        }
        if let Some(grants) = &profile.grants {
            println!("grants: {}", serde_json::to_string(grants)?);
        }
        if let Some(lifecycle) = &profile.lifecycle {
            println!("lifecycle: {}", serde_json::to_string(lifecycle)?);
        }
    }
    Ok(())
}

/// Execute `axp session audit`.
pub async fn session_audit(args: SessionAuditArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let make_req = |p: &SavedProfile| {
        let mut req =
            SessionAuditRequest::new(SessionId(p.session_id.clone()), p.cap_token.clone());
        if let Some(after_seq) = args.after_seq {
            req = req.with_after_seq(after_seq);
        }
        if let Some(limit) = args.limit {
            req = req.with_limit(limit);
        }
        req
    };

    let resp = match with_timeout(
        args.client_opts.timeout_secs,
        "session.audit",
        client.session_audit(&make_req(&profile)),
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
                        "session.audit",
                        client.session_audit(&make_req(&profile)),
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
    } else if resp.events.is_empty() {
        println!("(no audit events)");
    } else {
        for event in &resp.events {
            println!("{}", serde_json::to_string(event)?);
        }
        if resp.truncated {
            println!("truncated: true");
        }
        if resp.has_more {
            println!("has_more: true");
        }
    }
    Ok(())
}

/// Execute `axp session delegate`.
pub async fn session_delegate(args: SessionDelegateArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let resources: Option<Vec<ResourceRef>> = if args.resources.is_empty() {
        None
    } else {
        Some(
            args.resources
                .iter()
                .map(|r| parse_resource_ref(r))
                .collect::<Result<Vec<_>, _>>()?,
        )
    };
    let capabilities: Vec<Capability> = args.capabilities.iter().cloned().map(Capability).collect();

    let profile = load_profile(profile_name.as_deref())?;
    let client = client_from_profile(&profile)?;

    let mut req = SessionDelegateRequest::new(
        SessionId(profile.session_id.clone()),
        profile.cap_token.clone(),
    )
    .with_capabilities(capabilities.clone());
    if let Some(ttl) = args.ttl_secs {
        req = req.with_ttl_secs(ttl);
    }
    if args.allow_in_process_providers {
        req = req.with_allow_in_process_providers(true);
    }
    if let Some(res) = resources {
        req = req.with_resources(res);
    }

    // Never silently reopen a local profile on Unauthorized: delegation belongs to the parent session.
    let resp = match with_timeout(
        args.client_opts.timeout_secs,
        "session.delegate",
        client.delegate_session(&req),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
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
    };

    if let Some(save_name) = args.save_profile.as_deref() {
        let workspace = resp
            .resources
            .as_ref()
            .and_then(|list| {
                list.iter()
                    .find(|r| r.kind == "workspace")
                    .map(|r| r.id.clone())
            })
            .or_else(|| profile.workspace.clone());
        let child_profile = SavedProfile {
            url: profile.url.clone(),
            session_id: resp.session_id.0.clone(),
            cap_token: resp.cap_token.clone(),
            protocol_version: profile.protocol_version.clone(),
            local_app: profile.local_app.clone(),
            workspace,
            sandbox_tier: Some(resp.granted_tier),
            capabilities: Some(capabilities),
            granted_tier: Some(resp.granted_tier),
            host_id: profile.host_id.clone(),
            resources: resp.resources.clone(),
            profiles: profile.profiles.clone(),
            grants: resp.grants.clone(),
            lifecycle: None,
        };
        save_profile(&child_profile, Some(save_name))?;
    }

    let mut payload = serde_json::json!({
        "session_id": resp.session_id,
        "granted_tier": resp.granted_tier,
        "cap_token_present": true,
        "resources": resp.resources,
        "grants": resp.grants,
    });
    if let Some(save_name) = &args.save_profile {
        payload["saved_profile"] = serde_json::Value::String(save_name.clone());
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "Delegated child session {} ({})",
            resp.session_id.0,
            resp.granted_tier.as_str()
        );
        if let Some(save_name) = &args.save_profile {
            println!("Saved to profile: {save_name}");
        }
    }
    Ok(())
}

/// Execute `axp describe-batch`.
pub async fn describe_batch(args: DescribeBatchArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut profile = load_profile(profile_name.as_deref())?;
    let mut client = client_from_profile(&profile)?;

    let resp = match with_timeout(
        args.client_opts.timeout_secs,
        "axp.describe_batch",
        client.describe_batch(
            &SessionId(profile.session_id.clone()),
            &profile.cap_token,
            args.names.clone(),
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
                        "axp.describe_batch",
                        client.describe_batch(
                            &SessionId(profile.session_id.clone()),
                            &profile.cap_token,
                            args.names.clone(),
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
