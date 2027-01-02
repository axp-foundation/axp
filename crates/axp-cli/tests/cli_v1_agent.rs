use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axp_core::{AxpRuntime, InProcessOutput, InProcessProvider, ProviderRegistry};
use axp_proto::{Capability, CapabilityAnnotations};
use axp_transport::{AppState, ServerPolicy, serve_with_shutdown};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const BIN: &str = env!("CARGO_BIN_EXE_axp");

struct TestServer {
    base_url: String,
    runtime: AxpRuntime,
    shutdown: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start() -> Self {
        let rev_counter = Arc::new(AtomicU64::new(0));
        let rev_counter_mutate = Arc::clone(&rev_counter);

        let provider = InProcessProvider::builder("ops")
            .capability_with_meta(
                "mutate",
                "Mutate workspace state and return revision and undo token",
                "mutate(label?: string): object",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "label": { "type": "string" }
                    },
                    "additionalProperties": false
                }),
                None,
                Some(CapabilityAnnotations::new().with_destructive(false)),
                move |params, ctx| {
                    let rev_counter = Arc::clone(&rev_counter_mutate);
                    Box::pin(async move {
                        let label = params
                            .get("label")
                            .and_then(|v| v.as_str())
                            .unwrap_or("default");
                        if ctx.dry_run {
                            return InProcessOutput::json(&serde_json::json!({
                                "dry_run": true,
                                "label": label,
                            }));
                        }
                        let n = rev_counter.fetch_add(1, Ordering::SeqCst) + 1;
                        Ok(InProcessOutput::json(&serde_json::json!({
                            "mutated": true,
                            "label": label,
                            "seq": n,
                        }))?
                        .with_revision(format!("rev_{n}"))
                        .with_undo_token(format!("undo-secret-{n}")))
                    })
                },
            )
            .capability(
                "delayed",
                "Return a result after a short delay for streaming tests",
                "delayed(): object",
                serde_json::json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                |_params, _ctx| {
                    Box::pin(async move {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        Ok(InProcessOutput::json(&serde_json::json!({
                            "delayed": true,
                        }))?
                        .with_revision("rev_stream")
                        .with_undo_token("undo-stream-secret"))
                    })
                },
            )
            .capability(
                "slow",
                "Sleep until cancelled for job lifecycle tests",
                "slow(): object",
                serde_json::json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                |_params, _ctx| {
                    Box::pin(async move {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        InProcessOutput::json(&serde_json::json!({ "slow": true }))
                    })
                },
            )
            .capability_with_meta(
                "gated",
                "Action requiring approval",
                "gated(): object",
                serde_json::json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                None,
                Some(CapabilityAnnotations::new().with_requires_approval(true)),
                |_params, _ctx| {
                    Box::pin(
                        async move { InProcessOutput::json(&serde_json::json!({ "gated": true })) },
                    )
                },
            )
            .build()
            .expect("build provider");

        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(provider)).expect("register");
        let runtime = AxpRuntime::with_registry(registry);
        runtime.state().set(
            "state://app/a",
            "application/json",
            serde_json::json!({ "name": "alpha" }),
        );
        runtime.state().set(
            "state://app/b",
            "application/json",
            serde_json::json!({ "name": "beta" }),
        );

        let state = AppState::with_runtime(runtime.clone())
            .try_with_policy(
                ServerPolicy::default()
                    .with_allow_dev_none(true)
                    .with_allow_in_process_providers(true)
                    .with_title("Agent CLI Test Server")
                    .expect("title")
                    .with_summary("AXP 1.0 test endpoint")
                    .expect("summary")
                    .with_approve_capabilities_wire([Capability("tool:gated".to_owned())])
                    .expect("approve capabilities"),
            )
            .expect("valid policy");

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = serve_with_shutdown(listener, state, async move {
                let _ = rx.await;
            })
            .await;
        });
        Self {
            base_url: format!("http://{addr}"),
            runtime,
            shutdown: Some(tx),
            handle,
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = self.handle.await;
    }
}

fn axp_cmd(state_dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("AXP_CLI_STATE_DIR", state_dir)
        .env_remove("AXP_PROFILE")
        .output()
        .expect("spawn axp binary")
}

fn run_json(state_dir: &Path, args: &[&str]) -> serde_json::Value {
    let out = axp_cmd(state_dir, args);
    assert!(
        out.status.success(),
        "axp {:?} failed (status={:?})\nstdout={}\nstderr={}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON stdout")
}

#[tokio::test(flavor = "multi_thread")]
async fn v1_discover_session_describe_batch_and_state_commands() {
    let server = TestServer::start().await;
    let state_dir = tempfile::tempdir().expect("state dir");
    let workspace = tempfile::tempdir().expect("workspace dir");
    let ws = workspace.path().to_str().expect("utf8 ws");

    // 1. discover
    let disc = run_json(state_dir.path(), &["discover", &server.base_url, "--json"]);
    assert_eq!(disc["protocol"], "axp");
    assert_eq!(disc["title"], "Agent CLI Test Server");
    assert_eq!(disc["summary"], "AXP 1.0 test endpoint");

    // 2. connect + session info (saves negotiated metadata, never leaks cap_token)
    let conn = run_json(
        state_dir.path(),
        &[
            "connect",
            &server.base_url,
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--capability",
            "tool:mutate",
            "--capability",
            "tool:delayed",
            "--capability",
            "tool:slow",
            "--capability",
            "tool:gated",
            "--capability",
            "artifact.read(*)",
            "--json",
        ],
    );
    let session_id = conn["session_id"].as_str().expect("session_id").to_owned();

    let saved_raw =
        std::fs::read_to_string(state_dir.path().join("profile.json")).expect("read profile");
    let saved_json: serde_json::Value = serde_json::from_str(&saved_raw).expect("profile json");
    let parent_cap_token = saved_json["cap_token"]
        .as_str()
        .expect("cap_token in profile")
        .to_owned();
    assert!(saved_json.get("granted_tier").is_some());

    let info = run_json(state_dir.path(), &["session", "info", "--json"]);
    assert_eq!(info["session_id"], session_id);
    assert_eq!(info["url"], server.base_url);
    assert_eq!(info["granted_tier"], "dev-none");
    assert!(info.get("cap_token").is_none());
    assert!(
        !serde_json::to_string(&info)
            .expect("serialize info")
            .contains(&parent_cap_token)
    );

    // 3. session audit
    let audit = run_json(
        state_dir.path(),
        &[
            "session",
            "audit",
            "--after-seq",
            "0",
            "--limit",
            "10",
            "--strict-session",
            "--timeout",
            "5",
            "--json",
        ],
    );
    assert!(audit["events"].is_array());

    // 4. session delegate --save-profile (redacts cap_token in output)
    let delegated = run_json(
        state_dir.path(),
        &[
            "session",
            "delegate",
            "--capability",
            "tool:mutate",
            "--resource",
            &format!("workspace:{ws}"),
            "--ttl-secs",
            "120",
            "--allow-in-process-providers",
            "--save-profile",
            "child",
            "--json",
        ],
    );
    assert_eq!(delegated["cap_token_present"], true);
    assert!(delegated.get("cap_token").is_none());
    assert_eq!(delegated["saved_profile"], "child");
    let child_session_id = delegated["session_id"]
        .as_str()
        .expect("child session_id")
        .to_owned();
    let child_info = run_json(
        state_dir.path(),
        &["session", "info", "--profile", "child", "--json"],
    );
    assert_eq!(child_info["session_id"], child_session_id);
    assert!(child_info.get("cap_token").is_none());

    // 5. describe-batch
    let batch = run_json(
        state_dir.path(),
        &["describe-batch", "mutate", "delayed", "--json"],
    );
    assert_eq!(
        batch["capabilities"]
            .as_object()
            .expect("capabilities map")
            .len(),
        2
    );

    // 6. state list / read / read-batch / watch --limit 1
    let list = run_json(
        state_dir.path(),
        &["state", "list", "--prefix", "state://app/", "--json"],
    );
    assert_eq!(list["entries"].as_array().expect("entries").len(), 2);

    let entry_a = run_json(
        state_dir.path(),
        &["state", "read", "state://app/a", "--json"],
    );
    assert_eq!(entry_a["value"]["name"], "alpha");

    let read_batch = run_json(
        state_dir.path(),
        &[
            "state",
            "read-batch",
            "state://app/a",
            "state://app/b",
            "--json",
        ],
    );
    assert_eq!(
        read_batch["entries"]
            .as_object()
            .expect("entries map")
            .len(),
        2
    );

    let watch = run_json(
        state_dir.path(),
        &[
            "state",
            "watch",
            "--prefix",
            "state://app/",
            "--from-seq",
            "0",
            "--limit",
            "1",
            "--timeout",
            "5",
            "--json",
        ],
    );
    assert_eq!(watch.as_array().expect("watch array").len(), 1);
    assert_eq!(watch[0]["uri"], "state://app/a");

    // Ensure runtime stays referenced until end.
    let _ = server.runtime.state().list(Some("state://app/"));
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v1_run_metadata_redaction_job_lifecycle_and_artifacts() {
    let server = TestServer::start().await;
    let state_dir = tempfile::tempdir().expect("state dir");
    let workspace = tempfile::tempdir().expect("workspace dir");
    let ws = workspace.path().to_str().expect("utf8 ws");

    let _ = run_json(
        state_dir.path(),
        &[
            "connect",
            &server.base_url,
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--capability",
            "tool:mutate",
            "--capability",
            "tool:delayed",
            "--capability",
            "tool:slow",
            "--capability",
            "tool:gated",
            "--capability",
            "artifact.read(*)",
            "--json",
        ],
    );

    // 1. dry-run
    let dry = run_json(
        state_dir.path(),
        &[
            "run",
            "mutate",
            "--params",
            r#"{"label":"dry"}"#,
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(dry["status"]["status"], "exited");
    assert_eq!(dry["result"]["dry_run"], true);

    // 2. inline run preserves revision and redacts undo_token by default
    let first = run_json(
        state_dir.path(),
        &[
            "run",
            "mutate",
            "--params",
            r#"{"label":"first"}"#,
            "--idempotency-key",
            "idem-1",
            "--json",
        ],
    );
    assert_eq!(first["revision"], "rev_1");
    assert_eq!(first["undo_token_present"], true);
    assert!(first.get("undo_token").is_none());
    let first_job_id = first["job_id"].as_str().expect("job_id").to_owned();

    // Replaying with the same idempotency key returns the same job_id.
    let replay = run_json(
        state_dir.path(),
        &[
            "run",
            "mutate",
            "--params",
            r#"{"label":"first"}"#,
            "--idempotency-key",
            "idem-1",
            "--json",
        ],
    );
    assert_eq!(replay["job_id"], first_job_id);

    // 3. expected-revision mismatch fails with structured JSON error on stderr
    let conflict_out = axp_cmd(
        state_dir.path(),
        &[
            "run",
            "mutate",
            "--params",
            r#"{"label":"stale"}"#,
            "--expected-revision",
            "rev_wrong",
            "--json",
        ],
    );
    assert_eq!(conflict_out.status.code(), Some(1));
    let stderr_err: serde_json::Value =
        serde_json::from_slice(&conflict_out.stderr).expect("structured json error on stderr");
    assert_eq!(stderr_err["code"], axp_transport::CONFLICT);
    assert_eq!(stderr_err["kind"], "conflict");
    assert!(stderr_err["message"].is_string());

    // 4. expected-revision match succeeds with --expose-undo-token
    let second = run_json(
        state_dir.path(),
        &[
            "run",
            "mutate",
            "--params",
            r#"{"label":"second"}"#,
            "--expected-revision",
            "rev_1",
            "--expose-undo-token",
            "--json",
        ],
    );
    assert_eq!(second["revision"], "rev_2");
    assert_eq!(second["undo_token_present"], true);
    assert_eq!(second["undo_token"], "undo-secret-2");

    // 5. streaming path (--wait-ms 0 --jsonl) preserves revision and redacts undo_token by default
    let stream_out = axp_cmd(
        state_dir.path(),
        &[
            "run",
            "delayed",
            "--wait-ms",
            "0",
            "--jsonl",
            "--timeout",
            "10",
        ],
    );
    assert!(
        stream_out.status.success(),
        "delayed --jsonl failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&stream_out.stdout),
        String::from_utf8_lossy(&stream_out.stderr),
    );
    let frames: Vec<serde_json::Value> = String::from_utf8(stream_out.stdout)
        .expect("utf8 jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("jsonl line"))
        .collect();
    let result_frame = frames
        .iter()
        .find(|f| f["kind"] == "result")
        .expect("result frame in jsonl");
    assert_eq!(result_frame["revision"], "rev_stream");
    assert_eq!(result_frame["undo_token_present"], true);
    assert!(result_frame.get("undo_token").is_none());
    assert!(frames.iter().any(|f| f["kind"] == "terminal"));

    // 6. streaming path with --expose-undo-token includes raw undo_token
    let stream_exposed = axp_cmd(
        state_dir.path(),
        &[
            "run",
            "delayed",
            "--wait-ms",
            "0",
            "--jsonl",
            "--expose-undo-token",
            "--timeout",
            "10",
        ],
    );
    assert!(stream_exposed.status.success());
    let exposed_frames: Vec<serde_json::Value> = String::from_utf8(stream_exposed.stdout)
        .expect("utf8 jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("jsonl line"))
        .collect();
    let exposed_result = exposed_frames
        .iter()
        .find(|f| f["kind"] == "result")
        .expect("result frame");
    assert_eq!(exposed_result["undo_token"], "undo-stream-secret");

    // 7. --wait-approval --non-interactive exits immediately with 75
    let gated = axp_cmd(
        state_dir.path(),
        &[
            "run",
            "gated",
            "--wait-approval",
            "--non-interactive",
            "--json",
        ],
    );
    assert_eq!(
        gated.status.code(),
        Some(75),
        "expected exit 75\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&gated.stdout),
        String::from_utf8_lossy(&gated.stderr),
    );
    assert!(gated.stderr.is_empty());

    // 8. --detach + job status + job cancel + job attach
    let detached = run_json(
        state_dir.path(),
        &["run", "slow", "--wait-ms", "0", "--detach", "--json"],
    );
    let slow_job_id = detached["job_id"].as_str().expect("slow job_id").to_owned();

    let status = run_json(state_dir.path(), &["job", "status", &slow_job_id, "--json"]);
    assert!(status.get("status").is_some());

    let cancel = run_json(state_dir.path(), &["job", "cancel", &slow_job_id, "--json"]);
    assert_eq!(cancel["ok"], true);

    let attach_out = axp_cmd(
        state_dir.path(),
        &[
            "job",
            "attach",
            &slow_job_id,
            "--from-offset",
            "0",
            "--jsonl",
            "--timeout",
            "5",
        ],
    );
    // Cancelled job finishes in killed state (exit 1) after emitting terminal frame.
    let attach_frames: Vec<serde_json::Value> = String::from_utf8(attach_out.stdout)
        .expect("utf8 attach jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("attach jsonl line"))
        .collect();
    assert!(attach_frames.iter().any(|f| f["kind"] == "terminal"));

    // 9. artifact put + artifact get --range
    let src_file = workspace.path().join("sample.txt");
    std::fs::write(&src_file, b"0123456789abcdef").expect("write sample");
    let put_meta = run_json(
        state_dir.path(),
        &[
            "artifact",
            "put",
            src_file.to_str().expect("utf8 path"),
            "--media-type",
            "text/plain",
            "--filename",
            "sample.txt",
            "--json",
        ],
    );
    let art_id = put_meta["id"].as_str().expect("artifact id").to_owned();
    assert_eq!(put_meta["media_type"], "text/plain");
    assert_eq!(put_meta["byte_len"], 16);

    let out_file = workspace.path().join("slice.bin");
    let get_range = run_json(
        state_dir.path(),
        &[
            "artifact",
            "get",
            &art_id,
            "--range",
            "bytes=4-9",
            "-o",
            out_file.to_str().expect("utf8 path"),
            "--json",
        ],
    );
    assert_eq!(get_range["bytes"], 6);
    assert_eq!(get_range["range"], "bytes=4-9");
    assert_eq!(get_range["sha256_verified"], false);
    assert_eq!(std::fs::read(&out_file).expect("read slice"), b"456789");

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v1_state_snapshot_and_diff_domain_vs_revision_only() {
    let runtime_slot = Arc::new(std::sync::OnceLock::<AxpRuntime>::new());
    let rt_fake = Arc::clone(&runtime_slot);
    let rt_toggle = Arc::clone(&runtime_slot);

    let seq = Arc::new(AtomicU64::new(1));
    let seq_fake = Arc::clone(&seq);
    let seq_toggle = Arc::clone(&seq);

    let provider = InProcessProvider::builder("devices")
        .capability(
            "fake_bump",
            "Bump revision and mutation_seq without changing domain fields",
            "fake_bump(): object",
            serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            move |_params, _ctx| {
                let rt_slot = Arc::clone(&rt_fake);
                let seq = Arc::clone(&seq_fake);
                Box::pin(async move {
                    let rt = rt_slot.get().expect("runtime initialized");
                    let next_seq = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let current = rt
                        .state()
                        .read("state://app/devices/1")
                        .expect("device 1 exists");
                    let mut val = current.value;
                    val["mutation_seq"] = serde_json::json!(next_seq);
                    rt.state()
                        .set("state://app/devices/1", "application/json", val);
                    InProcessOutput::json(
                        &serde_json::json!({ "bumped": true, "mutation_seq": next_seq }),
                    )
                })
            },
        )
        .capability(
            "toggle_device",
            "Flip device 1 paused field without touching device 2",
            "toggle_device(): object",
            serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            move |_params, _ctx| {
                let rt_slot = Arc::clone(&rt_toggle);
                let seq = Arc::clone(&seq_toggle);
                Box::pin(async move {
                    let rt = rt_slot.get().expect("runtime initialized");
                    let next_seq = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let current = rt
                        .state()
                        .read("state://app/devices/1")
                        .expect("device 1 exists");
                    let paused = current.value["paused"].as_bool().unwrap_or(false);
                    let mut val = current.value;
                    val["paused"] = serde_json::json!(!paused);
                    val["mutation_seq"] = serde_json::json!(next_seq);
                    rt.state()
                        .set("state://app/devices/1", "application/json", val);
                    InProcessOutput::json(&serde_json::json!({
                        "paused": !paused,
                        "mutation_seq": next_seq,
                    }))
                })
            },
        )
        .build()
        .expect("build provider");

    let mut registry = ProviderRegistry::new();
    registry.register(Arc::new(provider)).expect("register");
    let runtime = AxpRuntime::with_registry(registry);
    runtime.state().set(
        "state://app/devices/1",
        "application/json",
        serde_json::json!({ "paused": false, "mutation_seq": 1 }),
    );
    runtime.state().set(
        "state://app/devices/2",
        "application/json",
        serde_json::json!({ "paused": false, "mutation_seq": 1 }),
    );
    let _ = runtime_slot.set(runtime.clone());

    let state = AppState::with_runtime(runtime)
        .try_with_policy(
            ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_allow_in_process_providers(true),
        )
        .expect("valid policy");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = serve_with_shutdown(listener, state, async move {
            let _ = rx.await;
        })
        .await;
    });

    let state_dir = tempfile::tempdir().expect("state dir");
    let workspace = tempfile::tempdir().expect("workspace dir");
    let ws = workspace.path().to_str().expect("utf8 ws");
    let before_path = workspace.path().join("before.json");
    let after_path = workspace.path().join("after.json");
    let before_str = before_path.to_str().expect("utf8 before");
    let after_str = after_path.to_str().expect("utf8 after");

    let _ = run_json(
        state_dir.path(),
        &[
            "connect",
            &base_url,
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--capability",
            "tool:fake_bump",
            "--capability",
            "tool:toggle_device",
            "--json",
        ],
    );

    // 1. Capture baseline snapshot to file.
    let snap_summary = run_json(
        state_dir.path(),
        &[
            "state",
            "snapshot",
            "--prefix",
            "state://app/devices/",
            "-o",
            before_str,
            "--json",
        ],
    );
    assert_eq!(snap_summary["output"], before_str);
    assert_eq!(snap_summary["count"], 2);
    assert_eq!(snap_summary["uris"].as_array().expect("uris").len(), 2);

    // 2. Fake revision + mutation_seq bump must FAIL live diff with exit code 1 and JSON report.
    let _ = run_json(state_dir.path(), &["run", "fake_bump", "--json"]);
    let fake_out = axp_cmd(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            before_str,
            "--prefix",
            "state://app/devices/",
            "--json",
        ],
    );
    assert_eq!(
        fake_out.status.code(),
        Some(1),
        "expected revision-only diff to fail\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&fake_out.stdout),
        String::from_utf8_lossy(&fake_out.stderr),
    );
    assert!(
        fake_out.stderr.is_empty(),
        "expected empty stderr on JSON diff report, got: {}",
        String::from_utf8_lossy(&fake_out.stderr)
    );
    let fake_report: serde_json::Value =
        serde_json::from_slice(&fake_out.stdout).expect("valid diff json");
    assert_eq!(fake_report["ok"], false);
    assert_eq!(fake_report["revision_only"], true);
    assert_eq!(fake_report["domain_diff_count"], 0);
    assert_eq!(fake_report["metadata_only_diff_count"], 1);

    // 3. Opting out via --allow-revision-only succeeds.
    let allowed = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            before_str,
            "--prefix",
            "state://app/devices/",
            "--allow-revision-only",
            "--json",
        ],
    );
    assert_eq!(allowed["ok"], true);
    assert_eq!(allowed["revision_only"], true);

    // 4. Real domain mutation passes --require-changed and neighbor --require-unchanged.
    let _ = run_json(state_dir.path(), &["run", "toggle_device", "--json"]);
    let pass_report = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            before_str,
            "--prefix",
            "state://app/devices/",
            "--require-changed",
            "state://app/devices/1#/paused",
            "--require-unchanged",
            "state://app/devices/2",
            "--json",
        ],
    );
    assert_eq!(pass_report["ok"], true);
    assert_eq!(pass_report["domain_diff_count"], 1);
    assert_eq!(pass_report["metadata_only_diff_count"], 1);
    assert_eq!(pass_report["assertions"][0]["passed"], true);
    assert_eq!(pass_report["assertions"][1]["passed"], true);

    // 5. Capture after snapshot and verify offline comparison + idempotent check.
    let _ = run_json(
        state_dir.path(),
        &[
            "state",
            "snapshot",
            "--prefix",
            "state://app/devices/",
            "-o",
            after_str,
            "--json",
        ],
    );
    let offline = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            before_str,
            after_str,
            "--require-changed",
            "state://app/devices/1#/paused",
            "--require-unchanged",
            "state://app/devices/2",
            "--json",
        ],
    );
    assert_eq!(offline["ok"], true);
    assert_eq!(offline["mode"], "file");

    let idem = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            after_str,
            after_str,
            "--expect-idempotent",
            "--json",
        ],
    );
    assert_eq!(idem["ok"], true);

    let _ = tx.send(());
    let _ = handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_snapshot_and_diff_handle_55_uris_and_ignore_out_of_prefix_baseline() {
    let runtime = AxpRuntime::new();
    for i in 0..55u32 {
        runtime.state().set(
            format!("state://app/devices/{i:02}"),
            "application/json",
            serde_json::json!({ "paused": false }),
        );
    }
    runtime.state().set(
        "state://app/other/secret",
        "application/json",
        serde_json::json!({ "note": "outside prefix" }),
    );

    let state = AppState::with_runtime(runtime.clone())
        .try_with_policy(ServerPolicy::default().with_allow_dev_none(true))
        .expect("valid policy");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = serve_with_shutdown(listener, state, async move {
            let _ = rx.await;
        })
        .await;
    });

    let state_dir = tempfile::tempdir().expect("state dir");
    let workspace = tempfile::tempdir().expect("workspace dir");
    let ws = workspace.path().to_str().expect("utf8 ws");
    let before_all_path = workspace.path().join("before_all.json");
    let before_all_str = before_all_path.to_str().expect("utf8 before_all");

    let _ = run_json(
        state_dir.path(),
        &[
            "connect",
            &base_url,
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--json",
        ],
    );

    // Full snapshot captures 55 device URIs + 1 other URI = 56 URIs across 2 chunks (50 + 6).
    let snap_summary = run_json(
        state_dir.path(),
        &["state", "snapshot", "-o", before_all_str, "--json"],
    );
    assert_eq!(snap_summary["count"], 56);

    // Mutate one device URI and remove the out-of-prefix URI from the server.
    runtime.state().set(
        "state://app/devices/00",
        "application/json",
        serde_json::json!({ "paused": true }),
    );
    runtime.state().remove("state://app/other/secret");

    // Diff with --prefix state://app/devices/ must cover all 55 devices and completely
    // ignore the baseline URI `state://app/other/secret` outside the prefix.
    let report = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            before_all_str,
            "--prefix",
            "state://app/devices/",
            "--require-changed",
            "state://app/devices/00#/paused",
            "--json",
        ],
    );
    assert_eq!(report["ok"], true);
    assert_eq!(report["before_count"], 55);
    assert_eq!(report["after_count"], 55);
    assert_eq!(report["domain_diff_count"], 1);
    let uris: Vec<&str> = report["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| e["uri"].as_str().expect("uri"))
        .collect();
    assert_eq!(uris, vec!["state://app/devices/00"]);

    let _ = tx.send(());
    let _ = handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_snapshot_preserves_uri_prefix_and_single_entry_scopes_and_cli_assertions() {
    let runtime = AxpRuntime::new();
    runtime.state().set(
        "state://app/settings",
        "application/json",
        serde_json::json!({
            "theme": "dark",
            "retries": -1,
            "note": null,
            "invoice_seq": 10,
            "custom_tick": 1
        }),
    );
    runtime.state().set(
        "state://app/devices/1",
        "application/json",
        serde_json::json!({ "paused": false }),
    );
    runtime.state().set(
        "state://app/other",
        "application/json",
        serde_json::json!({ "count": 1 }),
    );

    let state = AppState::with_runtime(runtime.clone())
        .try_with_policy(ServerPolicy::default().with_allow_dev_none(true))
        .expect("valid policy");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = serve_with_shutdown(listener, state, async move {
            let _ = rx.await;
        })
        .await;
    });

    let state_dir = tempfile::tempdir().expect("state dir");
    let workspace = tempfile::tempdir().expect("workspace dir");
    let ws = workspace.path().to_str().expect("utf8 ws");
    let uri_snap_path = workspace.path().join("before_uri.json");
    let uri_snap_str = uri_snap_path.to_str().expect("utf8 uri snap");
    let two_uri_snap_path = workspace.path().join("before_two.json");
    let two_uri_snap_str = two_uri_snap_path.to_str().expect("utf8 two uri snap");
    let prefix_snap_path = workspace.path().join("before_prefix.json");
    let prefix_snap_str = prefix_snap_path.to_str().expect("utf8 prefix snap");
    let single_snap_path = workspace.path().join("single.json");
    let single_snap_str = single_snap_path.to_str().expect("utf8 single snap");

    let _ = run_json(
        state_dir.path(),
        &[
            "connect",
            &base_url,
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--json",
        ],
    );

    let profile_raw =
        std::fs::read_to_string(state_dir.path().join("profile.json")).expect("read profile");
    let profile_json: serde_json::Value =
        serde_json::from_str(&profile_raw).expect("parse profile");
    let cap_token = profile_json["cap_token"]
        .as_str()
        .expect("cap_token")
        .to_owned();

    // 1. Capture single --uri snapshot and verify scope + metadata (never leaks cap_token).
    let _ = run_json(
        state_dir.path(),
        &[
            "state",
            "snapshot",
            "--uri",
            "state://app/settings",
            "--uri",
            "state://app/settings",
            "-o",
            uri_snap_str,
            "--json",
        ],
    );
    let snap_raw = std::fs::read_to_string(&uri_snap_path).expect("read uri snap");
    assert!(!snap_raw.contains(&cap_token));
    let snap_json: serde_json::Value = serde_json::from_str(&snap_raw).expect("parse uri snap");
    assert_eq!(snap_json["schema_version"], 1);
    assert_eq!(snap_json["scope"]["mode"], "uris");
    assert_eq!(
        snap_json["scope"]["uris"],
        serde_json::json!(["state://app/settings"])
    );
    assert_eq!(snap_json["scope"]["complete"], true);
    assert!(snap_json["captured_at_millis"].as_u64().is_some());
    assert_eq!(snap_json["endpoint"], base_url);

    // 2. Live diff against --uri snapshot passes idempotently with zero unrelated added URIs.
    let uri_diff = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            uri_snap_str,
            "--expect-idempotent",
            "--require-exists",
            "state://app/settings#/note",
            "--require-absent",
            "state://app/settings#/missing",
            "--require-equals",
            "state://app/settings#/retries",
            "-1",
            "--require-equals",
            "state://app/settings#/note",
            "null",
            "--json",
        ],
    );
    assert_eq!(uri_diff["ok"], true);
    assert_eq!(uri_diff["before_count"], 1);
    assert_eq!(uri_diff["after_count"], 1);
    assert_eq!(uri_diff["domain_diff_count"], 0);

    // 3. Adding an unrelated URI does not pollute the --uri-scoped diff.
    runtime.state().set(
        "state://app/extra",
        "application/json",
        serde_json::json!({ "added": true }),
    );
    let uri_diff_after_extra = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            uri_snap_str,
            "--expect-idempotent",
            "--json",
        ],
    );
    assert_eq!(uri_diff_after_extra["ok"], true);
    assert_eq!(uri_diff_after_extra["before_count"], 1);
    assert_eq!(uri_diff_after_extra["after_count"], 1);

    // 4. Unresolved --require-unchanged target fails with exit 1.
    let unresolved = axp_cmd(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            uri_snap_str,
            "--expect-idempotent",
            "--require-unchanged",
            "state://app/settings#/no_such_field",
            "--json",
        ],
    );
    assert_eq!(unresolved.status.code(), Some(1));
    let unresolved_json: serde_json::Value =
        serde_json::from_slice(&unresolved.stdout).expect("diff json");
    assert_eq!(unresolved_json["ok"], false);
    assert!(
        unresolved_json["assertions"][0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("unresolved target")
    );

    // 5. Invalid JSON in --require-equals and conflicting key overrides exit 2.
    let bad_json = axp_cmd(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            uri_snap_str,
            "--require-equals",
            "state://app/settings#/theme",
            "{invalid",
            "--json",
        ],
    );
    assert_eq!(bad_json.status.code(), Some(2));

    let conflict_keys = axp_cmd(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            uri_snap_str,
            "--metadata-key",
            "custom_tick",
            "--domain-key",
            "CUSTOM_TICK",
            "--json",
        ],
    );
    assert_eq!(conflict_keys.status.code(), Some(2));

    // 6. --prefix scope is preserved automatically without repeating --prefix.
    let _ = run_json(
        state_dir.path(),
        &[
            "state",
            "snapshot",
            "--prefix",
            "state://app/devices/",
            "-o",
            prefix_snap_str,
            "--json",
        ],
    );
    let prefix_snap_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&prefix_snap_path).expect("read prefix"))
            .expect("parse prefix");
    assert_eq!(prefix_snap_json["scope"]["mode"], "prefix");
    assert_eq!(prefix_snap_json["scope"]["prefix"], "state://app/devices/");
    assert_eq!(prefix_snap_json["scope"]["complete"], true);

    runtime.state().set(
        "state://app/other",
        "application/json",
        serde_json::json!({ "count": 99 }),
    );
    let prefix_diff = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            prefix_snap_str,
            "--expect-idempotent",
            "--json",
        ],
    );
    assert_eq!(prefix_diff["ok"], true);
    assert_eq!(prefix_diff["before_count"], 1);
    assert_eq!(prefix_diff["after_count"], 1);

    // 7. Single `state.read` entry scopes live diff to only that URI.
    let single_entry = run_json(
        state_dir.path(),
        &["state", "read", "state://app/devices/1", "--json"],
    );
    std::fs::write(
        &single_snap_path,
        serde_json::to_vec_pretty(&single_entry).expect("serialize single"),
    )
    .expect("write single");
    let single_diff = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            single_snap_str,
            "--expect-idempotent",
            "--json",
        ],
    );
    assert_eq!(single_diff["ok"], true);
    assert_eq!(single_diff["before_count"], 1);
    assert_eq!(single_diff["after_count"], 1);

    // 8. Deleted URI in a multi-URI --uri snapshot falls back from read_batch NOT_FOUND to read.
    let _ = run_json(
        state_dir.path(),
        &[
            "state",
            "snapshot",
            "--uri",
            "state://app/settings",
            "--uri",
            "state://app/other",
            "-o",
            two_uri_snap_str,
            "--json",
        ],
    );
    runtime.state().remove("state://app/other");
    let removed_diff = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            two_uri_snap_str,
            "--require-absent",
            "state://app/other",
            "--json",
        ],
    );
    assert_eq!(removed_diff["ok"], true);
    assert_eq!(removed_diff["before_count"], 2);
    assert_eq!(removed_diff["after_count"], 1);
    assert_eq!(removed_diff["entries"][0]["uri"], "state://app/other");
    assert_eq!(removed_diff["entries"][0]["status"], "removed");

    // 9. --domain-key invoice_seq and --metadata-key custom_tick over CLI.
    runtime.state().set(
        "state://app/settings",
        "application/json",
        serde_json::json!({
            "theme": "dark",
            "retries": -1,
            "note": null,
            "invoice_seq": 11,
            "custom_tick": 2
        }),
    );
    let override_diff = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            uri_snap_str,
            "--domain-key",
            "invoice_seq",
            "--metadata-key",
            "custom_tick",
            "--require-changed",
            "state://app/settings#/invoice_seq",
            "--json",
        ],
    );
    assert_eq!(override_diff["ok"], true);
    assert_eq!(override_diff["domain_diff_count"], 1);
    assert_eq!(override_diff["metadata_only_diff_count"], 1);

    let _ = tx.send(());
    let _ = handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_diff_require_absent_enforces_snapshot_scope() {
    let runtime = AxpRuntime::new();
    runtime.state().set(
        "state://app/settings",
        "application/json",
        serde_json::json!({ "theme": "dark", "note": null }),
    );
    runtime.state().set(
        "state://app/other",
        "application/json",
        serde_json::json!({ "exists": true }),
    );

    let state = AppState::with_runtime(runtime)
        .try_with_policy(ServerPolicy::default().with_allow_dev_none(true))
        .expect("valid policy");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = serve_with_shutdown(listener, state, async move {
            let _ = rx.await;
        })
        .await;
    });

    let state_dir = tempfile::tempdir().expect("state dir");
    let workspace = tempfile::tempdir().expect("workspace dir");
    let ws = workspace.path().to_str().expect("utf8 ws");
    let before_path = workspace.path().join("before.json");
    let before_str = before_path.to_str().expect("utf8 before");

    let _ = run_json(
        state_dir.path(),
        &[
            "connect",
            &base_url,
            "--workspace",
            ws,
            "--sandbox-tier",
            "dev-none",
            "--json",
        ],
    );

    let _ = run_json(
        state_dir.path(),
        &[
            "state",
            "snapshot",
            "--uri",
            "state://app/settings",
            "-o",
            before_str,
            "--json",
        ],
    );

    // Out-of-scope URI fails with exit code 1 and an unresolved reason.
    let unresolved = axp_cmd(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            before_str,
            "--require-absent",
            "state://app/other",
            "--json",
        ],
    );
    assert_eq!(
        unresolved.status.code(),
        Some(1),
        "expected exit 1\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&unresolved.stdout),
        String::from_utf8_lossy(&unresolved.stderr),
    );
    let unresolved_json: serde_json::Value =
        serde_json::from_slice(&unresolved.stdout).expect("valid diff json");
    assert_eq!(unresolved_json["ok"], false);
    assert_eq!(unresolved_json["assertions"][0]["passed"], false);
    assert!(
        unresolved_json["assertions"][0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("unresolved")
    );

    // Missing field inside the observed URI succeeds with exit code 0.
    let field_absent = run_json(
        state_dir.path(),
        &[
            "state",
            "diff",
            "--against",
            before_str,
            "--require-absent",
            "state://app/settings#/missing",
            "--json",
        ],
    );
    assert_eq!(field_absent["ok"], true);
    assert_eq!(field_absent["assertions"][0]["passed"], true);

    // Offline comparison of two partial snapshots preserves scope and fails out-of-scope URI.
    let offline_unresolved = axp_cmd(
        state_dir.path(),
        &[
            "state",
            "diff",
            before_str,
            before_str,
            "--require-absent",
            "state://app/other",
            "--json",
        ],
    );
    assert_eq!(offline_unresolved.status.code(), Some(1));
    let offline_json: serde_json::Value =
        serde_json::from_slice(&offline_unresolved.stdout).expect("valid offline diff json");
    assert_eq!(offline_json["ok"], false);
    assert_eq!(offline_json["mode"], "file");
    assert!(
        offline_json["assertions"][0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("unresolved")
    );

    let _ = tx.send(());
    let _ = handle.await;
}
