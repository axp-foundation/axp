//! `axp state snapshot` and `axp state diff` commands.
//!
//! Captures host state entries into a portable JSON snapshot bundle and compares snapshots
//! (offline or live against `--against`) with domain-vs-metadata diff classification and
//! assertion flags (`--require-changed`, `--require-unchanged`, `--expect-idempotent`,
//! `--allow-revision-only`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use axp_proto::{SessionId, StateEntry, StateListRequest, StateReadRequest};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client_cmd::{
    ClientOpts, ProfileArg, SavedProfile, atomic_write_user_file, client_from_profile,
    is_unauthorized, load_profile, resolve_profile_name, try_reopen_local_profile,
};
use crate::client_error::{
    CliUsageError, SessionExpiredError, StateDiffFailed, TimeoutError, resolve_timeout,
};

/// Maximum number of URIs sent per `state.read_batch` RPC request.
pub const STATE_BATCH_CHUNK_SIZE: usize = 50;

/// Maximum JSON nesting depth inspected by `state diff` before returning a usage error.
pub const MAX_DIFF_DEPTH: usize = 128;

/// Schema version written by `axp state snapshot`.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Arguments for `axp state snapshot`.
#[derive(Debug, clap::Args)]
pub struct StateSnapshotArgs {
    /// Optional URI prefix filter when listing state entries.
    #[arg(long = "prefix", value_name = "PREFIX")]
    pub prefix: Option<String>,

    /// Explicit state URI to snapshot (repeatable; omits `state.list` when provided).
    #[arg(long = "uri", value_name = "URI")]
    pub uris: Vec<String>,

    /// Optional path to write the snapshot JSON atomically. Writes pretty JSON to stdout if omitted.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Emit machine-readable JSON (prints `{ "output", "count", "uris" }` when `-o` is set).
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Arguments for `axp state diff`.
#[derive(Debug, clap::Args)]
pub struct StateDiffArgs {
    /// Compare live state from the active profile against this baseline snapshot file.
    #[arg(
        long = "against",
        value_name = "BEFORE_PATH",
        conflicts_with_all = ["before", "after"]
    )]
    pub against: Option<PathBuf>,

    /// Baseline snapshot file for offline comparison.
    #[arg(value_name = "BEFORE", conflicts_with = "against")]
    pub before: Option<PathBuf>,

    /// Target snapshot file for offline comparison.
    #[arg(value_name = "AFTER", conflicts_with = "against")]
    pub after: Option<PathBuf>,

    /// Optional URI prefix filter for live `--against` mode.
    #[arg(long = "prefix", value_name = "PREFIX")]
    pub prefix: Option<String>,

    /// Require a domain change at this target (`<uri>`, `<uri>#<pointer>`, or `/pointer`). Repeatable.
    #[arg(long = "require-changed", value_name = "TARGET")]
    pub require_changed: Vec<String>,

    /// Require zero value change at this target (`<uri>`, `<uri>#<pointer>`, or `/pointer`). Repeatable.
    #[arg(long = "require-unchanged", value_name = "TARGET")]
    pub require_unchanged: Vec<String>,

    /// Assert zero domain changes across all URIs.
    #[arg(long = "expect-idempotent")]
    pub expect_idempotent: bool,

    /// Permit revision or metadata-only bumps when zero domain fields change.
    #[arg(long = "allow-revision-only")]
    pub allow_revision_only: bool,

    /// Emit machine-readable JSON output.
    #[arg(long = "json")]
    pub json: bool,

    #[command(flatten)]
    pub profile: ProfileArg,

    #[command(flatten)]
    pub client_opts: ClientOpts,
}

/// Single state entry stored in a snapshot bundle or parsed from `state.read`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    /// Unique resource URI.
    pub uri: String,
    /// Media type of the serialized state payload.
    #[serde(default)]
    pub content_type: String,
    /// Monotonic revision number.
    pub revision: u64,
    /// JSON value stored for this resource.
    pub value: Value,
}

impl From<StateEntry> for SnapshotEntry {
    fn from(entry: StateEntry) -> Self {
        Self {
            uri: entry.uri,
            content_type: entry.content_type,
            revision: entry.revision,
            value: entry.value,
        }
    }
}

/// Portable JSON bundle produced by `axp state snapshot`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateSnapshot {
    /// Snapshot bundle schema version (`1`).
    pub schema_version: u32,
    /// State entries keyed by URI.
    pub entries: BTreeMap<String, SnapshotEntry>,
}

/// Classification of a JSON value diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffClassification {
    /// Substantive application or domain state change.
    Domain,
    /// Metadata counter or timestamp leaf change.
    MetadataOnly,
}

/// Kind of change at a JSON Pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Removed,
    Changed,
}

/// One recursive diff entry within a state URI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValueDiff {
    /// RFC 6901 JSON Pointer relative to the entry's `value`.
    pub pointer: String,
    /// Whether the value was added, removed, or modified.
    pub kind: DiffKind,
    /// Whether the leaf key counts as `domain` or `metadata_only`.
    pub classification: DiffClassification,
    /// Previous value (`None` for additions).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    /// New value (`None` for removals).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

/// Status of a URI across `before` and `after`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryDiffStatus {
    Added,
    Removed,
    Modified,
    RevisionOnly,
}

/// Per-URI diff summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntryDiff {
    pub uri: String,
    pub status: EntryDiffStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_revision: Option<u64>,
    pub revision_changed: bool,
    pub diffs: Vec<ValueDiff>,
}

/// Result of evaluating one `--require-changed` or `--require-unchanged` target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionResult {
    pub kind: String,
    pub target: String,
    pub passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Options controlling `axp state diff` assertion evaluation.
#[derive(Debug, Clone, Default)]
pub struct DiffOptions {
    pub require_changed: Vec<String>,
    pub require_unchanged: Vec<String>,
    pub expect_idempotent: bool,
    pub allow_revision_only: bool,
}

/// Structured output emitted by `axp state diff`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateDiffReport {
    pub ok: bool,
    pub mode: String,
    pub before_count: usize,
    pub after_count: usize,
    pub domain_diff_count: usize,
    pub metadata_only_diff_count: usize,
    pub revision_changed_uris: Vec<String>,
    pub revision_only: bool,
    pub entries: Vec<EntryDiff>,
    pub assertions: Vec<AssertionResult>,
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetRef {
    uri: String,
    pointer: String,
}

/// Escape one RFC 6901 JSON Pointer reference token.
pub fn escape_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

/// Unescape one RFC 6901 JSON Pointer reference token.
pub fn unescape_pointer_segment(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}

fn join_pointer(base: &str, segment: &str) -> String {
    let escaped = escape_pointer_segment(segment);
    if base.is_empty() {
        format!("/{escaped}")
    } else {
        format!("{base}/{escaped}")
    }
}

fn last_pointer_key(pointer: &str) -> Option<String> {
    if pointer.is_empty() {
        return None;
    }
    pointer.rsplit('/').next().map(unescape_pointer_segment)
}

fn resolve_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() {
        return Some(root);
    }
    root.pointer(pointer)
}

/// Classify whether a leaf field key represents metadata rather than domain state.
pub fn is_metadata_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "revision"
            | "state_revision"
            | "mutation_seq"
            | "mutation_count"
            | "write_count"
            | "event_count"
            | "version_seq"
    ) || lower.starts_with("updated_at")
        || lower.starts_with("modified_at")
        || lower.starts_with("timestamp")
        || lower.ends_with("_seq")
}

fn classify_key(key: Option<&str>) -> DiffClassification {
    if key.is_some_and(is_metadata_key) {
        DiffClassification::MetadataOnly
    } else {
        DiffClassification::Domain
    }
}

fn diff_values(
    before: &Value,
    after: &Value,
    pointer: &str,
    leaf_key: Option<&str>,
    depth: usize,
    out: &mut Vec<ValueDiff>,
) -> Result<(), CliUsageError> {
    if depth > MAX_DIFF_DEPTH {
        return Err(CliUsageError(format!(
            "state diff exceeded maximum nesting depth of {MAX_DIFF_DEPTH} at `{pointer}`"
        )));
    }
    if before == after {
        return Ok(());
    }
    match (before, after) {
        (Value::Object(b_map), Value::Object(a_map)) => {
            let mut keys: BTreeSet<&str> = BTreeSet::new();
            for k in b_map.keys() {
                keys.insert(k.as_str());
            }
            for k in a_map.keys() {
                keys.insert(k.as_str());
            }
            for key in keys {
                let child_ptr = join_pointer(pointer, key);
                match (b_map.get(key), a_map.get(key)) {
                    (Some(bv), Some(av)) => {
                        diff_values(bv, av, &child_ptr, Some(key), depth + 1, out)?;
                    }
                    (None, Some(av)) => out.push(ValueDiff {
                        pointer: child_ptr,
                        kind: DiffKind::Added,
                        classification: classify_key(Some(key)),
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (Some(bv), None) => out.push(ValueDiff {
                        pointer: child_ptr,
                        kind: DiffKind::Removed,
                        classification: classify_key(Some(key)),
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (None, None) => unreachable!(),
                }
            }
        }
        (Value::Array(b_arr), Value::Array(a_arr)) => {
            let max_len = b_arr.len().max(a_arr.len());
            for idx in 0..max_len {
                let idx_str = idx.to_string();
                let child_ptr = join_pointer(pointer, &idx_str);
                match (b_arr.get(idx), a_arr.get(idx)) {
                    (Some(bv), Some(av)) => {
                        diff_values(bv, av, &child_ptr, None, depth + 1, out)?;
                    }
                    (None, Some(av)) => out.push(ValueDiff {
                        pointer: child_ptr,
                        kind: DiffKind::Added,
                        classification: classify_key(None),
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (Some(bv), None) => out.push(ValueDiff {
                        pointer: child_ptr,
                        kind: DiffKind::Removed,
                        classification: classify_key(None),
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (None, None) => unreachable!(),
                }
            }
        }
        _ => out.push(ValueDiff {
            pointer: pointer.to_owned(),
            kind: DiffKind::Changed,
            classification: classify_key(leaf_key),
            before: Some(before.clone()),
            after: Some(after.clone()),
        }),
    }
    Ok(())
}

/// Parse snapshot JSON into a URI-keyed map.
///
/// Accepts:
/// - snapshot bundles: `{ "schema_version": 1, "entries": { "<uri>": { ... } } }`
/// - `state.read_batch` responses: `{ "entries": { "<uri>": { ... } } }`
/// - single `state.read` entry: `{ "uri": "<uri>", "revision": N, "value": ... }`
pub fn parse_snapshot_json(
    raw: &str,
    source_label: &str,
) -> Result<BTreeMap<String, SnapshotEntry>, CliUsageError> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| CliUsageError(format!("invalid JSON in `{source_label}`: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(CliUsageError(format!(
            "invalid snapshot `{source_label}`: expected a JSON object"
        )));
    };

    if let Some(entries_val) = obj.get("entries")
        && let Some(entries_obj) = entries_val.as_object()
    {
        let mut map = BTreeMap::new();
        for (key, entry_val) in entries_obj {
            let mut entry_obj = entry_val.as_object().cloned().ok_or_else(|| {
                CliUsageError(format!(
                    "invalid snapshot `{source_label}`: entry `{key}` must be a JSON object"
                ))
            })?;
            entry_obj
                .entry("uri".to_owned())
                .or_insert_with(|| Value::String(key.clone()));
            let entry: SnapshotEntry =
                serde_json::from_value(Value::Object(entry_obj)).map_err(|e| {
                    CliUsageError(format!(
                        "invalid snapshot `{source_label}`: entry `{key}` failed to parse: {e}"
                    ))
                })?;
            map.insert(key.clone(), entry);
        }
        return Ok(map);
    }

    if obj.contains_key("uri") && obj.contains_key("revision") && obj.contains_key("value") {
        let entry: SnapshotEntry = serde_json::from_value(val).map_err(|e| {
            CliUsageError(format!("invalid state entry JSON in `{source_label}`: {e}"))
        })?;
        let mut map = BTreeMap::new();
        map.insert(entry.uri.clone(), entry);
        return Ok(map);
    }

    Err(CliUsageError(format!(
        "invalid snapshot `{source_label}`: expected `{{ \"entries\": {{ ... }} }}` or single entry `{{ \"uri\", \"revision\", \"value\" }}`"
    )))
}

fn read_snapshot_file(path: &Path) -> Result<BTreeMap<String, SnapshotEntry>, CliUsageError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| CliUsageError(format!("failed to read snapshot `{}`: {e}", path.display())))?;
    parse_snapshot_json(&raw, &path.display().to_string())
}

fn resolve_target(raw: &str, all_uris: &BTreeSet<String>) -> Result<TargetRef, CliUsageError> {
    if let Some((uri, pointer)) = raw.split_once('#') {
        if uri.is_empty() {
            return Err(CliUsageError(format!(
                "invalid assertion target `{raw}`: URI before `#` is empty"
            )));
        }
        if !pointer.is_empty() && !pointer.starts_with('/') {
            return Err(CliUsageError(format!(
                "invalid assertion target `{raw}`: pointer after `#` must start with `/`"
            )));
        }
        return Ok(TargetRef {
            uri: uri.to_owned(),
            pointer: pointer.to_owned(),
        });
    }

    if raw.starts_with('/') {
        if let Some(rest) = raw.strip_prefix("/entries/") {
            let (escaped_uri, pointer) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            let uri = unescape_pointer_segment(escaped_uri);
            if all_uris.contains(&uri) {
                return Ok(TargetRef {
                    uri,
                    pointer: pointer.to_owned(),
                });
            }
        }
        if all_uris.len() == 1 {
            let only_uri = all_uris.iter().next().expect("len == 1").clone();
            return Ok(TargetRef {
                uri: only_uri,
                pointer: raw.to_owned(),
            });
        }
        return Err(CliUsageError(format!(
            "ambiguous pointer target `{raw}` across {} URIs; use `<uri>#{raw}` or `/entries/<escaped-uri>{raw}`",
            all_uris.len()
        )));
    }

    Ok(TargetRef {
        uri: raw.to_owned(),
        pointer: String::new(),
    })
}

fn target_domain_diff_count(
    before: &BTreeMap<String, SnapshotEntry>,
    after: &BTreeMap<String, SnapshotEntry>,
    target: &TargetRef,
) -> Result<usize, CliUsageError> {
    let b_val = before
        .get(&target.uri)
        .and_then(|e| resolve_pointer(&e.value, &target.pointer));
    let a_val = after
        .get(&target.uri)
        .and_then(|e| resolve_pointer(&e.value, &target.pointer));
    let leaf_key = last_pointer_key(&target.pointer);
    Ok(match (b_val, a_val) {
        (Some(bv), Some(av)) => {
            let mut diffs = Vec::new();
            diff_values(bv, av, &target.pointer, leaf_key.as_deref(), 0, &mut diffs)?;
            diffs
                .iter()
                .filter(|d| d.classification == DiffClassification::Domain)
                .count()
        }
        (None, Some(_)) | (Some(_), None) => match classify_key(leaf_key.as_deref()) {
            DiffClassification::Domain => 1,
            DiffClassification::MetadataOnly => 0,
        },
        (None, None) => 0,
    })
}

fn target_value_changed(
    before: &BTreeMap<String, SnapshotEntry>,
    after: &BTreeMap<String, SnapshotEntry>,
    target: &TargetRef,
) -> bool {
    let b_val = before
        .get(&target.uri)
        .and_then(|e| resolve_pointer(&e.value, &target.pointer));
    let a_val = after
        .get(&target.uri)
        .and_then(|e| resolve_pointer(&e.value, &target.pointer));
    b_val != a_val
}

/// Compare `before` and `after` snapshots and evaluate assertions in `opts`.
pub fn diff_snapshots(
    before: &BTreeMap<String, SnapshotEntry>,
    after: &BTreeMap<String, SnapshotEntry>,
    mode: &str,
    opts: &DiffOptions,
) -> Result<StateDiffReport, CliUsageError> {
    let mut all_uris: BTreeSet<String> = BTreeSet::new();
    for uri in before.keys() {
        all_uris.insert(uri.clone());
    }
    for uri in after.keys() {
        all_uris.insert(uri.clone());
    }

    let mut entries = Vec::new();
    let mut revision_changed_uris = Vec::new();
    let mut domain_diff_count = 0usize;
    let mut metadata_only_diff_count = 0usize;

    for uri in &all_uris {
        match (before.get(uri), after.get(uri)) {
            (None, Some(a)) => {
                domain_diff_count += 1;
                revision_changed_uris.push(uri.clone());
                entries.push(EntryDiff {
                    uri: uri.clone(),
                    status: EntryDiffStatus::Added,
                    before_revision: None,
                    after_revision: Some(a.revision),
                    revision_changed: true,
                    diffs: vec![ValueDiff {
                        pointer: String::new(),
                        kind: DiffKind::Added,
                        classification: DiffClassification::Domain,
                        before: None,
                        after: Some(a.value.clone()),
                    }],
                });
            }
            (Some(b), None) => {
                domain_diff_count += 1;
                revision_changed_uris.push(uri.clone());
                entries.push(EntryDiff {
                    uri: uri.clone(),
                    status: EntryDiffStatus::Removed,
                    before_revision: Some(b.revision),
                    after_revision: None,
                    revision_changed: true,
                    diffs: vec![ValueDiff {
                        pointer: String::new(),
                        kind: DiffKind::Removed,
                        classification: DiffClassification::Domain,
                        before: Some(b.value.clone()),
                        after: None,
                    }],
                });
            }
            (Some(b), Some(a)) => {
                let revision_changed = b.revision != a.revision;
                if revision_changed {
                    revision_changed_uris.push(uri.clone());
                }
                let mut diffs = Vec::new();
                diff_values(&b.value, &a.value, "", None, 0, &mut diffs)?;
                let mut entry_domain = 0usize;
                let mut entry_meta = 0usize;
                for d in &diffs {
                    match d.classification {
                        DiffClassification::Domain => entry_domain += 1,
                        DiffClassification::MetadataOnly => entry_meta += 1,
                    }
                }
                domain_diff_count += entry_domain;
                metadata_only_diff_count += entry_meta;
                if revision_changed || !diffs.is_empty() {
                    let status = if entry_domain > 0 {
                        EntryDiffStatus::Modified
                    } else {
                        EntryDiffStatus::RevisionOnly
                    };
                    entries.push(EntryDiff {
                        uri: uri.clone(),
                        status,
                        before_revision: Some(b.revision),
                        after_revision: Some(a.revision),
                        revision_changed,
                        diffs,
                    });
                }
            }
            (None, None) => unreachable!(),
        }
    }

    let revision_only = (!revision_changed_uris.is_empty() || metadata_only_diff_count > 0)
        && domain_diff_count == 0;

    let mut assertions = Vec::new();
    let mut failures = Vec::new();

    if revision_only && !opts.expect_idempotent && !opts.allow_revision_only {
        failures.push(format!(
            "revision-only change detected ({} URI revision bump(s), {} metadata-only diff(s), 0 domain diffs)",
            revision_changed_uris.len(),
            metadata_only_diff_count
        ));
    }

    if opts.expect_idempotent && domain_diff_count > 0 {
        failures.push(format!(
            "expected idempotent state, but found {domain_diff_count} domain diff(s)"
        ));
    }

    for raw_target in &opts.require_changed {
        let target = resolve_target(raw_target, &all_uris)?;
        let count = target_domain_diff_count(before, after, &target)?;
        if count > 0 {
            assertions.push(AssertionResult {
                kind: "require_changed".to_owned(),
                target: raw_target.clone(),
                passed: true,
                reason: None,
            });
        } else {
            let reason = format!("required change target `{raw_target}` had zero domain diffs");
            failures.push(reason.clone());
            assertions.push(AssertionResult {
                kind: "require_changed".to_owned(),
                target: raw_target.clone(),
                passed: false,
                reason: Some(reason),
            });
        }
    }

    for raw_target in &opts.require_unchanged {
        let target = resolve_target(raw_target, &all_uris)?;
        if target_value_changed(before, after, &target) {
            let reason = format!("required unchanged target `{raw_target}` changed");
            failures.push(reason.clone());
            assertions.push(AssertionResult {
                kind: "require_unchanged".to_owned(),
                target: raw_target.clone(),
                passed: false,
                reason: Some(reason),
            });
        } else {
            assertions.push(AssertionResult {
                kind: "require_unchanged".to_owned(),
                target: raw_target.clone(),
                passed: true,
                reason: None,
            });
        }
    }

    let ok = failures.is_empty();
    Ok(StateDiffReport {
        ok,
        mode: mode.to_owned(),
        before_count: before.len(),
        after_count: after.len(),
        domain_diff_count,
        metadata_only_diff_count,
        revision_changed_uris,
        revision_only,
        entries,
        assertions,
        failures,
    })
}

fn format_report_text(report: &StateDiffReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "state diff ({}): {} before, {} after, {} domain diff(s), {} metadata-only diff(s), {} revision change(s)",
        report.mode,
        report.before_count,
        report.after_count,
        report.domain_diff_count,
        report.metadata_only_diff_count,
        report.revision_changed_uris.len()
    ));
    for entry in &report.entries {
        let rev_label = match (entry.before_revision, entry.after_revision) {
            (Some(b), Some(a)) if b != a => format!("rev {b} -> {a}"),
            (Some(b), Some(_)) => format!("rev {b}"),
            (None, Some(a)) => format!("rev -> {a}"),
            (Some(b), None) => format!("rev {b} -> (removed)"),
            (None, None) => String::new(),
        };
        lines.push(format!(
            "  [{}] {} ({rev_label})",
            status_label(entry.status),
            entry.uri
        ));
        for d in &entry.diffs {
            let ptr = if d.pointer.is_empty() {
                "/"
            } else {
                &d.pointer
            };
            let cls = match d.classification {
                DiffClassification::Domain => "domain",
                DiffClassification::MetadataOnly => "metadata_only",
            };
            match d.kind {
                DiffKind::Added => lines.push(format!(
                    "    + {ptr} ({cls}): {}",
                    d.after.as_ref().unwrap_or(&Value::Null)
                )),
                DiffKind::Removed => lines.push(format!(
                    "    - {ptr} ({cls}): {}",
                    d.before.as_ref().unwrap_or(&Value::Null)
                )),
                DiffKind::Changed => lines.push(format!(
                    "    ~ {ptr} ({cls}): {} -> {}",
                    d.before.as_ref().unwrap_or(&Value::Null),
                    d.after.as_ref().unwrap_or(&Value::Null)
                )),
            }
        }
    }
    for a in &report.assertions {
        let mark = if a.passed { "PASS" } else { "FAIL" };
        lines.push(format!("  [{mark}] {} {}", a.kind, a.target));
    }
    for f in &report.failures {
        lines.push(format!("FAIL: {f}"));
    }
    lines.join("\n")
}

fn status_label(status: EntryDiffStatus) -> &'static str {
    match status {
        EntryDiffStatus::Added => "added",
        EntryDiffStatus::Removed => "removed",
        EntryDiffStatus::Modified => "modified",
        EntryDiffStatus::RevisionOnly => "revision_only",
    }
}

#[derive(Debug, Clone, Copy)]
struct RpcDeadline {
    at: Option<tokio::time::Instant>,
    secs: u64,
}

impl RpcDeadline {
    fn from_opts(opts: &ClientOpts) -> Result<Self, CliUsageError> {
        let dur = resolve_timeout(opts.timeout_secs)?;
        Ok(Self {
            at: dur.map(|d| tokio::time::Instant::now() + d),
            secs: dur.map_or(0, |d| d.as_secs()),
        })
    }

    async fn run<T, E, F>(
        self,
        operation: &'static str,
        fut: F,
    ) -> Result<T, Box<dyn std::error::Error>>
    where
        F: std::future::Future<Output = Result<T, E>>,
        E: Into<Box<dyn std::error::Error>>,
    {
        let Some(at) = self.at else {
            return fut.await.map_err(Into::into);
        };
        if tokio::time::Instant::now() >= at {
            return Err(Box::new(TimeoutError {
                secs: self.secs,
                operation,
            }));
        }
        match tokio::time::timeout_at(at, fut).await {
            Ok(res) => res.map_err(Into::into),
            Err(_) => Err(Box::new(TimeoutError {
                secs: self.secs,
                operation,
            })),
        }
    }
}

async fn try_recover_unauthorized(
    err: Box<dyn std::error::Error>,
    profile: &mut SavedProfile,
    client: &mut axp_client::Client,
    profile_name: Option<&str>,
    allow_reopen: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
        && is_unauthorized(client_err)
    {
        if allow_reopen
            && let Some((new_client, new_profile)) =
                try_reopen_local_profile(profile, profile_name).await?
        {
            *client = new_client;
            *profile = new_profile;
            return Ok(());
        }
        let client_err = *err
            .downcast::<axp_client::Error>()
            .expect("downcast checked above");
        return Err(Box::new(SessionExpiredError::from_client_error(
            client_err,
            "session expired or unauthorized",
        )));
    }
    Err(err)
}

struct StateRpcSession<'a> {
    profile: SavedProfile,
    client: axp_client::Client,
    profile_name: Option<&'a str>,
    opts: &'a ClientOpts,
    deadline: RpcDeadline,
    session_established: bool,
}

impl<'a> StateRpcSession<'a> {
    fn open(
        profile_name: Option<&'a str>,
        opts: &'a ClientOpts,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let profile = load_profile(profile_name)?;
        let client = client_from_profile(&profile)?;
        let deadline = RpcDeadline::from_opts(opts)?;
        Ok(Self {
            profile,
            client,
            profile_name,
            opts,
            deadline,
            session_established: false,
        })
    }

    async fn recover_unauthorized(
        &mut self,
        err: Box<dyn std::error::Error>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let allow_reopen = !self.opts.strict_session && !self.session_established;
        try_recover_unauthorized(
            err,
            &mut self.profile,
            &mut self.client,
            self.profile_name,
            allow_reopen,
        )
        .await
    }

    async fn list_uris(
        &mut self,
        prefix: Option<&str>,
    ) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let make_req = |p: &SavedProfile| {
            let mut req =
                StateListRequest::new(SessionId(p.session_id.clone()), p.cap_token.clone());
            if let Some(pfx) = prefix {
                req = req.with_prefix(pfx.to_owned());
            }
            req
        };
        let resp = match self
            .deadline
            .run(
                "state.list",
                self.client.list_state(&make_req(&self.profile)),
            )
            .await
        {
            Ok(r) => r,
            Err(err) => {
                self.recover_unauthorized(err).await?;
                self.deadline
                    .run(
                        "state.list",
                        self.client.list_state(&make_req(&self.profile)),
                    )
                    .await?
            }
        };
        self.session_established = true;
        Ok(resp.entries.into_iter().map(|e| e.uri).collect())
    }

    async fn read_uris_batched(
        &mut self,
        uris: &[String],
    ) -> Result<BTreeMap<String, SnapshotEntry>, Box<dyn std::error::Error>> {
        let mut entries = BTreeMap::new();
        for chunk in uris.chunks(STATE_BATCH_CHUNK_SIZE) {
            let resp = match self
                .deadline
                .run(
                    "state.read_batch",
                    self.client.read_state_batch(
                        &SessionId(self.profile.session_id.clone()),
                        &self.profile.cap_token,
                        chunk.to_vec(),
                    ),
                )
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    self.recover_unauthorized(err).await?;
                    self.deadline
                        .run(
                            "state.read_batch",
                            self.client.read_state_batch(
                                &SessionId(self.profile.session_id.clone()),
                                &self.profile.cap_token,
                                chunk.to_vec(),
                            ),
                        )
                        .await?
                }
            };
            self.session_established = true;
            for (uri, entry) in resp.entries {
                entries.insert(uri, SnapshotEntry::from(entry));
            }
        }
        Ok(entries)
    }

    async fn read_remaining_ignore_not_found(
        &mut self,
        uris: &[String],
        out: &mut BTreeMap<String, SnapshotEntry>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        for uri in uris {
            let make_req = |p: &SavedProfile| {
                StateReadRequest::new(
                    SessionId(p.session_id.clone()),
                    p.cap_token.clone(),
                    uri.clone(),
                )
            };
            let res = match self
                .deadline
                .run(
                    "state.read",
                    self.client.read_state(&make_req(&self.profile)),
                )
                .await
            {
                Ok(entry) => Ok(entry),
                Err(err) => {
                    if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                        && is_unauthorized(client_err)
                    {
                        self.recover_unauthorized(err).await?;
                        self.deadline
                            .run(
                                "state.read",
                                self.client.read_state(&make_req(&self.profile)),
                            )
                            .await
                    } else {
                        Err(err)
                    }
                }
            };
            match res {
                Ok(entry) => {
                    self.session_established = true;
                    out.insert(uri.clone(), SnapshotEntry::from(entry));
                }
                Err(err) => {
                    if let Some(axp_client::Error::Rpc { code, .. }) =
                        err.downcast_ref::<axp_client::Error>()
                        && *code == axp_transport::NOT_FOUND
                    {
                        self.session_established = true;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

/// Execute `axp state snapshot`.
pub async fn state_snapshot(args: StateSnapshotArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut rpc = StateRpcSession::open(profile_name.as_deref(), &args.client_opts)?;

    let uri_set: BTreeSet<String> = if args.uris.is_empty() {
        rpc.list_uris(args.prefix.as_deref())
            .await?
            .into_iter()
            .collect()
    } else {
        args.uris.iter().cloned().collect()
    };
    let uri_list: Vec<String> = uri_set.into_iter().collect();

    let entries = rpc.read_uris_batched(&uri_list).await?;

    let snapshot = StateSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        entries,
    };

    if let Some(out_path) = &args.output {
        let mut bytes = serde_json::to_vec_pretty(&snapshot)?;
        bytes.push(b'\n');
        atomic_write_user_file(out_path, &bytes)?;
        if args.json {
            let uris: Vec<&String> = snapshot.entries.keys().collect();
            let summary = serde_json::json!({
                "output": out_path.display().to_string(),
                "count": snapshot.entries.len(),
                "uris": uris,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            println!(
                "wrote {} state entr{} to {}",
                snapshot.entries.len(),
                if snapshot.entries.len() == 1 {
                    "y"
                } else {
                    "ies"
                },
                out_path.display()
            );
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
    }
    Ok(())
}

/// Execute `axp state diff`.
pub async fn state_diff(args: StateDiffArgs) -> Result<(), Box<dyn std::error::Error>> {
    let (before, after, mode) = match (&args.against, &args.before, &args.after) {
        (Some(before_path), None, None) => {
            let raw_before = read_snapshot_file(before_path)?;
            let before: BTreeMap<String, SnapshotEntry> =
                if let Some(prefix) = args.prefix.as_deref() {
                    raw_before
                        .into_iter()
                        .filter(|(uri, _)| uri.starts_with(prefix))
                        .collect()
                } else {
                    raw_before
                };
            let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
            let mut rpc = StateRpcSession::open(profile_name.as_deref(), &args.client_opts)?;

            let listed: BTreeSet<String> = rpc
                .list_uris(args.prefix.as_deref())
                .await?
                .into_iter()
                .collect();
            let listed_vec: Vec<String> = listed.iter().cloned().collect();
            let mut after = rpc.read_uris_batched(&listed_vec).await?;

            // Read any in-scope baseline URI not returned by `state.list` (for example non-listed
            // virtual URIs), treating `NOT_FOUND` as removed.
            let missing_from_list: Vec<String> = before
                .keys()
                .filter(|uri| {
                    !after.contains_key(*uri)
                        && args
                            .prefix
                            .as_deref()
                            .is_none_or(|prefix| uri.starts_with(prefix))
                })
                .cloned()
                .collect();
            rpc.read_remaining_ignore_not_found(&missing_from_list, &mut after)
                .await?;

            (before, after, "live")
        }
        (None, Some(before_path), Some(after_path)) => {
            if args.prefix.is_some() {
                return Err(Box::new(CliUsageError(
                    "--prefix is only valid with --against".to_owned(),
                )));
            }
            let before = read_snapshot_file(before_path)?;
            let after = read_snapshot_file(after_path)?;
            (before, after, "file")
        }
        (None, Some(_), None) => {
            return Err(Box::new(CliUsageError(
                "offline `axp state diff` requires both <BEFORE> and <AFTER> file paths".to_owned(),
            )));
        }
        _ => {
            return Err(Box::new(CliUsageError(
                "specify either `--against <BEFORE_PATH>` or positional `<BEFORE> <AFTER>`"
                    .to_owned(),
            )));
        }
    };

    let diff_opts = DiffOptions {
        require_changed: args.require_changed,
        require_unchanged: args.require_unchanged,
        expect_idempotent: args.expect_idempotent,
        allow_revision_only: args.allow_revision_only,
    };
    let report = diff_snapshots(&before, &after, mode, &diff_opts)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", format_report_text(&report));
    }

    if !report.ok {
        return Err(Box::new(StateDiffFailed {
            summary: report.failures.join("; "),
            silent: true,
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(uri: &str, rev: u64, value: Value) -> SnapshotEntry {
        SnapshotEntry {
            uri: uri.to_owned(),
            content_type: "application/json".to_owned(),
            revision: rev,
            value,
        }
    }

    fn snap(items: Vec<(&str, u64, Value)>) -> BTreeMap<String, SnapshotEntry> {
        items
            .into_iter()
            .map(|(u, r, v)| (u.to_owned(), entry(u, r, v)))
            .collect()
    }

    #[test]
    fn domain_change_a_to_b_passes() {
        let before = snap(vec![(
            "state://app/devices/1",
            1,
            json!({ "paused": false }),
        )]);
        let after = snap(vec![(
            "state://app/devices/1",
            2,
            json!({ "paused": true }),
        )]);
        let report = diff_snapshots(&before, &after, "file", &DiffOptions::default()).unwrap();
        assert!(report.ok);
        assert_eq!(report.domain_diff_count, 1);
        assert_eq!(report.metadata_only_diff_count, 0);
        assert!(!report.revision_only);
        assert_eq!(report.revision_changed_uris, vec!["state://app/devices/1"]);
        assert_eq!(report.entries[0].status, EntryDiffStatus::Modified);
        assert_eq!(report.entries[0].diffs[0].pointer, "/paused");
        assert_eq!(report.entries[0].diffs[0].kind, DiffKind::Changed);
    }

    #[test]
    fn variation_b_to_c_passes() {
        let before = snap(vec![(
            "state://app/devices/1",
            2,
            json!({ "paused": true, "mode": "idle" }),
        )]);
        let after = snap(vec![(
            "state://app/devices/1",
            3,
            json!({ "paused": true, "mode": "active" }),
        )]);
        let report = diff_snapshots(&before, &after, "file", &DiffOptions::default()).unwrap();
        assert!(report.ok);
        assert_eq!(report.domain_diff_count, 1);
        assert_eq!(report.entries[0].diffs[0].pointer, "/mode");
    }

    #[test]
    fn idempotent_c_to_c_passes() {
        let c = snap(vec![(
            "state://app/devices/1",
            3,
            json!({ "paused": true, "mode": "active" }),
        )]);
        let opts = DiffOptions {
            expect_idempotent: true,
            ..Default::default()
        };
        let report = diff_snapshots(&c, &c, "file", &opts).unwrap();
        assert!(report.ok);
        assert_eq!(report.domain_diff_count, 0);
        assert!(report.entries.is_empty());

        let changed = snap(vec![(
            "state://app/devices/1",
            4,
            json!({ "paused": false, "mode": "active" }),
        )]);
        let bad = diff_snapshots(&c, &changed, "file", &opts).unwrap();
        assert!(!bad.ok);
        assert_eq!(bad.domain_diff_count, 1);
    }

    #[test]
    fn fake_revision_and_mutation_seq_bump_fails() {
        let before = snap(vec![(
            "state://app/devices/1",
            1,
            json!({
                "paused": false,
                "mutation_seq": 10,
                "updated_at_ms": 1000,
                "revision": 1,
                "event_count": 5,
            }),
        )]);
        let after = snap(vec![(
            "state://app/devices/1",
            2,
            json!({
                "paused": false,
                "mutation_seq": 11,
                "updated_at_ms": 2000,
                "revision": 2,
                "event_count": 6,
            }),
        )]);

        let fail = diff_snapshots(&before, &after, "file", &DiffOptions::default()).unwrap();
        assert!(!fail.ok);
        assert!(fail.revision_only);
        assert_eq!(fail.domain_diff_count, 0);
        assert_eq!(fail.metadata_only_diff_count, 4);
        assert_eq!(fail.entries[0].status, EntryDiffStatus::RevisionOnly);

        let allowed = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                allow_revision_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(allowed.ok);

        let idem = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                expect_idempotent: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(idem.ok);
    }

    #[test]
    fn require_changed_pass_and_fail() {
        let before = snap(vec![(
            "state://app/devices/1",
            1,
            json!({ "paused": false, "mutation_seq": 1 }),
        )]);
        let after = snap(vec![(
            "state://app/devices/1",
            2,
            json!({ "paused": true, "mutation_seq": 2 }),
        )]);

        let ok = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_changed: vec!["state://app/devices/1#/paused".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(ok.ok);
        assert!(ok.assertions[0].passed);

        let plain_ok = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_changed: vec!["/paused".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(plain_ok.ok);

        let meta_fail = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_changed: vec!["state://app/devices/1#/mutation_seq".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!meta_fail.ok);
        assert!(!meta_fail.assertions[0].passed);

        let missing_fail = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_changed: vec!["state://app/devices/1#/nonexistent".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!missing_fail.ok);
    }

    #[test]
    fn require_unchanged_neighbor_control_pass_and_fail() {
        let before = snap(vec![
            ("state://app/devices/1", 1, json!({ "paused": false })),
            ("state://app/devices/2", 1, json!({ "paused": false })),
        ]);
        let after_clean = snap(vec![
            ("state://app/devices/1", 2, json!({ "paused": true })),
            ("state://app/devices/2", 1, json!({ "paused": false })),
        ]);
        let pass = diff_snapshots(
            &before,
            &after_clean,
            "file",
            &DiffOptions {
                require_changed: vec!["state://app/devices/1#/paused".to_owned()],
                require_unchanged: vec!["state://app/devices/2".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(pass.ok);

        let after_dirty_neighbor = snap(vec![
            ("state://app/devices/1", 2, json!({ "paused": true })),
            ("state://app/devices/2", 2, json!({ "paused": true })),
        ]);
        let fail = diff_snapshots(
            &before,
            &after_dirty_neighbor,
            "file",
            &DiffOptions {
                require_changed: vec!["state://app/devices/1#/paused".to_owned()],
                require_unchanged: vec!["state://app/devices/2#/paused".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!fail.ok);
        assert!(fail.assertions[0].passed);
        assert!(!fail.assertions[1].passed);

        let escaped = escape_pointer_segment("state://app/devices/2");
        let via_entries = diff_snapshots(
            &before,
            &after_dirty_neighbor,
            "file",
            &DiffOptions {
                require_unchanged: vec![format!("/entries/{escaped}/paused")],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!via_entries.ok);
    }

    #[test]
    fn parses_snapshot_bundle_batch_and_single_state_read() {
        let bundle = json!({
            "schema_version": 1,
            "entries": {
                "state://app/a": {
                    "uri": "state://app/a",
                    "content_type": "application/json",
                    "revision": 3,
                    "value": { "x": 1 }
                }
            }
        });
        let parsed_bundle = parse_snapshot_json(&bundle.to_string(), "bundle.json").unwrap();
        assert_eq!(parsed_bundle["state://app/a"].revision, 3);

        let batch = json!({
            "entries": {
                "state://app/b": {
                    "uri": "state://app/b",
                    "content_type": "application/json",
                    "revision": 5,
                    "value": { "y": 2 }
                }
            }
        });
        let parsed_batch = parse_snapshot_json(&batch.to_string(), "batch.json").unwrap();
        assert_eq!(parsed_batch["state://app/b"].value, json!({ "y": 2 }));

        let single = json!({
            "uri": "state://app/c",
            "revision": 7,
            "value": { "paused": false }
        });
        let parsed_single = parse_snapshot_json(&single.to_string(), "single.json").unwrap();
        assert_eq!(parsed_single.len(), 1);
        assert_eq!(parsed_single["state://app/c"].revision, 7);
        assert_eq!(parsed_single["state://app/c"].content_type, "");
    }

    #[test]
    fn metadata_key_patterns() {
        for key in [
            "revision",
            "REVISION",
            "state_revision",
            "mutation_seq",
            "mutation_count",
            "write_count",
            "event_count",
            "version_seq",
            "audit_seq",
            "updated_at",
            "updated_at_ms",
            "modified_at",
            "modified_at_iso",
            "timestamp",
            "timestamp_ns",
            "write_seq",
        ] {
            assert!(is_metadata_key(key), "expected metadata key: {key}");
        }
        for key in [
            "name",
            "paused",
            "count_limit",
            "sequence_id",
            "status",
            "item_count",
            "badge_count",
            "unread_count",
            "error_count",
            "retry_count",
        ] {
            assert!(!is_metadata_key(key), "expected domain key: {key}");
        }
    }

    #[test]
    fn domain_count_fields_are_domain_while_explicit_metadata_and_seq_are_metadata_only() {
        let before = snap(vec![(
            "state://app/inbox",
            1,
            json!({ "badge_count": 1, "item_count": 3 }),
        )]);
        let after = snap(vec![(
            "state://app/inbox",
            1,
            json!({ "badge_count": 2, "item_count": 4 }),
        )]);
        let normal = diff_snapshots(&before, &after, "file", &DiffOptions::default()).unwrap();
        assert!(normal.ok);
        assert_eq!(normal.domain_diff_count, 2);
        assert_eq!(normal.metadata_only_diff_count, 0);

        let idem = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                expect_idempotent: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!idem.ok);
        assert_eq!(idem.domain_diff_count, 2);

        let meta_before = snap(vec![(
            "state://app/inbox",
            1,
            json!({ "mutation_count": 1, "audit_seq": 10 }),
        )]);
        let meta_after = snap(vec![(
            "state://app/inbox",
            1,
            json!({ "mutation_count": 2, "audit_seq": 11 }),
        )]);
        let meta =
            diff_snapshots(&meta_before, &meta_after, "file", &DiffOptions::default()).unwrap();
        assert!(!meta.ok);
        assert!(meta.revision_only);
        assert_eq!(meta.domain_diff_count, 0);
        assert_eq!(meta.metadata_only_diff_count, 2);
    }

    #[test]
    fn array_elements_do_not_inherit_parent_metadata_key() {
        let before = snap(vec![("state://app/log", 1, json!({ "audit_seq": [1, 2] }))]);
        let after = snap(vec![(
            "state://app/log",
            1,
            json!({ "audit_seq": [1, 3, 4] }),
        )]);
        let report = diff_snapshots(&before, &after, "file", &DiffOptions::default()).unwrap();
        assert!(report.ok);
        assert_eq!(report.domain_diff_count, 2);
        assert_eq!(report.metadata_only_diff_count, 0);
    }

    #[test]
    fn diff_values_rejects_excessive_nesting_depth() {
        let mut a = json!(1);
        let mut b = json!(2);
        for _ in 0..140 {
            a = json!({ "n": a });
            b = json!({ "n": b });
        }
        let before = snap(vec![("state://app/deep", 1, a)]);
        let after = snap(vec![("state://app/deep", 2, b)]);
        let err = diff_snapshots(&before, &after, "file", &DiffOptions::default()).unwrap_err();
        assert!(
            err.0.contains("maximum nesting depth"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn atomic_write_refuses_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.json");
        fs::write(&target, b"{}").unwrap();
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = atomic_write_user_file(&link, b"{\"x\":1}").unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }
}
