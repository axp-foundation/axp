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

    /// Require target to exist in `after` (explicit JSON `null` exists). Repeatable.
    #[arg(long = "require-exists", value_name = "TARGET")]
    pub require_exists: Vec<String>,

    /// Require target to be absent in `after` (explicit JSON `null` fails). Repeatable.
    #[arg(long = "require-absent", value_name = "TARGET")]
    pub require_absent: Vec<String>,

    /// Require target in `after` to equal a JSON literal. Repeatable.
    #[arg(
        long = "require-equals",
        num_args = 2,
        value_names = ["TARGET", "JSON"],
        allow_negative_numbers = true
    )]
    pub require_equals: Vec<String>,

    /// Classify exact key name as `metadata_only` (case-insensitive). Repeatable.
    #[arg(long = "metadata-key", value_name = "KEY")]
    pub metadata_keys: Vec<String>,

    /// Force exact key name to `domain`, overriding default metadata patterns (case-insensitive). Repeatable.
    #[arg(long = "domain-key", value_name = "KEY")]
    pub domain_keys: Vec<String>,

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

/// Selection mode recorded when a snapshot bundle was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotScopeMode {
    All,
    Prefix,
    Uris,
}

/// Selection scope recorded in a snapshot bundle so live diffs preserve the same URI set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotScope {
    /// How the snapshot entries were selected (`all`, `prefix`, or `uris`).
    pub mode: SnapshotScopeMode,
    /// Prefix filter used when `mode` is `prefix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Deduplicated, sorted URI list used when `mode` is `uris`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uris: Option<Vec<String>>,
    /// Whether the captured snapshot represents the complete selection.
    pub complete: bool,
}

/// Portable JSON bundle produced by `axp state snapshot`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateSnapshot {
    /// Snapshot bundle schema version (`1`).
    pub schema_version: u32,
    /// Selection scope recorded when capturing this snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<SnapshotScope>,
    /// Unix epoch timestamp in milliseconds when this snapshot was captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at_millis: Option<u64>,
    /// Server endpoint URL from the active profile (never contains auth tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// State entries keyed by URI.
    pub entries: BTreeMap<String, SnapshotEntry>,
}

/// Parsed snapshot contents along with optional bundle metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedSnapshot {
    pub entries: BTreeMap<String, SnapshotEntry>,
    pub scope: Option<SnapshotScope>,
    pub captured_at_millis: Option<u64>,
    pub endpoint: Option<String>,
    pub is_single_entry: bool,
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

/// Check whether a complete snapshot scope covers the given URI.
pub fn scope_covers_uri(scope: &SnapshotScope, uri: &str) -> bool {
    if !scope.complete {
        return false;
    }
    match scope.mode {
        SnapshotScopeMode::All => true,
        SnapshotScopeMode::Prefix => scope.prefix.as_deref().is_some_and(|p| uri.starts_with(p)),
        SnapshotScopeMode::Uris => scope
            .uris
            .as_ref()
            .is_some_and(|uris| uris.iter().any(|u| u == uri)),
    }
}

fn observed_scope_from_parsed(parsed: &ParsedSnapshot) -> Option<SnapshotScope> {
    if let Some(scope) = &parsed.scope {
        return Some(scope.clone());
    }
    if parsed.is_single_entry {
        let single_uris: Vec<String> = parsed.entries.keys().cloned().collect();
        return Some(SnapshotScope {
            mode: SnapshotScopeMode::Uris,
            prefix: None,
            uris: Some(single_uris),
            complete: true,
        });
    }
    None
}

/// Options controlling `axp state diff` assertion evaluation and key classification.
#[derive(Debug, Clone, Default)]
pub struct DiffOptions {
    pub require_changed: Vec<String>,
    pub require_unchanged: Vec<String>,
    pub require_exists: Vec<String>,
    pub require_absent: Vec<String>,
    pub require_equals: Vec<(String, Value)>,
    pub metadata_keys: Vec<String>,
    pub domain_keys: Vec<String>,
    pub expect_idempotent: bool,
    pub allow_revision_only: bool,
    pub observed_scope: Option<SnapshotScope>,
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

#[derive(Debug, Clone, Default)]
struct KeyClassifier {
    metadata_keys: BTreeSet<String>,
    domain_keys: BTreeSet<String>,
}

impl KeyClassifier {
    fn from_slices(
        metadata_keys: &[String],
        domain_keys: &[String],
    ) -> Result<Self, CliUsageError> {
        let meta: BTreeSet<String> = metadata_keys
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        let dom: BTreeSet<String> = domain_keys.iter().map(|k| k.to_ascii_lowercase()).collect();
        if let Some(conflict) = meta.intersection(&dom).next() {
            return Err(CliUsageError(format!(
                "key `{conflict}` cannot appear in both --metadata-key and --domain-key"
            )));
        }
        Ok(Self {
            metadata_keys: meta,
            domain_keys: dom,
        })
    }

    fn is_explicit_metadata_key(&self, key: Option<&str>) -> bool {
        let Some(k) = key else {
            return false;
        };
        self.metadata_keys.contains(&k.to_ascii_lowercase())
    }

    fn classify(&self, key: Option<&str>) -> DiffClassification {
        let Some(k) = key else {
            return DiffClassification::Domain;
        };
        let lower = k.to_ascii_lowercase();
        if self.domain_keys.contains(&lower) {
            return DiffClassification::Domain;
        }
        if self.metadata_keys.contains(&lower) || is_metadata_key(k) {
            return DiffClassification::MetadataOnly;
        }
        DiffClassification::Domain
    }
}

#[derive(Debug, Clone, Copy)]
enum KeyContext<'a> {
    /// Direct object property key (or root / heuristic-stripped array element when `None`).
    Direct(Option<&'a str>),
    /// Element inside an array whose parent key was explicitly passed via `--metadata-key`.
    ExplicitMetadataElement,
}

fn is_json_primitive(v: &Value) -> bool {
    !matches!(v, Value::Object(_) | Value::Array(_))
}

fn diff_values(
    before: &Value,
    after: &Value,
    pointer: &str,
    key_ctx: KeyContext<'_>,
    depth: usize,
    classifier: &KeyClassifier,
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
                        diff_values(
                            bv,
                            av,
                            &child_ptr,
                            KeyContext::Direct(Some(key)),
                            depth + 1,
                            classifier,
                            out,
                        )?;
                    }
                    (None, Some(av)) => out.push(ValueDiff {
                        pointer: child_ptr,
                        kind: DiffKind::Added,
                        classification: classifier.classify(Some(key)),
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (Some(bv), None) => out.push(ValueDiff {
                        pointer: child_ptr,
                        kind: DiffKind::Removed,
                        classification: classifier.classify(Some(key)),
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (None, None) => unreachable!(),
                }
            }
        }
        (Value::Array(b_arr), Value::Array(a_arr)) => {
            let elem_ctx = match key_ctx {
                KeyContext::Direct(k) if classifier.is_explicit_metadata_key(k) => {
                    KeyContext::ExplicitMetadataElement
                }
                KeyContext::ExplicitMetadataElement => KeyContext::ExplicitMetadataElement,
                KeyContext::Direct(_) => KeyContext::Direct(None),
            };
            let max_len = b_arr.len().max(a_arr.len());
            for idx in 0..max_len {
                let idx_str = idx.to_string();
                let child_ptr = join_pointer(pointer, &idx_str);
                match (b_arr.get(idx), a_arr.get(idx)) {
                    (Some(bv), Some(av)) => {
                        diff_values(bv, av, &child_ptr, elem_ctx, depth + 1, classifier, out)?;
                    }
                    (None, Some(av)) => out.push(ValueDiff {
                        pointer: child_ptr,
                        kind: DiffKind::Added,
                        classification: match elem_ctx {
                            KeyContext::ExplicitMetadataElement if is_json_primitive(av) => {
                                DiffClassification::MetadataOnly
                            }
                            _ => DiffClassification::Domain,
                        },
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (Some(bv), None) => out.push(ValueDiff {
                        pointer: child_ptr,
                        kind: DiffKind::Removed,
                        classification: match elem_ctx {
                            KeyContext::ExplicitMetadataElement if is_json_primitive(bv) => {
                                DiffClassification::MetadataOnly
                            }
                            _ => DiffClassification::Domain,
                        },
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
            classification: match key_ctx {
                KeyContext::Direct(k) => classifier.classify(k),
                KeyContext::ExplicitMetadataElement
                    if is_json_primitive(before) && is_json_primitive(after) =>
                {
                    DiffClassification::MetadataOnly
                }
                KeyContext::ExplicitMetadataElement => DiffClassification::Domain,
            },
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
#[cfg(test)]
pub fn parse_snapshot_json(
    raw: &str,
    source_label: &str,
) -> Result<BTreeMap<String, SnapshotEntry>, CliUsageError> {
    parse_snapshot_with_metadata(raw, source_label).map(|p| p.entries)
}

/// Parse snapshot JSON preserving optional scope, timestamp, endpoint, and single-entry flags.
pub fn parse_snapshot_with_metadata(
    raw: &str,
    source_label: &str,
) -> Result<ParsedSnapshot, CliUsageError> {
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
        let scope = match obj.get("scope") {
            Some(v) if !v.is_null() => Some(
                serde_json::from_value::<SnapshotScope>(v.clone()).map_err(|e| {
                    CliUsageError(format!(
                        "invalid snapshot `{source_label}`: invalid `scope`: {e}"
                    ))
                })?,
            ),
            _ => None,
        };
        let captured_at_millis = match obj.get("captured_at_millis") {
            Some(v) if !v.is_null() => {
                Some(serde_json::from_value::<u64>(v.clone()).map_err(|e| {
                    CliUsageError(format!(
                        "invalid snapshot `{source_label}`: invalid `captured_at_millis`: {e}"
                    ))
                })?)
            }
            _ => None,
        };
        let endpoint = match obj.get("endpoint") {
            Some(v) if !v.is_null() => {
                Some(serde_json::from_value::<String>(v.clone()).map_err(|e| {
                    CliUsageError(format!(
                        "invalid snapshot `{source_label}`: invalid `endpoint`: {e}"
                    ))
                })?)
            }
            _ => None,
        };
        return Ok(ParsedSnapshot {
            entries: map,
            scope,
            captured_at_millis,
            endpoint,
            is_single_entry: false,
        });
    }

    if obj.contains_key("uri") && obj.contains_key("revision") && obj.contains_key("value") {
        let entry: SnapshotEntry = serde_json::from_value(val).map_err(|e| {
            CliUsageError(format!("invalid state entry JSON in `{source_label}`: {e}"))
        })?;
        let mut map = BTreeMap::new();
        map.insert(entry.uri.clone(), entry);
        return Ok(ParsedSnapshot {
            entries: map,
            scope: None,
            captured_at_millis: None,
            endpoint: None,
            is_single_entry: true,
        });
    }

    Err(CliUsageError(format!(
        "invalid snapshot `{source_label}`: expected `{{ \"entries\": {{ ... }} }}` or single entry `{{ \"uri\", \"revision\", \"value\" }}`"
    )))
}

fn read_snapshot_file_with_metadata(path: &Path) -> Result<ParsedSnapshot, CliUsageError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| CliUsageError(format!("failed to read snapshot `{}`: {e}", path.display())))?;
    parse_snapshot_with_metadata(&raw, &path.display().to_string())
}

fn parse_require_equals_args(raw: &[String]) -> Result<Vec<(String, Value)>, CliUsageError> {
    let (pairs, remainder) = raw.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(CliUsageError(
            "--require-equals requires pairs of <TARGET> <JSON>".to_owned(),
        ));
    }
    let mut parsed = Vec::with_capacity(pairs.len());
    for [target, json_str] in pairs {
        let expected: Value = serde_json::from_str(json_str).map_err(|e| {
            CliUsageError(format!(
                "invalid JSON value `{json_str}` for --require-equals `{target}`: {e}"
            ))
        })?;
        parsed.push((target.clone(), expected));
    }
    Ok(parsed)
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
    classifier: &KeyClassifier,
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
            diff_values(
                bv,
                av,
                &target.pointer,
                KeyContext::Direct(leaf_key.as_deref()),
                0,
                classifier,
                &mut diffs,
            )?;
            diffs
                .iter()
                .filter(|d| d.classification == DiffClassification::Domain)
                .count()
        }
        (None, Some(_)) | (Some(_), None) => match classifier.classify(leaf_key.as_deref()) {
            DiffClassification::Domain => 1,
            DiffClassification::MetadataOnly => 0,
        },
        (None, None) => 0,
    })
}

fn check_target_unchanged(
    before: &BTreeMap<String, SnapshotEntry>,
    after: &BTreeMap<String, SnapshotEntry>,
    target: &TargetRef,
    raw_target: &str,
) -> Result<(), String> {
    let b_val = before
        .get(&target.uri)
        .and_then(|e| resolve_pointer(&e.value, &target.pointer));
    let a_val = after
        .get(&target.uri)
        .and_then(|e| resolve_pointer(&e.value, &target.pointer));
    match (b_val, a_val) {
        (Some(b), Some(a)) if b == a => Ok(()),
        (Some(_), Some(_)) => Err(format!("required unchanged target `{raw_target}` changed")),
        (Some(_), None) => Err(format!("required unchanged target `{raw_target}` removed")),
        (None, Some(_)) => Err(format!("required unchanged target `{raw_target}` added")),
        (None, None) => Err(format!(
            "unresolved target `{raw_target}`: missing in both before and after snapshots"
        )),
    }
}

fn check_require_absent(
    before: &BTreeMap<String, SnapshotEntry>,
    after: &BTreeMap<String, SnapshotEntry>,
    observed_scope: Option<&SnapshotScope>,
    target: &TargetRef,
    raw_target: &str,
) -> Result<(), String> {
    if let Some(entry) = after.get(&target.uri) {
        return match resolve_pointer(&entry.value, &target.pointer) {
            None => Ok(()),
            Some(actual) => Err(format!(
                "required absent target `{raw_target}` exists in after snapshot with value {actual}"
            )),
        };
    }

    if observed_scope.is_some_and(|s| scope_covers_uri(s, &target.uri)) {
        return Ok(());
    }

    if before.contains_key(&target.uri) && observed_scope.is_none() {
        return Ok(());
    }

    match observed_scope {
        None => Err(format!(
            "unresolved target `{raw_target}`: snapshot has no scope metadata to confirm URI `{}` is absent",
            target.uri
        )),
        Some(scope) if !scope.complete => Err(format!(
            "unresolved target `{raw_target}`: observed snapshot scope is incomplete for URI `{}`",
            target.uri
        )),
        Some(_) => Err(format!(
            "unresolved target `{raw_target}`: URI `{}` is outside the observed snapshot scope",
            target.uri
        )),
    }
}

/// Compare `before` and `after` snapshots and evaluate assertions in `opts`.
pub fn diff_snapshots(
    before: &BTreeMap<String, SnapshotEntry>,
    after: &BTreeMap<String, SnapshotEntry>,
    mode: &str,
    opts: &DiffOptions,
) -> Result<StateDiffReport, CliUsageError> {
    let classifier = KeyClassifier::from_slices(&opts.metadata_keys, &opts.domain_keys)?;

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
                diff_values(
                    &b.value,
                    &a.value,
                    "",
                    KeyContext::Direct(None),
                    0,
                    &classifier,
                    &mut diffs,
                )?;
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
        let count = target_domain_diff_count(before, after, &target, &classifier)?;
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
        match check_target_unchanged(before, after, &target, raw_target) {
            Ok(()) => {
                assertions.push(AssertionResult {
                    kind: "require_unchanged".to_owned(),
                    target: raw_target.clone(),
                    passed: true,
                    reason: None,
                });
            }
            Err(reason) => {
                failures.push(reason.clone());
                assertions.push(AssertionResult {
                    kind: "require_unchanged".to_owned(),
                    target: raw_target.clone(),
                    passed: false,
                    reason: Some(reason),
                });
            }
        }
    }

    for raw_target in &opts.require_exists {
        let target = resolve_target(raw_target, &all_uris)?;
        let exists = after
            .get(&target.uri)
            .and_then(|e| resolve_pointer(&e.value, &target.pointer))
            .is_some();
        if exists {
            assertions.push(AssertionResult {
                kind: "require_exists".to_owned(),
                target: raw_target.clone(),
                passed: true,
                reason: None,
            });
        } else {
            let reason =
                format!("required existing target `{raw_target}` missing in after snapshot");
            failures.push(reason.clone());
            assertions.push(AssertionResult {
                kind: "require_exists".to_owned(),
                target: raw_target.clone(),
                passed: false,
                reason: Some(reason),
            });
        }
    }

    for raw_target in &opts.require_absent {
        let target = resolve_target(raw_target, &all_uris)?;
        match check_require_absent(
            before,
            after,
            opts.observed_scope.as_ref(),
            &target,
            raw_target,
        ) {
            Ok(()) => {
                assertions.push(AssertionResult {
                    kind: "require_absent".to_owned(),
                    target: raw_target.clone(),
                    passed: true,
                    reason: None,
                });
            }
            Err(reason) => {
                failures.push(reason.clone());
                assertions.push(AssertionResult {
                    kind: "require_absent".to_owned(),
                    target: raw_target.clone(),
                    passed: false,
                    reason: Some(reason),
                });
            }
        }
    }

    for (raw_target, expected) in &opts.require_equals {
        let target = resolve_target(raw_target, &all_uris)?;
        let found = after
            .get(&target.uri)
            .and_then(|e| resolve_pointer(&e.value, &target.pointer));
        match found {
            Some(actual) if actual == expected => {
                assertions.push(AssertionResult {
                    kind: "require_equals".to_owned(),
                    target: raw_target.clone(),
                    passed: true,
                    reason: None,
                });
            }
            Some(actual) => {
                let reason = format!(
                    "required equal target `{raw_target}` mismatch: actual {actual}, expected {expected}"
                );
                failures.push(reason.clone());
                assertions.push(AssertionResult {
                    kind: "require_equals".to_owned(),
                    target: raw_target.clone(),
                    passed: false,
                    reason: Some(reason),
                });
            }
            None => {
                let reason = format!(
                    "required equal target `{raw_target}` missing in after snapshot: expected {expected}"
                );
                failures.push(reason.clone());
                assertions.push(AssertionResult {
                    kind: "require_equals".to_owned(),
                    target: raw_target.clone(),
                    passed: false,
                    reason: Some(reason),
                });
            }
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

    async fn read_uris_batched_ignore_not_found(
        &mut self,
        uris: &[String],
    ) -> Result<BTreeMap<String, SnapshotEntry>, Box<dyn std::error::Error>> {
        let mut entries = BTreeMap::new();
        for chunk in uris.chunks(STATE_BATCH_CHUNK_SIZE) {
            let res = match self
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
                Ok(r) => Ok(r),
                Err(err) => {
                    if let Some(client_err) = err.downcast_ref::<axp_client::Error>()
                        && is_unauthorized(client_err)
                    {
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
                            .await
                    } else {
                        Err(err)
                    }
                }
            };
            match res {
                Ok(resp) => {
                    self.session_established = true;
                    for (uri, entry) in resp.entries {
                        entries.insert(uri, SnapshotEntry::from(entry));
                    }
                }
                Err(err) => {
                    if let Some(axp_client::Error::Rpc { code, .. }) =
                        err.downcast_ref::<axp_client::Error>()
                        && *code == axp_transport::NOT_FOUND
                    {
                        self.session_established = true;
                        self.read_remaining_ignore_not_found(chunk, &mut entries)
                            .await?;
                        continue;
                    }
                    return Err(err);
                }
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

fn sanitize_endpoint(raw: &str) -> String {
    let without_frag = raw.split('#').next().unwrap_or(raw);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let Some((scheme, rest)) = without_query.split_once("://") else {
        return without_query.to_owned();
    };
    if scheme.eq_ignore_ascii_case("unix") {
        return without_query.to_owned();
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    format!("{scheme}://{host_port}{path}")
}

fn now_unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

async fn fetch_live_for_prefix(
    rpc: &mut StateRpcSession<'_>,
    before: &BTreeMap<String, SnapshotEntry>,
    prefix: Option<&str>,
) -> Result<BTreeMap<String, SnapshotEntry>, Box<dyn std::error::Error>> {
    let listed: BTreeSet<String> = rpc.list_uris(prefix).await?.into_iter().collect();
    let listed_vec: Vec<String> = listed.iter().cloned().collect();
    let mut after = rpc.read_uris_batched(&listed_vec).await?;

    // Read any in-scope baseline URI not returned by `state.list` (for example non-listed
    // virtual URIs), treating `NOT_FOUND` as removed.
    let missing_from_list: Vec<String> = before
        .keys()
        .filter(|uri| !after.contains_key(*uri) && prefix.is_none_or(|pfx| uri.starts_with(pfx)))
        .cloned()
        .collect();
    rpc.read_remaining_ignore_not_found(&missing_from_list, &mut after)
        .await?;
    Ok(after)
}

/// Execute `axp state snapshot`.
pub async fn state_snapshot(args: StateSnapshotArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
    let mut rpc = StateRpcSession::open(profile_name.as_deref(), &args.client_opts)?;

    let (uri_list, scope) = if !args.uris.is_empty() {
        let uri_set: BTreeSet<String> = args.uris.iter().cloned().collect();
        let list: Vec<String> = uri_set.into_iter().collect();
        let scope = SnapshotScope {
            mode: SnapshotScopeMode::Uris,
            prefix: None,
            uris: Some(list.clone()),
            complete: true,
        };
        (list, scope)
    } else if let Some(prefix) = &args.prefix {
        let uri_set: BTreeSet<String> = rpc
            .list_uris(Some(prefix.as_str()))
            .await?
            .into_iter()
            .collect();
        let list: Vec<String> = uri_set.into_iter().collect();
        let scope = SnapshotScope {
            mode: SnapshotScopeMode::Prefix,
            prefix: Some(prefix.clone()),
            uris: None,
            complete: true,
        };
        (list, scope)
    } else {
        let uri_set: BTreeSet<String> = rpc.list_uris(None).await?.into_iter().collect();
        let list: Vec<String> = uri_set.into_iter().collect();
        let scope = SnapshotScope {
            mode: SnapshotScopeMode::All,
            prefix: None,
            uris: None,
            complete: true,
        };
        (list, scope)
    };

    let entries = rpc.read_uris_batched(&uri_list).await?;

    let snapshot = StateSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        scope: Some(scope),
        captured_at_millis: Some(now_unix_millis()),
        endpoint: Some(sanitize_endpoint(&rpc.profile.url)),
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
    let _ = KeyClassifier::from_slices(&args.metadata_keys, &args.domain_keys)?;
    let require_equals = parse_require_equals_args(&args.require_equals)?;

    let (before, after, mode, observed_scope) = match (&args.against, &args.before, &args.after) {
        (Some(before_path), None, None) => {
            let parsed_before = read_snapshot_file_with_metadata(before_path)?;
            let profile_name = resolve_profile_name(args.profile.profile.as_deref())?;
            let mut rpc = StateRpcSession::open(profile_name.as_deref(), &args.client_opts)?;

            let (before, after, observed_scope) = if let Some(prefix) = args.prefix.as_deref() {
                let filtered: BTreeMap<String, SnapshotEntry> = parsed_before
                    .entries
                    .into_iter()
                    .filter(|(uri, _)| uri.starts_with(prefix))
                    .collect();
                let after = fetch_live_for_prefix(&mut rpc, &filtered, Some(prefix)).await?;
                let scope = SnapshotScope {
                    mode: SnapshotScopeMode::Prefix,
                    prefix: Some(prefix.to_owned()),
                    uris: None,
                    complete: true,
                };
                (filtered, after, Some(scope))
            } else if let Some(scope) = parsed_before.scope {
                let (before, after) = match scope.mode {
                    SnapshotScopeMode::Uris => {
                        let scope_uris = scope.uris.as_ref().ok_or_else(|| {
                            CliUsageError(
                                "invalid snapshot scope: mode `uris` requires `uris` list"
                                    .to_owned(),
                            )
                        })?;
                        let uri_set: BTreeSet<String> = scope_uris.iter().cloned().collect();
                        let uri_list: Vec<String> = uri_set.iter().cloned().collect();
                        let before: BTreeMap<String, SnapshotEntry> = parsed_before
                            .entries
                            .into_iter()
                            .filter(|(uri, _)| uri_set.contains(uri))
                            .collect();
                        let after = rpc.read_uris_batched_ignore_not_found(&uri_list).await?;
                        (before, after)
                    }
                    SnapshotScopeMode::Prefix => {
                        let prefix = scope.prefix.as_deref().ok_or_else(|| {
                            CliUsageError(
                                "invalid snapshot scope: mode `prefix` requires `prefix`"
                                    .to_owned(),
                            )
                        })?;
                        let filtered: BTreeMap<String, SnapshotEntry> = parsed_before
                            .entries
                            .into_iter()
                            .filter(|(uri, _)| uri.starts_with(prefix))
                            .collect();
                        let after =
                            fetch_live_for_prefix(&mut rpc, &filtered, Some(prefix)).await?;
                        (filtered, after)
                    }
                    SnapshotScopeMode::All => {
                        let after =
                            fetch_live_for_prefix(&mut rpc, &parsed_before.entries, None).await?;
                        (parsed_before.entries, after)
                    }
                };
                (before, after, Some(scope))
            } else if parsed_before.is_single_entry {
                let single_uris: Vec<String> = parsed_before.entries.keys().cloned().collect();
                let mut after = BTreeMap::new();
                rpc.read_remaining_ignore_not_found(&single_uris, &mut after)
                    .await?;
                let scope = SnapshotScope {
                    mode: SnapshotScopeMode::Uris,
                    prefix: None,
                    uris: Some(single_uris),
                    complete: true,
                };
                (parsed_before.entries, after, Some(scope))
            } else {
                let after = fetch_live_for_prefix(&mut rpc, &parsed_before.entries, None).await?;
                let scope = SnapshotScope {
                    mode: SnapshotScopeMode::All,
                    prefix: None,
                    uris: None,
                    complete: true,
                };
                (parsed_before.entries, after, Some(scope))
            };

            (before, after, "live", observed_scope)
        }
        (None, Some(before_path), Some(after_path)) => {
            if args.prefix.is_some() {
                return Err(Box::new(CliUsageError(
                    "--prefix is only valid with --against".to_owned(),
                )));
            }
            let parsed_before = read_snapshot_file_with_metadata(before_path)?;
            let parsed_after = read_snapshot_file_with_metadata(after_path)?;
            let observed_scope = observed_scope_from_parsed(&parsed_after);
            (
                parsed_before.entries,
                parsed_after.entries,
                "file",
                observed_scope,
            )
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
        require_exists: args.require_exists,
        require_absent: args.require_absent,
        require_equals,
        metadata_keys: args.metadata_keys,
        domain_keys: args.domain_keys,
        expect_idempotent: args.expect_idempotent,
        allow_revision_only: args.allow_revision_only,
        observed_scope,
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

    #[test]
    fn require_unchanged_truth_table() {
        let before = snap(vec![
            (
                "state://app/a",
                1,
                json!({ "same": 1, "null_same": null, "changed": "x", "removed": "bye" }),
            ),
            ("state://app/b", 1, json!({ "keep": true })),
        ]);
        let after = snap(vec![
            (
                "state://app/a",
                2,
                json!({ "same": 1, "null_same": null, "changed": "y", "added": "hi" }),
            ),
            ("state://app/b", 1, json!({ "keep": true })),
        ]);

        // (Some(x), Some(x)) and (Some(null), Some(null)) -> PASS
        let pass = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_unchanged: vec![
                    "state://app/a#/same".to_owned(),
                    "state://app/a#/null_same".to_owned(),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(pass.ok, "unexpected failures: {:?}", pass.failures);
        assert!(pass.assertions.iter().all(|a| a.passed));

        // (Some(x), Some(y)) -> FAIL (changed)
        let changed = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_unchanged: vec!["state://app/a#/changed".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!changed.ok);
        assert!(
            changed.assertions[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("changed")
        );

        // (Some(x), None) -> FAIL (removed)
        let removed = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_unchanged: vec!["state://app/a#/removed".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!removed.ok);
        assert!(
            removed.assertions[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("removed")
        );

        // (None, Some(x)) -> FAIL (added)
        let added = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_unchanged: vec!["state://app/a#/added".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!added.ok);
        assert!(
            added.assertions[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("added")
        );

        // (None, None) -> FAIL (unresolved target)
        let unresolved_ptr = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_unchanged: vec!["state://app/a#/does_not_exist".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!unresolved_ptr.ok);
        let reason = unresolved_ptr.assertions[0].reason.as_deref().unwrap();
        assert!(
            reason.contains("unresolved target")
                && reason.contains("missing in both before and after snapshots"),
            "unexpected reason: {reason}"
        );

        let unresolved_uri = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_unchanged: vec!["state://app/missing".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!unresolved_uri.ok);
        assert!(
            unresolved_uri.assertions[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("unresolved target")
        );
    }

    #[test]
    fn require_exists_absent_and_equals_assertions() {
        let before = snap(vec![("state://app/a", 1, json!({ "n": 1 }))]);
        let after = snap(vec![(
            "state://app/a",
            2,
            json!({ "n": 2, "explicit_null": null, "label": "ok" }),
        )]);

        let pass = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_exists: vec![
                    "state://app/a#/n".to_owned(),
                    "state://app/a#/explicit_null".to_owned(),
                ],
                require_absent: vec![
                    "state://app/a#/gone".to_owned(),
                    "state://app/missing_uri".to_owned(),
                ],
                require_equals: vec![
                    ("state://app/a#/n".to_owned(), json!(2)),
                    ("state://app/a#/explicit_null".to_owned(), json!(null)),
                    ("state://app/a#/label".to_owned(), json!("ok")),
                ],
                observed_scope: Some(SnapshotScope {
                    mode: SnapshotScopeMode::All,
                    prefix: None,
                    uris: None,
                    complete: true,
                }),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(pass.ok, "unexpected failures: {:?}", pass.failures);
        assert!(pass.assertions.iter().all(|a| a.passed));

        // Explicit null fails --require-absent; missing fails --require-exists; mismatch fails --require-equals.
        let fail = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                require_exists: vec![
                    "state://app/a#/gone".to_owned(),
                    "state://app/missing_uri".to_owned(),
                ],
                require_absent: vec!["state://app/a#/explicit_null".to_owned()],
                require_equals: vec![
                    ("state://app/a#/n".to_owned(), json!(99)),
                    ("state://app/a#/gone".to_owned(), json!(1)),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!fail.ok);
        assert_eq!(fail.assertions.len(), 5);
        assert!(fail.assertions.iter().all(|a| !a.passed));
        assert!(
            fail.assertions[3]
                .reason
                .as_deref()
                .unwrap()
                .contains("actual 2, expected 99")
        );

        // Invalid JSON in --require-equals returns CliUsageError.
        let err =
            parse_require_equals_args(&["state://app/a#/n".to_owned(), "{not json".to_owned()])
                .unwrap_err();
        assert!(err.0.contains("invalid JSON value"));
    }

    #[test]
    fn metadata_and_domain_key_overrides_and_conflict() {
        let before = snap(vec![(
            "state://app/orders",
            1,
            json!({
                "invoice_seq": 1,
                "order_seq": 1,
                "playback_seq": 1,
                "timestamp_format": "iso",
                "updated_at_visibility": "hidden",
                "custom_tick": 10,
            }),
        )]);
        let after = snap(vec![(
            "state://app/orders",
            2,
            json!({
                "invoice_seq": 2,
                "order_seq": 2,
                "playback_seq": 2,
                "timestamp_format": "rfc3339",
                "updated_at_visibility": "shown",
                "custom_tick": 11,
            }),
        )]);

        // Without overrides, all 5 default patterns are metadata_only and custom_tick is domain.
        let default_report =
            diff_snapshots(&before, &after, "file", &DiffOptions::default()).unwrap();
        assert_eq!(default_report.domain_diff_count, 1);
        assert_eq!(default_report.metadata_only_diff_count, 5);

        // Force invoice_seq to domain (case-insensitive) and custom_tick to metadata_only.
        let override_report = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                domain_keys: vec![
                    "INVOICE_SEQ".to_owned(),
                    "order_seq".to_owned(),
                    "playback_seq".to_owned(),
                    "timestamp_format".to_owned(),
                    "updated_at_visibility".to_owned(),
                ],
                metadata_keys: vec!["CUSTOM_TICK".to_owned()],
                require_changed: vec!["state://app/orders#/invoice_seq".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            override_report.ok,
            "unexpected failures: {:?}",
            override_report.failures
        );
        assert_eq!(override_report.domain_diff_count, 5);
        assert_eq!(override_report.metadata_only_diff_count, 1);

        // Only custom_tick changing with --metadata-key custom_tick is revision_only.
        let tick_before = snap(vec![("state://app/t", 1, json!({ "custom_tick": 1 }))]);
        let tick_after = snap(vec![("state://app/t", 2, json!({ "custom_tick": 2 }))]);
        let tick_report = diff_snapshots(
            &tick_before,
            &tick_after,
            "file",
            &DiffOptions {
                metadata_keys: vec!["custom_tick".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!tick_report.ok);
        assert!(tick_report.revision_only);
        assert_eq!(tick_report.domain_diff_count, 0);
        assert_eq!(tick_report.metadata_only_diff_count, 1);

        // Conflicting key in both flags (case-insensitive) fails with CliUsageError.
        let conflict = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                metadata_keys: vec!["custom_tick".to_owned()],
                domain_keys: vec!["CUSTOM_TICK".to_owned()],
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(conflict.0.contains("cannot appear in both"));
    }

    #[test]
    fn parses_snapshot_scope_and_metadata_backward_compatibly() {
        let scoped = json!({
            "schema_version": 1,
            "scope": {
                "mode": "uris",
                "uris": ["state://app/a", "state://app/b"],
                "complete": true
            },
            "captured_at_millis": 1_700_000_000_000u64,
            "endpoint": "http://127.0.0.1:9999",
            "entries": {
                "state://app/a": {
                    "uri": "state://app/a",
                    "content_type": "application/json",
                    "revision": 1,
                    "value": { "x": 1 }
                }
            }
        });
        let parsed = parse_snapshot_with_metadata(&scoped.to_string(), "scoped.json").unwrap();
        assert!(!parsed.is_single_entry);
        assert_eq!(parsed.captured_at_millis, Some(1_700_000_000_000u64));
        assert_eq!(parsed.endpoint.as_deref(), Some("http://127.0.0.1:9999"));
        assert_eq!(
            parsed.scope,
            Some(SnapshotScope {
                mode: SnapshotScopeMode::Uris,
                prefix: None,
                uris: Some(vec!["state://app/a".to_owned(), "state://app/b".to_owned()]),
                complete: true,
            })
        );

        let legacy = json!({
            "schema_version": 1,
            "entries": {
                "state://app/a": {
                    "uri": "state://app/a",
                    "content_type": "application/json",
                    "revision": 1,
                    "value": { "x": 1 }
                }
            }
        });
        let parsed_legacy =
            parse_snapshot_with_metadata(&legacy.to_string(), "legacy.json").unwrap();
        assert!(!parsed_legacy.is_single_entry);
        assert!(parsed_legacy.scope.is_none());
        assert!(parsed_legacy.captured_at_millis.is_none());
        assert!(parsed_legacy.endpoint.is_none());

        let single = json!({
            "uri": "state://app/a",
            "revision": 1,
            "value": { "x": 1 }
        });
        let parsed_single =
            parse_snapshot_with_metadata(&single.to_string(), "single.json").unwrap();
        assert!(parsed_single.is_single_entry);
        assert!(parsed_single.scope.is_none());
    }

    #[test]
    fn sanitize_endpoint_strips_userinfo_query_and_fragment() {
        assert_eq!(
            sanitize_endpoint("https://user:secret@example.com:8443/axp?token=abc#frag"),
            "https://example.com:8443/axp"
        );
        assert_eq!(
            sanitize_endpoint("https://user:p@ss@example.com/axp?a=1"),
            "https://example.com/axp"
        );
        assert_eq!(
            sanitize_endpoint("http://example.com/path/@handle?token=secret#x"),
            "http://example.com/path/@handle"
        );
        assert_eq!(
            sanitize_endpoint("http://127.0.0.1:4321"),
            "http://127.0.0.1:4321"
        );
        assert_eq!(
            sanitize_endpoint("unix:///tmp/user@host/axp.sock?foo=bar#baz"),
            "unix:///tmp/user@host/axp.sock"
        );
        assert_eq!(
            sanitize_endpoint("unix:/run/axp.sock?x=1#y"),
            "unix:/run/axp.sock"
        );
    }

    #[test]
    fn explicit_metadata_key_classifies_primitive_array_elements() {
        let before = snap(vec![(
            "state://app/ticks",
            1,
            json!({ "custom_ticks": [1, 2], "audit_seq": [1, 2] }),
        )]);
        let after = snap(vec![(
            "state://app/ticks",
            2,
            json!({ "custom_ticks": [1, 2, 3], "audit_seq": [1, 2, 3] }),
        )]);
        let report = diff_snapshots(
            &before,
            &after,
            "file",
            &DiffOptions {
                metadata_keys: vec!["custom_ticks".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(report.ok);
        // `custom_ticks` addition is metadata_only (explicit); `audit_seq` stays domain (heuristic).
        assert_eq!(report.metadata_only_diff_count, 1);
        assert_eq!(report.domain_diff_count, 1);
        let diffs = &report.entries[0].diffs;
        assert_eq!(
            diffs
                .iter()
                .find(|d| d.pointer == "/custom_ticks/2")
                .unwrap()
                .classification,
            DiffClassification::MetadataOnly
        );
        assert_eq!(
            diffs
                .iter()
                .find(|d| d.pointer == "/audit_seq/2")
                .unwrap()
                .classification,
            DiffClassification::Domain
        );

        // Object elements inside an explicit metadata-key array remain domain.
        let obj_before = snap(vec![(
            "state://app/ticks",
            1,
            json!({ "custom_ticks": [] }),
        )]);
        let obj_after = snap(vec![(
            "state://app/ticks",
            2,
            json!({ "custom_ticks": [{ "label": "x" }] }),
        )]);
        let obj_report = diff_snapshots(
            &obj_before,
            &obj_after,
            "file",
            &DiffOptions {
                metadata_keys: vec!["custom_ticks".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(obj_report.domain_diff_count, 1);
        assert_eq!(obj_report.metadata_only_diff_count, 0);
    }

    #[test]
    fn scope_covers_uri_handles_all_modes_and_incomplete() {
        let all_complete = SnapshotScope {
            mode: SnapshotScopeMode::All,
            prefix: None,
            uris: None,
            complete: true,
        };
        assert!(scope_covers_uri(&all_complete, "state://app/anything"));

        let all_incomplete = SnapshotScope {
            complete: false,
            ..all_complete
        };
        assert!(!scope_covers_uri(&all_incomplete, "state://app/anything"));

        let prefix_complete = SnapshotScope {
            mode: SnapshotScopeMode::Prefix,
            prefix: Some("state://app/devices/".to_owned()),
            uris: None,
            complete: true,
        };
        assert!(scope_covers_uri(&prefix_complete, "state://app/devices/1"));
        assert!(!scope_covers_uri(&prefix_complete, "state://app/other"));

        let prefix_incomplete = SnapshotScope {
            complete: false,
            ..prefix_complete
        };
        assert!(!scope_covers_uri(
            &prefix_incomplete,
            "state://app/devices/1"
        ));

        let prefix_missing = SnapshotScope {
            mode: SnapshotScopeMode::Prefix,
            prefix: None,
            uris: None,
            complete: true,
        };
        assert!(!scope_covers_uri(&prefix_missing, "state://app/devices/1"));

        let uris_complete = SnapshotScope {
            mode: SnapshotScopeMode::Uris,
            prefix: None,
            uris: Some(vec!["state://app/a".to_owned()]),
            complete: true,
        };
        assert!(scope_covers_uri(&uris_complete, "state://app/a"));
        assert!(!scope_covers_uri(&uris_complete, "state://app/b"));

        let uris_incomplete = SnapshotScope {
            complete: false,
            ..uris_complete
        };
        assert!(!scope_covers_uri(&uris_incomplete, "state://app/a"));

        // Unknown mode fails closed during deserialization.
        let unknown_mode = json!({
            "mode": "wildcard",
            "complete": true
        });
        assert!(serde_json::from_value::<SnapshotScope>(unknown_mode).is_err());
    }

    #[test]
    fn require_absent_scope_aware_truth_table() {
        let before = snap(vec![(
            "state://app/settings",
            1,
            json!({ "theme": "dark", "note": null }),
        )]);
        let after = snap(vec![(
            "state://app/settings",
            1,
            json!({ "theme": "dark", "note": null }),
        )]);
        let uris_scope = SnapshotScope {
            mode: SnapshotScopeMode::Uris,
            prefix: None,
            uris: Some(vec![
                "state://app/settings".to_owned(),
                "state://app/deleted".to_owned(),
            ]),
            complete: true,
        };

        // 1. Observed document, field absent -> PASS.
        let field_absent = diff_snapshots(
            &before,
            &after,
            "live",
            &DiffOptions {
                expect_idempotent: true,
                require_absent: vec!["state://app/settings#/missing".to_owned()],
                observed_scope: Some(uris_scope.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            field_absent.ok,
            "unexpected failures: {:?}",
            field_absent.failures
        );
        assert!(field_absent.assertions[0].passed);

        // 2. Observed document, field explicit null -> FAIL.
        let field_null = diff_snapshots(
            &before,
            &after,
            "live",
            &DiffOptions {
                expect_idempotent: true,
                require_absent: vec!["state://app/settings#/note".to_owned()],
                observed_scope: Some(uris_scope.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!field_null.ok);
        assert!(!field_null.assertions[0].passed);
        assert!(
            field_null.assertions[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("null")
        );

        // 3. Observed URI in mode "uris" confirmed absent -> PASS.
        let uri_in_scope_absent = diff_snapshots(
            &before,
            &after,
            "live",
            &DiffOptions {
                expect_idempotent: true,
                require_absent: vec!["state://app/deleted".to_owned()],
                observed_scope: Some(uris_scope.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            uri_in_scope_absent.ok,
            "unexpected failures: {:?}",
            uri_in_scope_absent.failures
        );
        assert!(uri_in_scope_absent.assertions[0].passed);

        // 4. URI outside mode "uris" -> FAIL (unresolved).
        let outside_uris = diff_snapshots(
            &before,
            &after,
            "live",
            &DiffOptions {
                expect_idempotent: true,
                require_absent: vec!["state://app/other".to_owned()],
                observed_scope: Some(uris_scope),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!outside_uris.ok);
        let reason = outside_uris.assertions[0].reason.as_deref().unwrap();
        assert!(
            reason.contains("unresolved target")
                && reason.contains("outside the observed snapshot scope"),
            "unexpected reason: {reason}"
        );

        // 5. URI outside mode "prefix" -> FAIL (unresolved).
        let outside_prefix = diff_snapshots(
            &before,
            &after,
            "live",
            &DiffOptions {
                expect_idempotent: true,
                require_absent: vec!["state://app/other".to_owned()],
                observed_scope: Some(SnapshotScope {
                    mode: SnapshotScopeMode::Prefix,
                    prefix: Some("state://app/devices/".to_owned()),
                    uris: None,
                    complete: true,
                }),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!outside_prefix.ok);
        let reason = outside_prefix.assertions[0].reason.as_deref().unwrap();
        assert!(
            reason.contains("unresolved target")
                && reason.contains("outside the observed snapshot scope"),
            "unexpected reason: {reason}"
        );

        // 6. complete: false snapshot -> FAIL (unresolved).
        let incomplete = diff_snapshots(
            &before,
            &after,
            "live",
            &DiffOptions {
                expect_idempotent: true,
                require_absent: vec!["state://app/deleted".to_owned()],
                observed_scope: Some(SnapshotScope {
                    mode: SnapshotScopeMode::Uris,
                    prefix: None,
                    uris: Some(vec!["state://app/deleted".to_owned()]),
                    complete: false,
                }),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!incomplete.ok);
        let reason = incomplete.assertions[0].reason.as_deref().unwrap();
        assert!(
            reason.contains("unresolved target") && reason.contains("incomplete"),
            "unexpected reason: {reason}"
        );

        // 7. Offline comparison of two partial snapshots (mode "uris" and single state.read entry)
        // with out-of-scope --require-absent -> FAIL (unresolved).
        let partial_json = json!({
            "schema_version": 1,
            "scope": {
                "mode": "uris",
                "uris": ["state://app/settings"],
                "complete": true
            },
            "entries": {
                "state://app/settings": {
                    "uri": "state://app/settings",
                    "content_type": "application/json",
                    "revision": 1,
                    "value": { "theme": "dark" }
                }
            }
        });
        let p_before = parse_snapshot_with_metadata(&partial_json.to_string(), "b.json").unwrap();
        let p_after = parse_snapshot_with_metadata(&partial_json.to_string(), "a.json").unwrap();
        let offline_partial = diff_snapshots(
            &p_before.entries,
            &p_after.entries,
            "file",
            &DiffOptions {
                expect_idempotent: true,
                require_absent: vec!["state://app/other".to_owned()],
                observed_scope: observed_scope_from_parsed(&p_after),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!offline_partial.ok);
        assert!(
            offline_partial.assertions[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("unresolved target")
        );

        let single_json = json!({
            "uri": "state://app/settings",
            "revision": 1,
            "value": { "theme": "dark" }
        });
        let s_before = parse_snapshot_with_metadata(&single_json.to_string(), "sb.json").unwrap();
        let s_after = parse_snapshot_with_metadata(&single_json.to_string(), "sa.json").unwrap();
        let offline_single = diff_snapshots(
            &s_before.entries,
            &s_after.entries,
            "file",
            &DiffOptions {
                expect_idempotent: true,
                require_absent: vec!["state://app/other".to_owned()],
                observed_scope: observed_scope_from_parsed(&s_after),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!offline_single.ok);
        assert!(
            offline_single.assertions[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("unresolved target")
        );

        // Single-entry `before` removed when `after` is a different single-entry URI -> FAIL (unresolved).
        let other_single_json = json!({
            "uri": "state://app/other",
            "revision": 1,
            "value": { "ok": true }
        });
        let s_other =
            parse_snapshot_with_metadata(&other_single_json.to_string(), "other.json").unwrap();
        let cross_single = diff_snapshots(
            &s_before.entries,
            &s_other.entries,
            "file",
            &DiffOptions {
                require_absent: vec!["state://app/settings".to_owned()],
                observed_scope: observed_scope_from_parsed(&s_other),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!cross_single.ok);
        assert!(
            cross_single.assertions[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("unresolved target")
        );

        // 8. Legacy unscoped flat map: unknown URI -> FAIL (unresolved); URI in before and removed in after -> PASS.
        let legacy_before = json!({
            "entries": {
                "state://app/settings": {
                    "uri": "state://app/settings",
                    "content_type": "application/json",
                    "revision": 1,
                    "value": { "theme": "dark" }
                }
            }
        });
        let legacy_after = json!({
            "entries": {}
        });
        let lb = parse_snapshot_with_metadata(&legacy_before.to_string(), "lb.json").unwrap();
        let la = parse_snapshot_with_metadata(&legacy_after.to_string(), "la.json").unwrap();
        assert!(observed_scope_from_parsed(&la).is_none());

        let legacy_unknown = diff_snapshots(
            &lb.entries,
            &la.entries,
            "file",
            &DiffOptions {
                require_absent: vec!["state://app/never_seen".to_owned()],
                observed_scope: observed_scope_from_parsed(&la),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!legacy_unknown.ok);
        let reason = legacy_unknown.assertions[0].reason.as_deref().unwrap();
        assert!(
            reason.contains("unresolved target") && reason.contains("no scope metadata"),
            "unexpected reason: {reason}"
        );

        let legacy_removed = diff_snapshots(
            &lb.entries,
            &la.entries,
            "file",
            &DiffOptions {
                require_absent: vec!["state://app/settings".to_owned()],
                observed_scope: observed_scope_from_parsed(&la),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            legacy_removed.ok,
            "unexpected failures: {:?}",
            legacy_removed.failures
        );
        assert!(legacy_removed.assertions[0].passed);
    }
}
