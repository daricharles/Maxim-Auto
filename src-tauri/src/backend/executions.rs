//! Strictly typed backend payload models and validators for Executions, Findings & Evidence.
//!
//! Security properties:
//! - Enforces `allows_execution == false` and `allows_runtime_launch == false` on all
//!   Checkpoint B preparation payloads.
//! - Rejects unknown execution/cleanup/severity enum values (`serde` strict deserialization).
//! - Validates all UUIDs and pagination bounds strictly before and after HTTP transport.

use crate::backend::assessments::PolicyOutcome;
use crate::backend::client::BackendClientError;
use crate::backend::engagements::ValidatedUuid;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_EXECUTION_FINDINGS_LIMIT: u32 = 100;
pub const MAX_EXECUTION_FINDINGS_LIMIT: u32 = 200;
pub const DEFAULT_EXECUTION_EVIDENCE_LIMIT: u32 = 50;
pub const MAX_EXECUTION_EVIDENCE_LIMIT: u32 = 100;
pub const MAX_EXECUTION_PAGE_OFFSET: u32 = 1_000_000;
pub const MAX_EXECUTION_CANCEL_REASON_LEN: usize = 512;
pub const MIN_EXECUTION_TIMEOUT_SECONDS: u32 = 1;
pub const MAX_EXECUTION_TIMEOUT_SECONDS: u32 = 1800;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    PolicyBlocked,
    Queued,
    Preparing,
    Running,
    Cancelling,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStatus {
    NotStarted,
    Pending,
    Verified,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    Rootful,
    Rootless,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendExecutionCreatePayload {
    pub tool_id: String,
    pub tool_version: String,
    pub tool_config: Value,
    pub timeout_seconds: u32,
}

impl BackendExecutionCreatePayload {
    pub fn new(
        tool_id: String,
        tool_version: String,
        tool_config: Option<Value>,
        timeout_seconds: Option<u32>,
    ) -> Result<Self, BackendClientError> {
        let tid = tool_id.trim().to_string();
        let tver = tool_version.trim().to_string();
        if tid.is_empty() || tid.len() > 128 {
            return Err(BackendClientError::InvalidRequest);
        }
        if tver.is_empty() || tver.len() > 64 {
            return Err(BackendClientError::InvalidRequest);
        }
        let cfg = tool_config.unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        if !cfg.is_object() {
            return Err(BackendClientError::InvalidRequest);
        }
        let timeout = timeout_seconds.unwrap_or(300);
        if !(MIN_EXECUTION_TIMEOUT_SECONDS..=MAX_EXECUTION_TIMEOUT_SECONDS).contains(&timeout) {
            return Err(BackendClientError::InvalidRequest);
        }
        Ok(Self {
            tool_id: tid,
            tool_version: tver,
            tool_config: cfg,
            timeout_seconds: timeout,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendExecutionCancelPayload {
    pub reason: Option<String>,
}

impl BackendExecutionCancelPayload {
    pub fn new(reason: Option<String>) -> Result<Self, BackendClientError> {
        match reason {
            None => Ok(Self { reason: None }),
            Some(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() || trimmed.len() > MAX_EXECUTION_CANCEL_REASON_LEN {
                    return Err(BackendClientError::InvalidRequest);
                }
                Ok(Self {
                    reason: Some(trimmed),
                })
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendExecutionPayload {
    pub id: String,
    pub assessment_id: String,
    pub engagement_id: String,
    pub target_id: String,
    pub attempt_number: u32,
    pub checkpoint_a_snapshot_id: String,
    pub checkpoint_b_snapshot_id: String,
    pub checkpoint_b_outcome: PolicyOutcome,
    pub checkpoint_b_reason_codes: Vec<String>,
    pub allows_execution: bool,
    pub tool_id: String,
    pub tool_version: String,
    pub tool_image_digest: Option<String>,
    pub tool_config: Value,
    pub status: ExecutionStatus,
    pub worker_id: Option<String>,
    pub container_id: Option<String>,
    pub exit_code: Option<i32>,
    pub cleanup_status: CleanupStatus,
    pub timeout_seconds: u32,
    pub cancellation_requested_at: Option<String>,
    pub cancellation_reason: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub run_id: Option<String>,
    pub tool_slot_index: Option<u32>,
    /// `None` only for executions recorded before runtime assignment existed.
    pub runtime_kind: Option<RuntimeKind>,
    pub daemon_id: Option<String>,
    /// ADR-020: recorded, backend-derived. `unclassified` / `unrecorded` marks a legacy row.
    /// Optional so a fixture or an older backend that omits them still deserializes.
    pub execution_class: Option<String>,
    pub network_mode: Option<String>,
    pub class_basis: Option<String>,
}

/// The backend's `202` answer to a real-launch request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendRealLaunchPayload {
    pub execution_id: String,
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendExecutionPreparePayload {
    pub checkpoint_outcome: PolicyOutcome,
    pub checkpoint_snapshot_id: Option<String>,
    pub reason_codes: Vec<String>,
    pub explanation: String,
    pub queued_for_future_worker: bool,
    pub allows_runtime_launch: bool,
    pub execution: Option<BackendExecutionPayload>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendFindingPayload {
    pub id: String,
    pub stable_key: String,
    pub execution_id: String,
    pub assessment_id: String,
    pub engagement_id: String,
    pub target_id: String,
    pub scanner_id: String,
    pub scanner_version: String,
    pub title: String,
    pub description: String,
    pub severity: FindingSeverity,
    pub affected_asset: String,
    pub is_simulated: bool,
    pub evidence_id: Option<String>,
    pub metadata: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendFindingListPayload {
    pub items: Vec<BackendFindingPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendEvidencePayload {
    pub id: String,
    pub execution_id: String,
    pub assessment_id: String,
    pub engagement_id: String,
    pub artifact_kind: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub hash_algorithm: String,
    pub sha256_digest: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendEvidenceListPayload {
    pub items: Vec<BackendEvidencePayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendExecutionAdapterReadinessPayload {
    pub tool_id: String,
    pub tool_version: String,
    pub display_name: String,
    pub pinned_commit_sha: Option<String>,
    pub supported_target_types: Vec<String>,
    pub requires_llm_broker: bool,
    pub requires_temporal_sidecar: bool,
    pub requires_source_mount_ro: bool,
    pub network_mode: String,
    pub output_formats: Vec<String>,
    pub is_simulated: bool,
    pub default_timeout_seconds: u32,
    pub max_timeout_seconds: u32,
    pub ready: bool,
    pub readiness_reason_code: String,
    pub readiness_detail: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendExecutionAdapterListPayload {
    pub items: Vec<BackendExecutionAdapterReadinessPayload>,
    pub builder_isolation_mode: String,
    pub builder_isolation_note: String,
}

pub fn validate_execution_adapter_list_payload(
    payload: BackendExecutionAdapterListPayload,
) -> Result<BackendExecutionAdapterListPayload, BackendClientError> {
    if !matches!(
        payload.builder_isolation_mode.as_str(),
        "rootless_docker" | "rootful_docker_constrained" | "unavailable"
    ) {
        return Err(BackendClientError::InvalidResponse(
            "execution adapters returned invalid builder_isolation_mode".to_string(),
        ));
    }
    if payload.builder_isolation_note.trim().is_empty() {
        return Err(BackendClientError::InvalidResponse(
            "execution adapters returned empty builder_isolation_note".to_string(),
        ));
    }
    for item in &payload.items {
        if item.tool_id.trim().is_empty()
            || item.tool_version.trim().is_empty()
            || item.display_name.trim().is_empty()
            || item.network_mode.trim().is_empty()
            || item.readiness_reason_code.trim().is_empty()
            || item.readiness_detail.trim().is_empty()
        {
            return Err(BackendClientError::InvalidResponse(
                "execution adapter entry contained empty required field".to_string(),
            ));
        }
        if item.default_timeout_seconds == 0
            || item.max_timeout_seconds < item.default_timeout_seconds
        {
            return Err(BackendClientError::InvalidResponse(
                "execution adapter entry contained invalid timeout bounds".to_string(),
            ));
        }
        if item.ready && item.readiness_reason_code != "READY" {
            return Err(BackendClientError::InvalidResponse(
                "ready execution adapter must report READY reason code".to_string(),
            ));
        }
        if let Some(ref sha) = item.pinned_commit_sha {
            if !(7..=64).contains(&sha.len()) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BackendClientError::InvalidResponse(
                    "execution adapter pinned_commit_sha is invalid".to_string(),
                ));
            }
        }
    }
    Ok(payload)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendExecutionListPayload {
    pub items: Vec<BackendExecutionPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendLogStreamPayload {
    pub kind: String,
    pub evidence_id: String,
    pub size_bytes: u64,
    pub sha256_digest: String,
    pub integrity_verified: bool,
    pub truncated: bool,
    pub content: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendExecutionLogsPayload {
    pub execution_id: String,
    pub streams: Vec<BackendLogStreamPayload>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendEvidenceIntegrityPayload {
    pub evidence_id: String,
    pub execution_id: String,
    pub sha256_digest: String,
    pub size_bytes: u64,
    pub verified: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAssessmentReportPayload {
    pub report: Value,
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn invalid(message: &str) -> BackendClientError {
    BackendClientError::InvalidResponse(message.to_string())
}

pub fn validate_execution_list_payload(
    payload: BackendExecutionListPayload,
) -> Result<BackendExecutionListPayload, BackendClientError> {
    let items = payload
        .items
        .into_iter()
        .map(validate_execution_payload)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(BackendExecutionListPayload { items, ..payload })
}

pub fn validate_execution_logs_payload(
    payload: BackendExecutionLogsPayload,
) -> Result<BackendExecutionLogsPayload, BackendClientError> {
    ValidatedUuid::parse(&payload.execution_id)
        .map_err(|_| invalid("Logs payload contains invalid execution_id UUID."))?;
    for stream in &payload.streams {
        ValidatedUuid::parse(&stream.evidence_id)
            .map_err(|_| invalid("Logs payload contains invalid evidence_id UUID."))?;
        if !matches!(
            stream.kind.as_str(),
            "stdout_raw" | "stderr_raw" | "structured_output"
        ) {
            return Err(invalid("Logs payload contains unknown stream kind."));
        }
        if !is_sha256_hex(&stream.sha256_digest) {
            return Err(invalid("Logs payload contains invalid sha256_digest."));
        }
        // Content must never be presented for evidence that failed verification.
        if !stream.integrity_verified && stream.content.is_some() {
            return Err(invalid(
                "Logs payload returned content for unverified evidence.",
            ));
        }
    }
    Ok(payload)
}

pub fn validate_evidence_integrity_payload(
    payload: BackendEvidenceIntegrityPayload,
) -> Result<BackendEvidenceIntegrityPayload, BackendClientError> {
    ValidatedUuid::parse(&payload.execution_id)
        .map_err(|_| invalid("Integrity payload contains invalid execution_id UUID."))?;
    ValidatedUuid::parse(&payload.evidence_id)
        .map_err(|_| invalid("Integrity payload contains invalid evidence_id UUID."))?;
    if !is_sha256_hex(&payload.sha256_digest) {
        return Err(invalid("Integrity payload contains invalid sha256_digest."));
    }
    Ok(payload)
}

pub fn validate_assessment_report_payload(
    payload: BackendAssessmentReportPayload,
) -> Result<BackendAssessmentReportPayload, BackendClientError> {
    let ok = payload
        .report
        .as_object()
        .is_some_and(|o| o.get("schema_version").is_some_and(Value::is_string));
    if !ok {
        return Err(invalid("Report payload is missing a schema_version."));
    }
    Ok(payload)
}

pub fn validate_execution_payload(
    payload: BackendExecutionPayload,
) -> Result<BackendExecutionPayload, BackendClientError> {
    if payload.allows_execution {
        return Err(BackendClientError::InvalidResponse(
            "Backend execution payload violated allows_execution=false invariant.".to_string(),
        ));
    }
    if let Some(run_id) = &payload.run_id {
        ValidatedUuid::parse(run_id).map_err(|_| {
            BackendClientError::InvalidResponse(
                "Execution payload contains invalid run_id UUID.".into(),
            )
        })?;
    }
    if let Some(daemon_id) = &payload.daemon_id {
        let well_formed = (8..=128).contains(&daemon_id.len())
            && daemon_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b':' || c == b'-');
        if !well_formed || payload.runtime_kind.is_none() {
            return Err(BackendClientError::InvalidResponse(
                "Execution payload contains an invalid daemon identity.".into(),
            ));
        }
    }
    ValidatedUuid::parse(&payload.id).map_err(|_| {
        BackendClientError::InvalidResponse("Execution payload contains invalid id UUID.".into())
    })?;
    ValidatedUuid::parse(&payload.assessment_id).map_err(|_| {
        BackendClientError::InvalidResponse(
            "Execution payload contains invalid assessment_id UUID.".into(),
        )
    })?;
    ValidatedUuid::parse(&payload.engagement_id).map_err(|_| {
        BackendClientError::InvalidResponse(
            "Execution payload contains invalid engagement_id UUID.".into(),
        )
    })?;
    ValidatedUuid::parse(&payload.target_id).map_err(|_| {
        BackendClientError::InvalidResponse(
            "Execution payload contains invalid target_id UUID.".into(),
        )
    })?;
    Ok(payload)
}

pub fn validate_execution_prepare_payload(
    mut payload: BackendExecutionPreparePayload,
) -> Result<BackendExecutionPreparePayload, BackendClientError> {
    if payload.allows_runtime_launch {
        return Err(BackendClientError::InvalidResponse(
            "Backend prepare payload violated allows_runtime_launch=false invariant.".to_string(),
        ));
    }
    if let Some(exec) = payload.execution.take() {
        payload.execution = Some(validate_execution_payload(exec)?);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn payload(extra: Value) -> Value {
        let id = "11111111-1111-4111-8111-111111111111";
        let mut base = json!({
            "id": id, "assessment_id": id, "engagement_id": id, "target_id": id,
            "attempt_number": 1, "checkpoint_a_snapshot_id": id,
            "checkpoint_b_snapshot_id": id, "checkpoint_b_outcome": "allow",
            "checkpoint_b_reason_codes": [], "allows_execution": false,
            "tool_id": "mock-scanner", "tool_version": "1.0.0", "tool_image_digest": null,
            "tool_config": {}, "status": "queued", "worker_id": null, "container_id": null,
            "exit_code": null, "cleanup_status": "not_started", "timeout_seconds": 60,
            "cancellation_requested_at": null, "cancellation_reason": null,
            "started_at": null, "finished_at": null,
            "created_at": "2026-12-20T00:00:00Z", "updated_at": "2026-12-20T00:00:00Z",
            "run_id": id, "tool_slot_index": 0,
            "runtime_kind": "rootless", "daemon_id": "eacbd816-859f-4767-9372-375225e50670"
        });
        for (key, value) in extra.as_object().expect("object") {
            base[key] = value.clone();
        }
        base
    }

    fn accepted(value: Value) -> bool {
        serde_json::from_value::<BackendExecutionPayload>(value)
            .ok()
            .is_some_and(|p| validate_execution_payload(p).is_ok())
    }

    #[test]
    fn accepts_runtime_assignment_and_legacy_nulls() {
        assert!(accepted(payload(json!({}))));
        assert!(accepted(payload(
            json!({"runtime_kind": null, "daemon_id": null, "run_id": null, "tool_slot_index": null})
        )));
    }

    #[test]
    fn rejects_invalid_runtime_assignment() {
        for bad in [
            json!({"runtime_kind": "podman"}),
            json!({"daemon_id": "short"}),
            json!({"daemon_id": "has spaces in it"}),
            json!({"runtime_kind": null}),
            json!({"run_id": "not-a-uuid"}),
            json!({"unexpected": 1}),
        ] {
            assert!(!accepted(payload(bad.clone())), "accepted {bad}");
        }
    }

    #[test]
    fn validates_execution_adapter_list_payload() {
        let make = || BackendExecutionAdapterListPayload {
            builder_isolation_mode: "rootless_docker".to_string(),
            builder_isolation_note: "Rootless daemon active.".to_string(),
            items: vec![BackendExecutionAdapterReadinessPayload {
                tool_id: "mock-scanner".to_string(),
                tool_version: "1.0.0".to_string(),
                display_name: "Mock Scanner".to_string(),
                pinned_commit_sha: Some("ccd96a286f635c6d1d7ccab1e353f7146ed81fc0".to_string()),
                supported_target_types: vec!["url".to_string()],
                requires_llm_broker: false,
                requires_temporal_sidecar: false,
                requires_source_mount_ro: false,
                network_mode: "none".to_string(),
                output_formats: vec!["json".to_string()],
                is_simulated: true,
                default_timeout_seconds: 30,
                max_timeout_seconds: 120,
                ready: true,
                readiness_reason_code: "READY".to_string(),
                readiness_detail: "Ready.".to_string(),
            }],
        };

        assert!(validate_execution_adapter_list_payload(make()).is_ok());

        let mut bad_mode = make();
        bad_mode.builder_isolation_mode = "privileged_host".to_string();
        assert!(validate_execution_adapter_list_payload(bad_mode).is_err());

        let mut bad_timeout = make();
        bad_timeout.items[0].default_timeout_seconds = 121;
        assert!(validate_execution_adapter_list_payload(bad_timeout).is_err());

        let mut bad_ready = make();
        bad_ready.items[0].readiness_reason_code = "RUNTIME_NOT_IMPLEMENTED".to_string();
        assert!(validate_execution_adapter_list_payload(bad_ready).is_err());

        let mut bad_tool = make();
        bad_tool.items[0].tool_id = "   ".to_string();
        assert!(validate_execution_adapter_list_payload(bad_tool).is_err());

        let mut bad_sha = make();
        bad_sha.items[0].pinned_commit_sha = Some("not-hex!".to_string());
        assert!(validate_execution_adapter_list_payload(bad_sha).is_err());
    }

    const UUID_A: &str = "11111111-1111-4111-8111-111111111111";

    fn logs(extra: Value) -> Value {
        let mut v = json!({
            "execution_id": UUID_A,
            "streams": [{
                "kind": "structured_output", "evidence_id": UUID_A, "size_bytes": 5,
                "sha256_digest": "a".repeat(64), "integrity_verified": true,
                "truncated": false, "content": "hello"
            }]
        });
        for (k, val) in extra.as_object().expect("object") {
            v[k] = val.clone();
        }
        v
    }

    fn logs_ok(v: Value) -> bool {
        serde_json::from_value::<BackendExecutionLogsPayload>(v)
            .ok()
            .is_some_and(|p| validate_execution_logs_payload(p).is_ok())
    }

    #[test]
    fn logs_payload_accepts_verified_and_rejects_malformed() {
        assert!(logs_ok(logs(json!({}))));
        assert!(!logs_ok(logs(json!({"execution_id": "nope"}))));
        assert!(!logs_ok(logs(json!({"unexpected": 1}))));
        for bad_stream in [
            json!({"kind": "shell_history"}),
            json!({"evidence_id": "nope"}),
            json!({"sha256_digest": "xyz"}),
            // Unverified evidence must never carry content.
            json!({"integrity_verified": false}),
        ] {
            let mut v = logs(json!({}));
            for (k, val) in bad_stream.as_object().expect("object") {
                v["streams"][0][k] = val.clone();
            }
            assert!(!logs_ok(v), "accepted {bad_stream}");
        }
        let mut unverified = logs(json!({}));
        unverified["streams"][0]["integrity_verified"] = json!(false);
        unverified["streams"][0]["content"] = Value::Null;
        assert!(logs_ok(unverified));
    }

    #[test]
    fn integrity_and_report_payloads_are_validated() {
        let good = json!({
            "evidence_id": UUID_A, "execution_id": UUID_A, "sha256_digest": "b".repeat(64),
            "size_bytes": 1, "verified": true, "detail": "ok"
        });
        let parse = |v: Value| {
            serde_json::from_value::<BackendEvidenceIntegrityPayload>(v)
                .ok()
                .is_some_and(|p| validate_evidence_integrity_payload(p).is_ok())
        };
        assert!(parse(good.clone()));
        let mut bad = good.clone();
        bad["sha256_digest"] = json!("short");
        assert!(!parse(bad));
        let mut extra = good;
        extra["host_path"] = json!("/etc/passwd");
        assert!(!parse(extra));

        let report = |v: Value| {
            serde_json::from_value::<BackendAssessmentReportPayload>(v)
                .ok()
                .is_some_and(|p| validate_assessment_report_payload(p).is_ok())
        };
        assert!(report(json!({"report": {"schema_version": "1.0"}})));
        assert!(!report(json!({"report": {}})));
        assert!(!report(json!({"report": []})));
    }

    #[test]
    fn execution_list_payload_validates_every_item() {
        let item = payload(json!({}));
        let ok = json!({"items": [item.clone()], "total": 1, "limit": 50, "offset": 0});
        let parsed: BackendExecutionListPayload = serde_json::from_value(ok).expect("parse");
        assert!(validate_execution_list_payload(parsed).is_ok());
        let mut bad_item = item;
        bad_item["allows_execution"] = json!(true);
        let bad = json!({"items": [bad_item], "total": 1, "limit": 50, "offset": 0});
        let parsed: BackendExecutionListPayload = serde_json::from_value(bad).expect("parse");
        assert!(validate_execution_list_payload(parsed).is_err());
    }
}
