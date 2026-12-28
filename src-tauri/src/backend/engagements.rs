//! Typed backend DTOs, validated inputs, and response invariant checks for
//! Engagements, Targets, and Authorization Records (Phase 3A.2).
//!
//! Security boundary:
//! - `ValidatedUuid` strictly enforces lowercase canonical 36-character RFC 4122
//!   UUIDs before constructing any loopback API path, preventing path traversal,
//!   query injection, or arbitrary URL manipulation.
//! - Response DTOs use `#[serde(deny_unknown_fields)]` to match the backend's
//!   strict `extra="forbid"` Pydantic schemas and reject unexpected fields.
//! - Sensitive fields such as authorization notes are never logged.

use crate::backend::client::BackendClientError;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// Default page size for engagement, target, and authorization listings.
pub const DEFAULT_PAGE_LIMIT: u32 = 50;

/// Maximum page size matching FastAPI `MAX_LIST_LIMIT = 100`.
pub const MAX_PAGE_LIMIT: u32 = 100;

/// Upper bound on pagination offset.
pub const MAX_PAGE_OFFSET: u32 = 1_000_000;

/// Maximum serialized JSON request size for engagement/target/authorization mutations (16 KiB).
pub const MAX_MUTATION_REQUEST_BYTES: usize = 16 * 1024;

/// Maximum response size for paginated list endpoints (1 MiB).
pub const MAX_LIST_RESPONSE_BYTES: usize = 1024 * 1024;

pub const MAX_NAME_LEN: usize = 128;
pub const MAX_DESCRIPTION_LEN: usize = 2000;
pub const MAX_TARGET_VALUE_LEN: usize = 2048;
pub const MAX_AUTH_REFERENCE_LEN: usize = 256;
pub const MAX_AUTHORIZED_BY_LEN: usize = 256;
pub const MAX_AUTH_NOTES_LEN: usize = 4000;

/// Strictly validated canonical lowercase RFC 4122 UUID (`8-4-4-4-12` hex).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedUuid(String);

impl ValidatedUuid {
    /// Parse and normalize a canonical 36-character UUID string.
    ///
    /// Rejects whitespace, path separators, query characters, non-hex characters,
    /// and wrong segment lengths before any URL path is built.
    pub fn parse(raw: &str) -> Result<Self, BackendClientError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 36 {
            return Err(BackendClientError::InvalidRequest);
        }
        for (idx, &b) in bytes.iter().enumerate() {
            let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
            if is_hyphen_pos {
                if b != b'-' {
                    return Err(BackendClientError::InvalidRequest);
                }
            } else if !b.is_ascii_hexdigit() {
                return Err(BackendClientError::InvalidRequest);
            }
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ValidatedUuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Custom serde deserializer distinguishing omitted JSON field (`None`)
/// from explicit JSON `null` (`Some(None)`) and present value (`Some(Some(T))`).
pub fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Engagement lifecycle status matching FastAPI `EngagementStatus`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EngagementStatus {
    Draft,
    Active,
    Completed,
    Archived,
}

impl EngagementStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Archived => "archived",
        }
    }
}

/// Supported target asset category matching FastAPI `TargetType`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TargetType {
    Hostname,
    Ip,
    Cidr,
    Url,
}

// ---------------------------------------------------------------------------
// Validated Query Contracts
// ---------------------------------------------------------------------------

/// Validated pagination and optional status filter for `GET /api/v1/engagements`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagementsListQuery {
    pub limit: u32,
    pub offset: u32,
    pub status: Option<EngagementStatus>,
}

impl Default for EngagementsListQuery {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PAGE_LIMIT,
            offset: 0,
            status: None,
        }
    }
}

impl EngagementsListQuery {
    pub fn validate(
        limit: Option<u32>,
        offset: Option<u32>,
        status: Option<EngagementStatus>,
    ) -> Result<Self, BackendClientError> {
        let (resolved_limit, resolved_offset) = validate_pagination(limit, offset)?;
        Ok(Self {
            limit: resolved_limit,
            offset: resolved_offset,
            status,
        })
    }
}

/// Validated pagination parameters for engagement-scoped list endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaginationQuery {
    pub limit: u32,
    pub offset: u32,
}

impl Default for PaginationQuery {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PAGE_LIMIT,
            offset: 0,
        }
    }
}

impl PaginationQuery {
    pub fn validate(limit: Option<u32>, offset: Option<u32>) -> Result<Self, BackendClientError> {
        let (resolved_limit, resolved_offset) = validate_pagination(limit, offset)?;
        Ok(Self {
            limit: resolved_limit,
            offset: resolved_offset,
        })
    }
}

fn validate_pagination(
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<(u32, u32), BackendClientError> {
    let resolved_limit = limit.unwrap_or(DEFAULT_PAGE_LIMIT);
    if resolved_limit == 0 || resolved_limit > MAX_PAGE_LIMIT {
        return Err(BackendClientError::InvalidRequest);
    }
    let resolved_offset = offset.unwrap_or(0);
    if resolved_offset > MAX_PAGE_OFFSET {
        return Err(BackendClientError::InvalidRequest);
    }
    Ok((resolved_limit, resolved_offset))
}

// ---------------------------------------------------------------------------
// Backend Request Payloads (snake_case matching FastAPI Pydantic schemas)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendEngagementCreatePayload {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub status: EngagementStatus,
}

impl BackendEngagementCreatePayload {
    pub fn validate(
        name: String,
        description: Option<String>,
        status: Option<EngagementStatus>,
    ) -> Result<Self, BackendClientError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.chars().count() > MAX_NAME_LEN {
            return Err(BackendClientError::InvalidRequest);
        }
        if let Some(ref desc) = description {
            if desc.chars().count() > MAX_DESCRIPTION_LEN {
                return Err(BackendClientError::InvalidRequest);
            }
        }
        Ok(Self {
            name: trimmed_name.to_string(),
            description,
            status: status.unwrap_or(EngagementStatus::Draft),
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendEngagementUpdatePayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<EngagementStatus>,
}

impl BackendEngagementUpdatePayload {
    pub fn validate(
        name: Option<String>,
        description: Option<Option<String>>,
        status: Option<EngagementStatus>,
    ) -> Result<Self, BackendClientError> {
        if name.is_none() && description.is_none() && status.is_none() {
            return Err(BackendClientError::InvalidRequest);
        }
        let validated_name = match name {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.chars().count() > MAX_NAME_LEN {
                    return Err(BackendClientError::InvalidRequest);
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        if let Some(Some(ref desc)) = description {
            if desc.chars().count() > MAX_DESCRIPTION_LEN {
                return Err(BackendClientError::InvalidRequest);
            }
        }
        Ok(Self {
            name: validated_name,
            description,
            status,
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendTargetCreatePayload {
    pub name: String,
    pub target_type: TargetType,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl BackendTargetCreatePayload {
    pub fn validate(
        name: String,
        target_type: TargetType,
        value: String,
        description: Option<String>,
    ) -> Result<Self, BackendClientError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.chars().count() > MAX_NAME_LEN {
            return Err(BackendClientError::InvalidRequest);
        }
        if value.trim().is_empty() || value.chars().count() > MAX_TARGET_VALUE_LEN {
            return Err(BackendClientError::InvalidRequest);
        }
        if let Some(ref desc) = description {
            if desc.chars().count() > MAX_DESCRIPTION_LEN {
                return Err(BackendClientError::InvalidRequest);
            }
        }
        Ok(Self {
            name: trimmed_name.to_string(),
            target_type,
            value,
            description,
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendTargetUpdatePayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<Option<String>>,
}

impl BackendTargetUpdatePayload {
    pub fn validate(
        name: Option<String>,
        description: Option<Option<String>>,
    ) -> Result<Self, BackendClientError> {
        if name.is_none() && description.is_none() {
            return Err(BackendClientError::InvalidRequest);
        }
        let validated_name = match name {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.chars().count() > MAX_NAME_LEN {
                    return Err(BackendClientError::InvalidRequest);
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        if let Some(Some(ref desc)) = description {
            if desc.chars().count() > MAX_DESCRIPTION_LEN {
                return Err(BackendClientError::InvalidRequest);
            }
        }
        Ok(Self {
            name: validated_name,
            description,
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendAuthorizationCreatePayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl BackendAuthorizationCreatePayload {
    pub fn validate(
        authorization_reference: Option<String>,
        authorized_by: Option<String>,
        valid_from: Option<String>,
        valid_until: Option<String>,
        notes: Option<String>,
    ) -> Result<Self, BackendClientError> {
        validate_opt_len(authorization_reference.as_deref(), MAX_AUTH_REFERENCE_LEN)?;
        validate_opt_len(authorized_by.as_deref(), MAX_AUTHORIZED_BY_LEN)?;
        validate_opt_timestamp(valid_from.as_deref())?;
        validate_opt_timestamp(valid_until.as_deref())?;
        validate_opt_len(notes.as_deref(), MAX_AUTH_NOTES_LEN)?;
        Ok(Self {
            authorization_reference,
            authorized_by,
            valid_from,
            valid_until,
            notes,
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendAuthorizationUpdatePayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_reference: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Option<String>>,
}

impl BackendAuthorizationUpdatePayload {
    pub fn validate(
        authorization_reference: Option<Option<String>>,
        authorized_by: Option<Option<String>>,
        valid_from: Option<Option<String>>,
        valid_until: Option<Option<String>>,
        notes: Option<Option<String>>,
    ) -> Result<Self, BackendClientError> {
        if authorization_reference.is_none()
            && authorized_by.is_none()
            && valid_from.is_none()
            && valid_until.is_none()
            && notes.is_none()
        {
            return Err(BackendClientError::InvalidRequest);
        }
        if let Some(ref opt) = authorization_reference {
            validate_opt_len(opt.as_deref(), MAX_AUTH_REFERENCE_LEN)?;
        }
        if let Some(ref opt) = authorized_by {
            validate_opt_len(opt.as_deref(), MAX_AUTHORIZED_BY_LEN)?;
        }
        if let Some(ref opt) = valid_from {
            validate_opt_timestamp(opt.as_deref())?;
        }
        if let Some(ref opt) = valid_until {
            validate_opt_timestamp(opt.as_deref())?;
        }
        if let Some(ref opt) = notes {
            validate_opt_len(opt.as_deref(), MAX_AUTH_NOTES_LEN)?;
        }
        Ok(Self {
            authorization_reference,
            authorized_by,
            valid_from,
            valid_until,
            notes,
        })
    }
}

fn validate_opt_len(value: Option<&str>, max_chars: usize) -> Result<(), BackendClientError> {
    if let Some(s) = value {
        if s.chars().count() > max_chars {
            return Err(BackendClientError::InvalidRequest);
        }
    }
    Ok(())
}

fn validate_opt_timestamp(value: Option<&str>) -> Result<(), BackendClientError> {
    if let Some(s) = value {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(BackendClientError::InvalidRequest);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Strict Backend Response Payloads (`deny_unknown_fields`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendEngagementPayload {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub status: EngagementStatus,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendEngagementListPayload {
    pub items: Vec<BackendEngagementPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendTargetPayload {
    pub id: String,
    pub engagement_id: String,
    pub name: String,
    pub target_type: TargetType,
    pub value: String,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendTargetListPayload {
    pub items: Vec<BackendTargetPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendAuthorizationPayload {
    pub id: String,
    pub engagement_id: String,
    pub authorization_reference: Option<String>,
    pub authorized_by: Option<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendAuthorizationListPayload {
    pub items: Vec<BackendAuthorizationPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

pub const MAX_ATTESTATION_EVIDENCE_LEN: usize = 4000;
pub const MAX_ATTESTATION_HOSTNAMES: usize = 16;

/// Request to attest that a pinned IPv4 serves only the listed hostnames (ADR-020 section 26).
/// The backend re-validates every field; this is the first, cheap bound.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendHostnameAttestationCreatePayload {
    pub pinned_ip: String,
    pub hostnames: Vec<String>,
    pub evidence: String,
    pub attested_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    pub valid_until: String,
}

impl BackendHostnameAttestationCreatePayload {
    pub fn validate(
        pinned_ip: String,
        hostnames: Vec<String>,
        evidence: String,
        attested_by: String,
        valid_from: Option<String>,
        valid_until: String,
    ) -> Result<Self, BackendClientError> {
        let ip = pinned_ip.trim();
        if ip.is_empty() || ip.len() > 15 {
            return Err(BackendClientError::InvalidRequest);
        }
        if hostnames.is_empty() || hostnames.len() > MAX_ATTESTATION_HOSTNAMES {
            return Err(BackendClientError::InvalidRequest);
        }
        let mut cleaned = Vec::with_capacity(hostnames.len());
        for name in &hostnames {
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed.len() > 253 {
                return Err(BackendClientError::InvalidRequest);
            }
            cleaned.push(trimmed.to_string());
        }
        let evidence = evidence.trim();
        if evidence.is_empty() || evidence.chars().count() > MAX_ATTESTATION_EVIDENCE_LEN {
            return Err(BackendClientError::InvalidRequest);
        }
        let by = attested_by.trim();
        if by.is_empty() || by.chars().count() > 256 {
            return Err(BackendClientError::InvalidRequest);
        }
        validate_opt_timestamp(valid_from.as_deref())?;
        validate_opt_timestamp(Some(valid_until.as_str()))?;
        Ok(Self {
            pinned_ip: ip.to_string(),
            hostnames: cleaned,
            evidence: evidence.to_string(),
            attested_by: by.to_string(),
            valid_from,
            valid_until,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendHostnameAttestationPayload {
    pub id: String,
    pub engagement_id: String,
    pub pinned_ip: String,
    pub hostnames: Vec<String>,
    pub evidence: String,
    pub attested_by: String,
    pub valid_from: String,
    pub valid_until: String,
    pub content_hash: String,
    pub revoked_at: Option<String>,
    pub created_at: String,
    pub notice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendHostnameAttestationListPayload {
    pub items: Vec<BackendHostnameAttestationPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

fn check_hostname_attestation(
    item: &BackendHostnameAttestationPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<(), BackendClientError> {
    validate_uuid_field(&item.id, "id")?;
    validate_uuid_field(&item.engagement_id, "engagement_id")?;
    if !item
        .engagement_id
        .eq_ignore_ascii_case(expected_engagement_id.as_str())
    {
        return Err(BackendClientError::InvalidResponse(
            "attestation engagement_id did not match requested engagement".to_string(),
        ));
    }
    validate_non_empty(&item.pinned_ip, "pinned_ip")?;
    validate_non_empty(&item.content_hash, "content_hash")?;
    validate_non_empty(&item.valid_from, "valid_from")?;
    validate_non_empty(&item.valid_until, "valid_until")?;
    validate_non_empty(&item.created_at, "created_at")?;
    if item.hostnames.is_empty() {
        return Err(BackendClientError::InvalidResponse(
            "attestation without hostnames".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_hostname_attestation_payload(
    payload: BackendHostnameAttestationPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendHostnameAttestationPayload, BackendClientError> {
    check_hostname_attestation(&payload, expected_engagement_id)?;
    Ok(payload)
}

pub fn validate_hostname_attestation_list_payload(
    payload: BackendHostnameAttestationListPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendHostnameAttestationListPayload, BackendClientError> {
    validate_list_bounds(
        payload.items.len(),
        payload.total,
        payload.limit,
        payload.offset,
        "hostname attestations",
    )?;
    for item in &payload.items {
        check_hostname_attestation(item, expected_engagement_id)?;
    }
    Ok(payload)
}

/// The closed set of execution classes an engagement can list (ADR-020 section 28).
pub const PERMITTABLE_CLASSES: [&str; 2] = ["simulation", "real"];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendPermittedClassesUpdatePayload {
    pub classes: Vec<String>,
    pub confirm_real_network_actions: bool,
}

impl BackendPermittedClassesUpdatePayload {
    /// First, cheap bound only: the backend owns the rules. Closed set, no duplicates,
    /// `simulation` always present, and `real` needs the explicit confirmation flag.
    pub fn validate(
        classes: Vec<String>,
        confirm_real_network_actions: bool,
    ) -> Result<Self, BackendClientError> {
        if classes.is_empty() || classes.len() > PERMITTABLE_CLASSES.len() {
            return Err(BackendClientError::InvalidRequest);
        }
        for (i, class) in classes.iter().enumerate() {
            if !PERMITTABLE_CLASSES.contains(&class.as_str()) || classes[..i].contains(class) {
                return Err(BackendClientError::InvalidRequest);
            }
        }
        if !classes.iter().any(|c| c == "simulation") {
            return Err(BackendClientError::InvalidRequest);
        }
        if classes.iter().any(|c| c == "real") && !confirm_real_network_actions {
            return Err(BackendClientError::InvalidRequest);
        }
        Ok(Self {
            classes,
            confirm_real_network_actions,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendPermittedClassesPayload {
    pub engagement_id: String,
    pub classes: Vec<String>,
    pub real_permitted: bool,
    pub warning: String,
}

pub fn validate_permitted_classes_payload(
    payload: BackendPermittedClassesPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendPermittedClassesPayload, BackendClientError> {
    validate_uuid_field(&payload.engagement_id, "engagement_id")?;
    if !payload
        .engagement_id
        .eq_ignore_ascii_case(expected_engagement_id.as_str())
    {
        return Err(BackendClientError::InvalidResponse(
            "permitted classes engagement_id did not match requested engagement".to_string(),
        ));
    }
    let real = payload.classes.iter().any(|c| c == "real");
    let known = payload
        .classes
        .iter()
        .all(|c| PERMITTABLE_CLASSES.contains(&c.as_str()));
    if payload.classes.is_empty() || !known || real != payload.real_permitted {
        return Err(BackendClientError::InvalidResponse(
            "permitted classes were inconsistent".to_string(),
        ));
    }
    validate_non_empty(&payload.warning, "warning")?;
    Ok(payload)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendLaunchDecisionPayload {
    pub stage: String,
    pub outcome: String,
    pub reason_codes: Vec<String>,
    pub execution_class: String,
    pub hostname_scope_basis: String,
    pub decided_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendLaunchDecisionListPayload {
    pub items: Vec<BackendLaunchDecisionPayload>,
}

pub fn validate_launch_decision_list_payload(
    payload: BackendLaunchDecisionListPayload,
) -> Result<BackendLaunchDecisionListPayload, BackendClientError> {
    if payload.items.len() > 8 {
        return Err(BackendClientError::InvalidResponse(
            "launch decision list too long".to_string(),
        ));
    }
    for item in &payload.items {
        if !matches!(item.stage.as_str(), "prelaunch" | "fence")
            || !matches!(
                item.outcome.as_str(),
                "provision_authorized" | "launch_permitted" | "denied"
            )
            || item.reason_codes.len() > 64
            || item
                .reason_codes
                .iter()
                .any(|c| c.is_empty() || c.len() > 96)
        {
            return Err(BackendClientError::InvalidResponse(
                "launch decision was malformed".to_string(),
            ));
        }
        validate_non_empty(&item.decided_at, "decided_at")?;
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Response Invariant Validation
// ---------------------------------------------------------------------------

fn validate_uuid_field(value: &str, field_name: &str) -> Result<(), BackendClientError> {
    ValidatedUuid::parse(value).map(|_| ()).map_err(|_| {
        BackendClientError::InvalidResponse(format!(
            "invalid UUID in response field '{field_name}'"
        ))
    })
}

fn validate_non_empty(value: &str, field_name: &str) -> Result<(), BackendClientError> {
    if value.trim().is_empty() {
        return Err(BackendClientError::InvalidResponse(format!(
            "empty required response field '{field_name}'"
        )));
    }
    Ok(())
}

fn validate_list_bounds(
    items_len: usize,
    total: u64,
    limit: u32,
    offset: u32,
    resource: &str,
) -> Result<(), BackendClientError> {
    if limit == 0 || limit > MAX_PAGE_LIMIT {
        return Err(BackendClientError::InvalidResponse(format!(
            "{resource} list limit out of bounds"
        )));
    }
    if items_len > limit as usize {
        return Err(BackendClientError::InvalidResponse(format!(
            "{resource} item count exceeded requested limit"
        )));
    }
    if (items_len as u64) > total {
        return Err(BackendClientError::InvalidResponse(format!(
            "{resource} item count exceeded reported total"
        )));
    }
    if offset > MAX_PAGE_OFFSET {
        return Err(BackendClientError::InvalidResponse(format!(
            "{resource} list offset out of bounds"
        )));
    }
    Ok(())
}

pub fn validate_engagement_payload(
    payload: BackendEngagementPayload,
) -> Result<BackendEngagementPayload, BackendClientError> {
    validate_uuid_field(&payload.id, "id")?;
    validate_non_empty(&payload.name, "name")?;
    validate_non_empty(&payload.created_at, "created_at")?;
    validate_non_empty(&payload.updated_at, "updated_at")?;
    Ok(payload)
}

pub fn validate_engagement_list_payload(
    payload: BackendEngagementListPayload,
) -> Result<BackendEngagementListPayload, BackendClientError> {
    validate_list_bounds(
        payload.items.len(),
        payload.total,
        payload.limit,
        payload.offset,
        "engagements",
    )?;
    for item in &payload.items {
        validate_uuid_field(&item.id, "id")?;
        validate_non_empty(&item.name, "name")?;
        validate_non_empty(&item.created_at, "created_at")?;
        validate_non_empty(&item.updated_at, "updated_at")?;
    }
    Ok(payload)
}

pub fn validate_target_payload(
    payload: BackendTargetPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendTargetPayload, BackendClientError> {
    validate_uuid_field(&payload.id, "id")?;
    validate_uuid_field(&payload.engagement_id, "engagement_id")?;
    if !payload
        .engagement_id
        .eq_ignore_ascii_case(expected_engagement_id.as_str())
    {
        return Err(BackendClientError::InvalidResponse(
            "target engagement_id did not match requested engagement".to_string(),
        ));
    }
    validate_non_empty(&payload.name, "name")?;
    validate_non_empty(&payload.value, "value")?;
    validate_non_empty(&payload.created_at, "created_at")?;
    validate_non_empty(&payload.updated_at, "updated_at")?;
    Ok(payload)
}

pub fn validate_target_list_payload(
    payload: BackendTargetListPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendTargetListPayload, BackendClientError> {
    validate_list_bounds(
        payload.items.len(),
        payload.total,
        payload.limit,
        payload.offset,
        "targets",
    )?;
    for item in &payload.items {
        validate_uuid_field(&item.id, "id")?;
        validate_uuid_field(&item.engagement_id, "engagement_id")?;
        if !item
            .engagement_id
            .eq_ignore_ascii_case(expected_engagement_id.as_str())
        {
            return Err(BackendClientError::InvalidResponse(
                "target engagement_id did not match requested engagement".to_string(),
            ));
        }
        validate_non_empty(&item.name, "name")?;
        validate_non_empty(&item.value, "value")?;
        validate_non_empty(&item.created_at, "created_at")?;
        validate_non_empty(&item.updated_at, "updated_at")?;
    }
    Ok(payload)
}

pub fn validate_authorization_payload(
    payload: BackendAuthorizationPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendAuthorizationPayload, BackendClientError> {
    validate_uuid_field(&payload.id, "id")?;
    validate_uuid_field(&payload.engagement_id, "engagement_id")?;
    if !payload
        .engagement_id
        .eq_ignore_ascii_case(expected_engagement_id.as_str())
    {
        return Err(BackendClientError::InvalidResponse(
            "authorization engagement_id did not match requested engagement".to_string(),
        ));
    }
    validate_non_empty(&payload.created_at, "created_at")?;
    validate_non_empty(&payload.updated_at, "updated_at")?;
    Ok(payload)
}

pub fn validate_authorization_list_payload(
    payload: BackendAuthorizationListPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendAuthorizationListPayload, BackendClientError> {
    validate_list_bounds(
        payload.items.len(),
        payload.total,
        payload.limit,
        payload.offset,
        "authorizations",
    )?;
    for item in &payload.items {
        validate_uuid_field(&item.id, "id")?;
        validate_uuid_field(&item.engagement_id, "engagement_id")?;
        if !item
            .engagement_id
            .eq_ignore_ascii_case(expected_engagement_id.as_str())
        {
            return Err(BackendClientError::InvalidResponse(
                "authorization engagement_id did not match requested engagement".to_string(),
            ));
        }
        validate_non_empty(&item.created_at, "created_at")?;
        validate_non_empty(&item.updated_at, "updated_at")?;
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Engagement Policy Settings (allow_private_targets & redirect_policy)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectPolicy {
    Deny,
    AllowInScope,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendEngagementPolicySettingsPayload {
    pub engagement_id: String,
    pub allow_private_targets: bool,
    pub redirect_policy: RedirectPolicy,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendEngagementPolicySettingsUpdatePayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_private_targets: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_policy: Option<RedirectPolicy>,
}

impl BackendEngagementPolicySettingsUpdatePayload {
    pub fn validate(
        allow_private_targets: Option<bool>,
        redirect_policy: Option<RedirectPolicy>,
    ) -> Result<Self, BackendClientError> {
        if allow_private_targets.is_none() && redirect_policy.is_none() {
            return Err(BackendClientError::InvalidRequest);
        }
        Ok(Self {
            allow_private_targets,
            redirect_policy,
        })
    }
}

pub fn validate_policy_settings_payload(
    payload: BackendEngagementPolicySettingsPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendEngagementPolicySettingsPayload, BackendClientError> {
    let parsed_id = ValidatedUuid::parse(&payload.engagement_id).map_err(|_| {
        BackendClientError::InvalidResponse(
            "Policy settings payload contains invalid engagement_id UUID.".into(),
        )
    })?;
    if &parsed_id != expected_engagement_id {
        return Err(BackendClientError::InvalidResponse(
            "Policy settings payload engagement_id did not match requested engagement.".into(),
        ));
    }
    if payload.updated_at.trim().is_empty() {
        return Err(BackendClientError::InvalidResponse(
            "Policy settings payload missing updated_at timestamp.".into(),
        ));
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Scope Exclusions & Deterministic Policy Evaluation (Read / Pre-check IPC)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendScopeExclusionPayload {
    pub id: String,
    pub engagement_id: String,
    pub exclusion_type: TargetType,
    pub submitted_value: String,
    pub canonical_value: String,
    pub include_subdomains: bool,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendScopeExclusionListPayload {
    pub items: Vec<BackendScopeExclusionPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

pub fn validate_scope_exclusion_list_payload(
    payload: BackendScopeExclusionListPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendScopeExclusionListPayload, BackendClientError> {
    if payload.limit == 0 || payload.limit > MAX_PAGE_LIMIT {
        return Err(BackendClientError::InvalidResponse(
            "scope exclusion list limit out of bounds".to_string(),
        ));
    }
    if payload.items.len() as u32 > payload.limit {
        return Err(BackendClientError::InvalidResponse(
            "scope exclusion list returned more items than requested limit".to_string(),
        ));
    }
    for item in &payload.items {
        validate_uuid_field(&item.id, "id")?;
        validate_uuid_field(&item.engagement_id, "engagement_id")?;
        if !item
            .engagement_id
            .eq_ignore_ascii_case(expected_engagement_id.as_str())
        {
            return Err(BackendClientError::InvalidResponse(
                "scope exclusion engagement_id did not match requested engagement".to_string(),
            ));
        }
        validate_non_empty(&item.canonical_value, "canonical_value")?;
        validate_non_empty(&item.created_at, "created_at")?;
        validate_non_empty(&item.updated_at, "updated_at")?;
    }
    Ok(payload)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyCheckpointKind {
    AssessmentCreate,
    PreExecution,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendPolicyEvaluationRequestPayload {
    pub target_id: Option<String>,
    pub checkpoint: PolicyCheckpointKind,
    pub require_target: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendPolicyDecisionPayload {
    pub decision_id: String,
    pub outcome: String,
    pub allows_execution: bool,
    pub engagement_id: String,
    pub target_id: Option<String>,
    pub assessment_id: Option<String>,
    pub checkpoint: PolicyCheckpointKind,
    pub evaluated_at: String,
    pub policy_version: String,
    pub reason_codes: Vec<String>,
    pub explanation: String,
    pub matched_authorization_ids: Vec<String>,
    pub retryable: bool,
    pub scope_status: Option<String>,
    pub address_tier: Option<String>,
    pub address_category: Option<String>,
    pub dns_verified: bool,
    pub matcher_version: Option<String>,
    pub classifier_version: Option<String>,
}

pub fn validate_policy_decision_payload(
    payload: BackendPolicyDecisionPayload,
    expected_engagement_id: &ValidatedUuid,
    expected_target_id: Option<&ValidatedUuid>,
    expected_checkpoint: PolicyCheckpointKind,
) -> Result<BackendPolicyDecisionPayload, BackendClientError> {
    if payload.allows_execution {
        return Err(BackendClientError::InvalidResponse(
            "Backend policy decision violated allows_execution=false invariant.".to_string(),
        ));
    }
    if !matches!(payload.outcome.as_str(), "allow" | "deny" | "indeterminate") {
        return Err(BackendClientError::InvalidResponse(
            "policy decision contained invalid outcome".to_string(),
        ));
    }
    if payload.checkpoint != expected_checkpoint {
        return Err(BackendClientError::InvalidResponse(
            "policy decision checkpoint did not match requested checkpoint".to_string(),
        ));
    }
    if payload.reason_codes.is_empty() {
        return Err(BackendClientError::InvalidResponse(
            "policy decision must include at least one reason code".to_string(),
        ));
    }
    for code in &payload.reason_codes {
        validate_non_empty(code, "reason_code")?;
    }
    validate_uuid_field(&payload.decision_id, "decision_id")?;
    validate_uuid_field(&payload.engagement_id, "engagement_id")?;
    if !payload
        .engagement_id
        .eq_ignore_ascii_case(expected_engagement_id.as_str())
    {
        return Err(BackendClientError::InvalidResponse(
            "policy decision engagement_id did not match requested engagement".to_string(),
        ));
    }
    if let Some(ref tid) = payload.target_id {
        validate_uuid_field(tid, "target_id")?;
    }
    if let Some(expected_tid) = expected_target_id {
        match payload.target_id {
            Some(ref actual_tid) => {
                if !actual_tid.eq_ignore_ascii_case(expected_tid.as_str()) {
                    return Err(BackendClientError::InvalidResponse(
                        "policy decision target_id did not match requested target".to_string(),
                    ));
                }
            }
            None if payload.outcome == "allow" => {
                return Err(BackendClientError::InvalidResponse(
                    "allow policy decision omitted requested target_id".to_string(),
                ));
            }
            None => {}
        }
    }
    if let Some(ref aid) = payload.assessment_id {
        validate_uuid_field(aid, "assessment_id")?;
    }
    for auth_id in &payload.matched_authorization_ids {
        validate_uuid_field(auth_id, "matched_authorization_id")?;
    }
    validate_non_empty(&payload.evaluated_at, "evaluated_at")?;
    validate_non_empty(&payload.policy_version, "policy_version")?;
    Ok(payload)
}

#[cfg(test)]
mod hostname_attestation_tests {
    use super::*;

    const ENG: &str = "11111111-2222-4333-8444-555555555555";

    fn payload(engagement_id: &str) -> BackendHostnameAttestationPayload {
        BackendHostnameAttestationPayload {
            id: "33333333-4444-4555-8666-777777777777".to_string(),
            engagement_id: engagement_id.to_string(),
            pinned_ip: "10.0.0.5".to_string(),
            hostnames: vec!["app.lab.test".to_string()],
            evidence: "ticket".to_string(),
            attested_by: "owner".to_string(),
            valid_from: "2026-12-28T00:00:00Z".to_string(),
            valid_until: "2026-12-29T00:00:00Z".to_string(),
            content_hash: "c".repeat(64),
            revoked_at: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            notice: "HTTPS hostname scope is not technically enforced; IP scope only".to_string(),
        }
    }

    fn create(
        ip: &str,
        names: &[&str],
        evidence: &str,
        by: &str,
    ) -> Result<BackendHostnameAttestationCreatePayload, BackendClientError> {
        BackendHostnameAttestationCreatePayload::validate(
            ip.to_string(),
            names.iter().map(|n| (*n).to_string()).collect(),
            evidence.to_string(),
            by.to_string(),
            None,
            "2026-12-30T00:00:00Z".to_string(),
        )
    }

    #[test]
    fn a_complete_request_is_accepted_and_trimmed() {
        let ok = create(" 10.0.0.5 ", &[" app.lab.test "], " ticket ", " owner ").expect("valid");
        assert_eq!(ok.pinned_ip, "10.0.0.5");
        assert_eq!(ok.hostnames, vec!["app.lab.test".to_string()]);
        assert_eq!(ok.evidence, "ticket");
    }

    #[test]
    fn incomplete_or_oversized_requests_are_refused_before_sending() {
        assert!(create("", &["a.test"], "e", "o").is_err());
        assert!(create("10.0.0.5", &[], "e", "o").is_err());
        assert!(create("10.0.0.5", &["  "], "e", "o").is_err());
        assert!(create("10.0.0.5", &["a.test"], "   ", "o").is_err());
        assert!(create("10.0.0.5", &["a.test"], "e", "  ").is_err());
        let evidence = "x".repeat(MAX_ATTESTATION_EVIDENCE_LEN + 1);
        assert!(create("10.0.0.5", &["a.test"], &evidence, "o").is_err());
        let many: Vec<&str> = vec!["a.test"; MAX_ATTESTATION_HOSTNAMES + 1];
        assert!(create("10.0.0.5", &many, "e", "o").is_err());
    }

    #[test]
    fn a_response_for_another_engagement_is_rejected() {
        let expected = ValidatedUuid::parse(ENG).expect("uuid");
        assert!(validate_hostname_attestation_payload(payload(ENG), &expected).is_ok());
        let other = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        assert!(validate_hostname_attestation_payload(payload(other), &expected).is_err());
        let mut empty = payload(ENG);
        empty.hostnames.clear();
        assert!(validate_hostname_attestation_payload(empty, &expected).is_err());
    }
}

#[cfg(test)]
mod permitted_classes_tests {
    use super::*;

    const ENG: &str = "11111111-2222-4333-8444-555555555555";

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn the_closed_set_confirmation_and_simulation_rules_hold_before_sending() {
        assert!(BackendPermittedClassesUpdatePayload::validate(v(&["simulation"]), false).is_ok());
        assert!(
            BackendPermittedClassesUpdatePayload::validate(v(&["simulation", "real"]), true)
                .is_ok()
        );
        for bad in [
            v(&[]),
            v(&["real"]),
            v(&["simulation", "simulation"]),
            v(&["simulation", "unclassified"]),
            v(&["simulation", "REAL"]),
            v(&["simulation", "real", "real"]),
        ] {
            assert!(BackendPermittedClassesUpdatePayload::validate(bad, true).is_err());
        }
        // `real` without the explicit confirmation never leaves the client
        assert!(
            BackendPermittedClassesUpdatePayload::validate(v(&["simulation", "real"]), false)
                .is_err()
        );
    }

    #[test]
    fn a_permitted_classes_response_must_match_its_engagement_and_be_consistent() {
        let expected = ValidatedUuid::parse(ENG).expect("uuid");
        let ok = BackendPermittedClassesPayload {
            engagement_id: ENG.to_string(),
            classes: v(&["simulation", "real"]),
            real_permitted: true,
            warning: "w".to_string(),
        };
        assert!(validate_permitted_classes_payload(ok.clone(), &expected).is_ok());
        let mut other = ok.clone();
        other.engagement_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string();
        assert!(validate_permitted_classes_payload(other, &expected).is_err());
        let mut lying = ok.clone();
        lying.real_permitted = false;
        assert!(validate_permitted_classes_payload(lying, &expected).is_err());
        let mut unknown = ok;
        unknown.classes = v(&["simulation", "unclassified"]);
        unknown.real_permitted = false;
        assert!(validate_permitted_classes_payload(unknown, &expected).is_err());
    }

    #[test]
    fn launch_decisions_are_validated_and_bounded() {
        let item = |outcome: &str, code: &str| BackendLaunchDecisionPayload {
            stage: "prelaunch".to_string(),
            outcome: outcome.to_string(),
            reason_codes: v(&[code]),
            execution_class: "real".to_string(),
            hostname_scope_basis: "not_enforced".to_string(),
            decided_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let ok = BackendLaunchDecisionListPayload {
            items: vec![item("denied", "required_controls_unmet")],
        };
        assert!(validate_launch_decision_list_payload(ok).is_ok());
        let bad_outcome = BackendLaunchDecisionListPayload {
            items: vec![item("maybe", "x")],
        };
        assert!(validate_launch_decision_list_payload(bad_outcome).is_err());
        let empty_code = BackendLaunchDecisionListPayload {
            items: vec![item("denied", "")],
        };
        assert!(validate_launch_decision_list_payload(empty_code).is_err());
    }
}
