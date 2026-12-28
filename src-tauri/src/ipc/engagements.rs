//! Narrowly scoped Tauri IPC commands and typed DTOs for Engagements, Targets,
//! and Authorization Records (Phase 3A.2).
//!
//! Security boundary:
//! - Every command delegates exclusively to `BackendApiClient` over the fixed
//!   loopback endpoint allowlist with Rust-internal Bearer authentication.
//! - Accepts strictly typed, `deny_unknown_fields` request structs.
//! - Never accepts arbitrary URLs, hosts, ports, HTTP methods, or auth tokens.
//! - Never exposes backend credentials, raw response bodies, or internal stack traces.

use crate::backend::client::BackendApiClient;
use crate::backend::engagements::{
    deserialize_double_option, BackendAuthorizationCreatePayload, BackendAuthorizationPayload,
    BackendAuthorizationUpdatePayload, BackendEngagementCreatePayload, BackendEngagementPayload,
    BackendEngagementPolicySettingsPayload, BackendEngagementPolicySettingsUpdatePayload,
    BackendEngagementUpdatePayload, BackendHostnameAttestationCreatePayload,
    BackendHostnameAttestationPayload, BackendLaunchDecisionListPayload,
    BackendPermittedClassesPayload, BackendPermittedClassesUpdatePayload,
    BackendPolicyDecisionPayload, BackendPolicyEvaluationRequestPayload,
    BackendScopeExclusionListPayload, BackendScopeExclusionPayload, BackendTargetCreatePayload,
    BackendTargetPayload, BackendTargetUpdatePayload, EngagementStatus, EngagementsListQuery,
    PaginationQuery, PolicyCheckpointKind, RedirectPolicy, TargetType, ValidatedUuid,
};
use crate::ipc::commands::IpcError;
use serde::{Deserialize, Serialize};
use tauri::State;

// ---------------------------------------------------------------------------
// Engagement IPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateEngagementRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub status: Option<EngagementStatus>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListEngagementsRequest {
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
    #[serde(default)]
    pub status: Option<EngagementStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetEngagementRequest {
    pub engagement_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateEngagementRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub description: Option<Option<String>>,
    #[serde(default)]
    pub status: Option<EngagementStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngagementDto {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub status: EngagementStatus,
    pub created_at: String,
    pub updated_at: String,
}

impl From<BackendEngagementPayload> for EngagementDto {
    fn from(value: BackendEngagementPayload) -> Self {
        Self {
            id: value.id,
            name: value.name,
            description: value.description,
            status: value.status,
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngagementListResponse {
    pub items: Vec<EngagementDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

// ---------------------------------------------------------------------------
// Target IPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateTargetRequest {
    pub engagement_id: String,
    pub name: String,
    pub target_type: TargetType,
    pub value: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListTargetsRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetTargetRequest {
    pub engagement_id: String,
    pub target_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateTargetRequest {
    pub engagement_id: String,
    pub target_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub description: Option<Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TargetDto {
    pub id: String,
    pub engagement_id: String,
    pub name: String,
    pub target_type: TargetType,
    pub value: String,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl From<BackendTargetPayload> for TargetDto {
    fn from(value: BackendTargetPayload) -> Self {
        Self {
            id: value.id,
            engagement_id: value.engagement_id,
            name: value.name,
            target_type: value.target_type,
            value: value.value,
            description: value.description,
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TargetListResponse {
    pub items: Vec<TargetDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

// ---------------------------------------------------------------------------
// Authorization Record IPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAuthorizationRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub authorization_reference: Option<String>,
    #[serde(default)]
    pub authorized_by: Option<String>,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_until: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListAuthorizationsRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateAuthorizationRequest {
    pub engagement_id: String,
    pub authorization_id: String,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub authorization_reference: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub authorized_by: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub valid_from: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub valid_until: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub notes: Option<Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationDto {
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

impl From<BackendAuthorizationPayload> for AuthorizationDto {
    fn from(value: BackendAuthorizationPayload) -> Self {
        Self {
            id: value.id,
            engagement_id: value.engagement_id,
            authorization_reference: value.authorization_reference,
            authorized_by: value.authorized_by,
            valid_from: value.valid_from,
            valid_until: value.valid_until,
            notes: value.notes,
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationListResponse {
    pub items: Vec<AuthorizationDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateHostnameAttestationRequest {
    pub engagement_id: String,
    pub pinned_ip: String,
    pub hostnames: Vec<String>,
    pub evidence: String,
    pub attested_by: String,
    #[serde(default)]
    pub valid_from: Option<String>,
    pub valid_until: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListHostnameAttestationsRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeHostnameAttestationRequest {
    pub engagement_id: String,
    pub attestation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostnameAttestationDto {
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

impl From<BackendHostnameAttestationPayload> for HostnameAttestationDto {
    fn from(value: BackendHostnameAttestationPayload) -> Self {
        Self {
            id: value.id,
            engagement_id: value.engagement_id,
            pinned_ip: value.pinned_ip,
            hostnames: value.hostnames,
            evidence: value.evidence,
            attested_by: value.attested_by,
            valid_from: value.valid_from,
            valid_until: value.valid_until,
            content_hash: value.content_hash,
            revoked_at: value.revoked_at,
            created_at: value.created_at,
            notice: value.notice,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostnameAttestationListResponse {
    pub items: Vec<HostnameAttestationDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetPermittedClassesRequest {
    pub engagement_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetPermittedClassesRequest {
    pub engagement_id: String,
    pub classes: Vec<String>,
    #[serde(default)]
    pub confirm_real_network_actions: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PermittedClassesDto {
    pub engagement_id: String,
    pub classes: Vec<String>,
    pub real_permitted: bool,
    pub warning: String,
}

impl From<BackendPermittedClassesPayload> for PermittedClassesDto {
    fn from(value: BackendPermittedClassesPayload) -> Self {
        Self {
            engagement_id: value.engagement_id,
            classes: value.classes,
            real_permitted: value.real_permitted,
            warning: value.warning,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListLaunchDecisionsRequest {
    pub execution_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LaunchDecisionDto {
    pub stage: String,
    pub outcome: String,
    pub reason_codes: Vec<String>,
    pub execution_class: String,
    pub hostname_scope_basis: String,
    pub decided_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LaunchDecisionListResponse {
    pub items: Vec<LaunchDecisionDto>,
}

impl From<BackendLaunchDecisionListPayload> for LaunchDecisionListResponse {
    fn from(value: BackendLaunchDecisionListPayload) -> Self {
        Self {
            items: value
                .items
                .into_iter()
                .map(|d| LaunchDecisionDto {
                    stage: d.stage,
                    outcome: d.outcome,
                    reason_codes: d.reason_codes,
                    execution_class: d.execution_class,
                    hostname_scope_basis: d.hostname_scope_basis,
                    decided_at: d.decided_at,
                })
                .collect(),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Testable IPC Service Functions
// ---------------------------------------------------------------------------

pub async fn resolve_create_engagement(
    client: &BackendApiClient,
    request: CreateEngagementRequest,
) -> Result<EngagementDto, IpcError> {
    let payload =
        BackendEngagementCreatePayload::validate(request.name, request.description, request.status)
            .map_err(IpcError::from)?;
    let resp = client
        .create_engagement(&payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_list_engagements(
    client: &BackendApiClient,
    request: ListEngagementsRequest,
) -> Result<EngagementListResponse, IpcError> {
    let query = EngagementsListQuery::validate(request.limit, request.offset, request.status)
        .map_err(IpcError::from)?;
    let resp = client
        .list_engagements(query)
        .await
        .map_err(IpcError::from)?;
    Ok(EngagementListResponse {
        items: resp.items.into_iter().map(Into::into).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_get_engagement(
    client: &BackendApiClient,
    request: GetEngagementRequest,
) -> Result<EngagementDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let resp = client
        .get_engagement(engagement_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_update_engagement(
    client: &BackendApiClient,
    request: UpdateEngagementRequest,
) -> Result<EngagementDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let payload =
        BackendEngagementUpdatePayload::validate(request.name, request.description, request.status)
            .map_err(IpcError::from)?;
    let resp = client
        .update_engagement(engagement_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_create_target(
    client: &BackendApiClient,
    request: CreateTargetRequest,
) -> Result<TargetDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let payload = BackendTargetCreatePayload::validate(
        request.name,
        request.target_type,
        request.value,
        request.description,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .create_target(engagement_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_list_targets(
    client: &BackendApiClient,
    request: ListTargetsRequest,
) -> Result<TargetListResponse, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let query = PaginationQuery::validate(request.limit, request.offset).map_err(IpcError::from)?;
    let resp = client
        .list_targets(engagement_id, query)
        .await
        .map_err(IpcError::from)?;
    Ok(TargetListResponse {
        items: resp.items.into_iter().map(Into::into).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_get_target(
    client: &BackendApiClient,
    request: GetTargetRequest,
) -> Result<TargetDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let target_id = ValidatedUuid::parse(&request.target_id).map_err(IpcError::from)?;
    let resp = client
        .get_target(engagement_id, target_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_update_target(
    client: &BackendApiClient,
    request: UpdateTargetRequest,
) -> Result<TargetDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let target_id = ValidatedUuid::parse(&request.target_id).map_err(IpcError::from)?;
    let payload = BackendTargetUpdatePayload::validate(request.name, request.description)
        .map_err(IpcError::from)?;
    let resp = client
        .update_target(engagement_id, target_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_create_authorization(
    client: &BackendApiClient,
    request: CreateAuthorizationRequest,
) -> Result<AuthorizationDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let payload = BackendAuthorizationCreatePayload::validate(
        request.authorization_reference,
        request.authorized_by,
        request.valid_from,
        request.valid_until,
        request.notes,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .create_authorization(engagement_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_list_authorizations(
    client: &BackendApiClient,
    request: ListAuthorizationsRequest,
) -> Result<AuthorizationListResponse, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let query = PaginationQuery::validate(request.limit, request.offset).map_err(IpcError::from)?;
    let resp = client
        .list_authorizations(engagement_id, query)
        .await
        .map_err(IpcError::from)?;
    Ok(AuthorizationListResponse {
        items: resp.items.into_iter().map(Into::into).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_create_hostname_attestation(
    client: &BackendApiClient,
    request: CreateHostnameAttestationRequest,
) -> Result<HostnameAttestationDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let payload = BackendHostnameAttestationCreatePayload::validate(
        request.pinned_ip,
        request.hostnames,
        request.evidence,
        request.attested_by,
        request.valid_from,
        request.valid_until,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .create_hostname_attestation(engagement_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_list_hostname_attestations(
    client: &BackendApiClient,
    request: ListHostnameAttestationsRequest,
) -> Result<HostnameAttestationListResponse, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let query = PaginationQuery::validate(request.limit, request.offset).map_err(IpcError::from)?;
    let resp = client
        .list_hostname_attestations(engagement_id, query)
        .await
        .map_err(IpcError::from)?;
    Ok(HostnameAttestationListResponse {
        items: resp.items.into_iter().map(Into::into).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_revoke_hostname_attestation(
    client: &BackendApiClient,
    request: RevokeHostnameAttestationRequest,
) -> Result<HostnameAttestationDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let attestation_id = ValidatedUuid::parse(&request.attestation_id).map_err(IpcError::from)?;
    let resp = client
        .revoke_hostname_attestation(engagement_id, attestation_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_get_permitted_classes(
    client: &BackendApiClient,
    request: GetPermittedClassesRequest,
) -> Result<PermittedClassesDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let resp = client
        .get_permitted_classes(engagement_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_set_permitted_classes(
    client: &BackendApiClient,
    request: SetPermittedClassesRequest,
) -> Result<PermittedClassesDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let payload = BackendPermittedClassesUpdatePayload::validate(
        request.classes,
        request.confirm_real_network_actions,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .set_permitted_classes(engagement_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_list_launch_decisions(
    client: &BackendApiClient,
    request: ListLaunchDecisionsRequest,
) -> Result<LaunchDecisionListResponse, IpcError> {
    let execution_id = ValidatedUuid::parse(&request.execution_id).map_err(IpcError::from)?;
    let resp = client
        .list_launch_decisions(execution_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_update_authorization(
    client: &BackendApiClient,
    request: UpdateAuthorizationRequest,
) -> Result<AuthorizationDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let authorization_id =
        ValidatedUuid::parse(&request.authorization_id).map_err(IpcError::from)?;
    let payload = BackendAuthorizationUpdatePayload::validate(
        request.authorization_reference,
        request.authorized_by,
        request.valid_from,
        request.valid_until,
        request.notes,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .update_authorization(engagement_id, authorization_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

// ---------------------------------------------------------------------------
// Narrowly Scoped Tauri IPC Commands (11 endpoints)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn create_engagement(
    request: CreateEngagementRequest,
    client: State<'_, BackendApiClient>,
) -> Result<EngagementDto, IpcError> {
    resolve_create_engagement(client.inner(), request).await
}

#[tauri::command]
pub async fn list_engagements(
    request: Option<ListEngagementsRequest>,
    client: State<'_, BackendApiClient>,
) -> Result<EngagementListResponse, IpcError> {
    resolve_list_engagements(client.inner(), request.unwrap_or_default()).await
}

#[tauri::command]
pub async fn get_engagement(
    request: GetEngagementRequest,
    client: State<'_, BackendApiClient>,
) -> Result<EngagementDto, IpcError> {
    resolve_get_engagement(client.inner(), request).await
}

#[tauri::command]
pub async fn update_engagement(
    request: UpdateEngagementRequest,
    client: State<'_, BackendApiClient>,
) -> Result<EngagementDto, IpcError> {
    resolve_update_engagement(client.inner(), request).await
}

#[tauri::command]
pub async fn create_target(
    request: CreateTargetRequest,
    client: State<'_, BackendApiClient>,
) -> Result<TargetDto, IpcError> {
    resolve_create_target(client.inner(), request).await
}

#[tauri::command]
pub async fn list_targets(
    request: ListTargetsRequest,
    client: State<'_, BackendApiClient>,
) -> Result<TargetListResponse, IpcError> {
    resolve_list_targets(client.inner(), request).await
}

#[tauri::command]
pub async fn get_target(
    request: GetTargetRequest,
    client: State<'_, BackendApiClient>,
) -> Result<TargetDto, IpcError> {
    resolve_get_target(client.inner(), request).await
}

#[tauri::command]
pub async fn update_target(
    request: UpdateTargetRequest,
    client: State<'_, BackendApiClient>,
) -> Result<TargetDto, IpcError> {
    resolve_update_target(client.inner(), request).await
}

#[tauri::command]
pub async fn create_authorization(
    request: CreateAuthorizationRequest,
    client: State<'_, BackendApiClient>,
) -> Result<AuthorizationDto, IpcError> {
    resolve_create_authorization(client.inner(), request).await
}

#[tauri::command]
pub async fn list_authorizations(
    request: ListAuthorizationsRequest,
    client: State<'_, BackendApiClient>,
) -> Result<AuthorizationListResponse, IpcError> {
    resolve_list_authorizations(client.inner(), request).await
}

#[tauri::command]
pub async fn create_hostname_attestation(
    request: CreateHostnameAttestationRequest,
    client: State<'_, BackendApiClient>,
) -> Result<HostnameAttestationDto, IpcError> {
    resolve_create_hostname_attestation(client.inner(), request).await
}

#[tauri::command]
pub async fn list_hostname_attestations(
    request: ListHostnameAttestationsRequest,
    client: State<'_, BackendApiClient>,
) -> Result<HostnameAttestationListResponse, IpcError> {
    resolve_list_hostname_attestations(client.inner(), request).await
}

#[tauri::command]
pub async fn revoke_hostname_attestation(
    request: RevokeHostnameAttestationRequest,
    client: State<'_, BackendApiClient>,
) -> Result<HostnameAttestationDto, IpcError> {
    resolve_revoke_hostname_attestation(client.inner(), request).await
}

#[tauri::command]
pub async fn get_permitted_classes(
    request: GetPermittedClassesRequest,
    client: State<'_, BackendApiClient>,
) -> Result<PermittedClassesDto, IpcError> {
    resolve_get_permitted_classes(client.inner(), request).await
}

#[tauri::command]
pub async fn set_permitted_classes(
    request: SetPermittedClassesRequest,
    client: State<'_, BackendApiClient>,
) -> Result<PermittedClassesDto, IpcError> {
    resolve_set_permitted_classes(client.inner(), request).await
}

#[tauri::command]
pub async fn list_launch_decisions(
    request: ListLaunchDecisionsRequest,
    client: State<'_, BackendApiClient>,
) -> Result<LaunchDecisionListResponse, IpcError> {
    resolve_list_launch_decisions(client.inner(), request).await
}

#[tauri::command]
pub async fn update_authorization(
    request: UpdateAuthorizationRequest,
    client: State<'_, BackendApiClient>,
) -> Result<AuthorizationDto, IpcError> {
    resolve_update_authorization(client.inner(), request).await
}

// ---------------------------------------------------------------------------
// Engagement Policy Settings IPC DTOs, Resolvers & Commands
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetEngagementPolicySettingsRequest {
    pub engagement_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateEngagementPolicySettingsRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub allow_private_targets: Option<bool>,
    #[serde(default)]
    pub redirect_policy: Option<RedirectPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngagementPolicySettingsDto {
    pub engagement_id: String,
    pub allow_private_targets: bool,
    pub redirect_policy: RedirectPolicy,
    pub updated_at: String,
}

impl From<BackendEngagementPolicySettingsPayload> for EngagementPolicySettingsDto {
    fn from(value: BackendEngagementPolicySettingsPayload) -> Self {
        Self {
            engagement_id: value.engagement_id,
            allow_private_targets: value.allow_private_targets,
            redirect_policy: value.redirect_policy,
            updated_at: value.updated_at,
        }
    }
}

pub async fn resolve_get_engagement_policy_settings(
    client: &BackendApiClient,
    request: GetEngagementPolicySettingsRequest,
) -> Result<EngagementPolicySettingsDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let resp = client
        .get_engagement_policy_settings(engagement_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_update_engagement_policy_settings(
    client: &BackendApiClient,
    request: UpdateEngagementPolicySettingsRequest,
) -> Result<EngagementPolicySettingsDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let payload = BackendEngagementPolicySettingsUpdatePayload::validate(
        request.allow_private_targets,
        request.redirect_policy,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .update_engagement_policy_settings(engagement_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn get_engagement_policy_settings(
    client: State<'_, BackendApiClient>,
    request: GetEngagementPolicySettingsRequest,
) -> Result<EngagementPolicySettingsDto, IpcError> {
    resolve_get_engagement_policy_settings(client.inner(), request).await
}

#[tauri::command]
pub async fn update_engagement_policy_settings(
    client: State<'_, BackendApiClient>,
    request: UpdateEngagementPolicySettingsRequest,
) -> Result<EngagementPolicySettingsDto, IpcError> {
    resolve_update_engagement_policy_settings(client.inner(), request).await
}

// ---------------------------------------------------------------------------
// Scope Exclusions & Deterministic Policy Pre-check IPC
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListScopeExclusionsRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScopeExclusionDto {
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

impl From<BackendScopeExclusionPayload> for ScopeExclusionDto {
    fn from(v: BackendScopeExclusionPayload) -> Self {
        Self {
            id: v.id,
            engagement_id: v.engagement_id,
            exclusion_type: v.exclusion_type,
            submitted_value: v.submitted_value,
            canonical_value: v.canonical_value,
            include_subdomains: v.include_subdomains,
            description: v.description,
            created_at: v.created_at,
            updated_at: v.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScopeExclusionListResponse {
    pub items: Vec<ScopeExclusionDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

impl From<BackendScopeExclusionListPayload> for ScopeExclusionListResponse {
    fn from(v: BackendScopeExclusionListPayload) -> Self {
        Self {
            items: v.items.into_iter().map(ScopeExclusionDto::from).collect(),
            total: v.total,
            limit: v.limit,
            offset: v.offset,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluateEngagementPolicyRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub checkpoint: Option<PolicyCheckpointKind>,
    #[serde(default)]
    pub require_target: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDecisionDto {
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

impl From<BackendPolicyDecisionPayload> for PolicyDecisionDto {
    fn from(v: BackendPolicyDecisionPayload) -> Self {
        Self {
            decision_id: v.decision_id,
            outcome: v.outcome,
            allows_execution: v.allows_execution,
            engagement_id: v.engagement_id,
            target_id: v.target_id,
            assessment_id: v.assessment_id,
            checkpoint: v.checkpoint,
            evaluated_at: v.evaluated_at,
            policy_version: v.policy_version,
            reason_codes: v.reason_codes,
            explanation: v.explanation,
            matched_authorization_ids: v.matched_authorization_ids,
            retryable: v.retryable,
            scope_status: v.scope_status,
            address_tier: v.address_tier,
            address_category: v.address_category,
            dns_verified: v.dns_verified,
            matcher_version: v.matcher_version,
            classifier_version: v.classifier_version,
        }
    }
}

pub async fn resolve_list_scope_exclusions(
    client: &BackendApiClient,
    request: ListScopeExclusionsRequest,
) -> Result<ScopeExclusionListResponse, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let query = PaginationQuery::validate(request.limit, request.offset).map_err(IpcError::from)?;
    let resp = client
        .list_scope_exclusions(engagement_id, query)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_evaluate_engagement_policy(
    client: &BackendApiClient,
    request: EvaluateEngagementPolicyRequest,
) -> Result<PolicyDecisionDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let target_id = match request.target_id {
        Some(ref raw) => Some(
            ValidatedUuid::parse(raw)
                .map_err(IpcError::from)?
                .as_str()
                .to_string(),
        ),
        None => None,
    };
    let payload = BackendPolicyEvaluationRequestPayload {
        target_id,
        checkpoint: request
            .checkpoint
            .unwrap_or(PolicyCheckpointKind::AssessmentCreate),
        require_target: request.require_target.unwrap_or(true),
    };
    let resp = client
        .evaluate_engagement_policy(engagement_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn list_scope_exclusions(
    client: State<'_, BackendApiClient>,
    request: ListScopeExclusionsRequest,
) -> Result<ScopeExclusionListResponse, IpcError> {
    resolve_list_scope_exclusions(client.inner(), request).await
}

#[tauri::command]
pub async fn evaluate_engagement_policy(
    client: State<'_, BackendApiClient>,
    request: EvaluateEngagementPolicyRequest,
) -> Result<PolicyDecisionDto, IpcError> {
    resolve_evaluate_engagement_policy(client.inner(), request).await
}

#[cfg(test)]
mod policy_settings_tests {
    use super::*;
    use crate::backend::config::{
        BackendError, BackendExecutable, BackendExecutionMode, BackendRuntimeConfig,
        ChildLaunchSpec,
    };
    use crate::backend::health::{ReadinessOutcome, ReadinessProbe};
    use crate::backend::manager::BackendManager;
    use crate::backend::process::{ManagedProcess, ProcessLauncher};
    use crate::ipc::commands::IpcErrorCode;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct StubProc;
    impl ManagedProcess for StubProc {
        fn pid(&self) -> u32 {
            70_001
        }
        fn try_wait(&mut self) -> Result<Option<Option<i32>>, BackendError> {
            Ok(None)
        }
        fn signal_terminate(&mut self) -> Result<(), BackendError> {
            Ok(())
        }
        fn force_kill(&mut self) -> Result<(), BackendError> {
            Ok(())
        }
        fn wait_reap(&mut self) -> Result<Option<i32>, BackendError> {
            Ok(Some(0))
        }
    }

    struct StubLauncher {
        token: Arc<Mutex<Option<String>>>,
    }
    impl ProcessLauncher for StubLauncher {
        fn spawn_backend(
            &self,
            spec: &ChildLaunchSpec,
            _redacted: Option<Arc<String>>,
        ) -> Result<Box<dyn ManagedProcess>, BackendError> {
            let tok = spec
                .env
                .iter()
                .find(|(k, _)| k.as_str() == "CYBERSENTINEL_API_TOKEN")
                .map(|(_, v)| v.clone());
            *self.token.lock().unwrap() = tok;
            Ok(Box::new(StubProc))
        }
    }

    struct ReadyProbe;
    impl ReadinessProbe for ReadyProbe {
        fn check_ready(&self, _port: u16, _timeout: Duration) -> ReadinessOutcome {
            ReadinessOutcome::Ready
        }
    }

    fn running_client(port: u16) -> (Arc<BackendManager>, BackendApiClient, String) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("cs_policy_ipc_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let captured = Arc::new(Mutex::new(None));
        let exec = BackendExecutable {
            mode: BackendExecutionMode::DevelopmentVenv,
            program: PathBuf::from("/usr/bin/python3"),
            working_dir: PathBuf::from("/tmp"),
            alembic_ini: Some(PathBuf::from("/tmp/alembic.ini")),
        };
        let mgr = Arc::new(BackendManager::with_components(
            BackendRuntimeConfig::new(exec, dir),
            Arc::new(StubLauncher {
                token: Arc::clone(&captured),
            }),
            Arc::new(ReadyProbe),
            Arc::new(move || Ok(port)),
        ));
        mgr.start().expect("start manager");
        let tok = captured.lock().unwrap().clone().expect("token");
        let client = BackendApiClient::new(Arc::clone(&mgr)).expect("client");
        (mgr, client, tok)
    }

    #[test]
    fn rejects_unknown_request_fields() {
        let raw = r#"{"engagementId":"11111111-1111-4111-8111-111111111111","allowPrivateTargets":true,"extra":"bad"}"#;
        let parsed: Result<UpdateEngagementPolicySettingsRequest, _> = serde_json::from_str(raw);
        assert!(parsed.is_err());
    }

    #[tokio::test]
    async fn rejects_invalid_uuid_and_empty_update() {
        let (mgr, client, _tok) = running_client(1);
        let err_get = resolve_get_engagement_policy_settings(
            &client,
            GetEngagementPolicySettingsRequest {
                engagement_id: "../etc/passwd".to_string(),
            },
        )
        .await
        .expect_err("invalid uuid must fail");
        assert_eq!(err_get.code, IpcErrorCode::InvalidRequest);

        let err_empty = resolve_update_engagement_policy_settings(
            &client,
            UpdateEngagementPolicySettingsRequest {
                engagement_id: "11111111-1111-4111-8111-111111111111".to_string(),
                allow_private_targets: None,
                redirect_policy: None,
            },
        )
        .await
        .expect_err("empty patch must fail");
        assert_eq!(err_empty.code, IpcErrorCode::InvalidRequest);
        let _ = mgr.shutdown();
    }

    #[tokio::test]
    async fn routes_authenticated_get_and_patch_and_sanitizes_errors() {
        let eng_id = "11111111-1111-4111-8111-111111111111";
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (mgr, client, token) = running_client(port);
        let expected_token = token.clone();

        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            // 1. GET -> 200
            let (mut s1, _) = listener.accept().await.expect("accept 1");
            let n = s1.read(&mut buf).await.expect("read 1");
            let req1 = String::from_utf8_lossy(&buf[..n]);
            assert!(req1.starts_with(&format!(
                "GET /api/v1/engagements/{eng_id}/policy-settings HTTP/1.1"
            )));
            assert!(
                req1.contains(&format!("authorization: Bearer {expected_token}"))
                    || req1.contains(&format!("Authorization: Bearer {expected_token}"))
            );
            let body1 = format!(
                r#"{{"engagement_id":"{eng_id}","allow_private_targets":false,"redirect_policy":"deny","updated_at":"2026-12-18T12:00:00Z"}}"#
            );
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                body1.len(),
                body1
            );
            s1.write_all(resp1.as_bytes()).await.expect("write 1");
            let _ = s1.shutdown().await;

            // 2. PATCH -> 200
            let (mut s2, _) = listener.accept().await.expect("accept 2");
            let n2 = s2.read(&mut buf).await.expect("read 2");
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.starts_with(&format!(
                "PATCH /api/v1/engagements/{eng_id}/policy-settings HTTP/1.1"
            )));
            assert!(req2.contains(r#""allow_private_targets":true"#));
            let body2 = format!(
                r#"{{"engagement_id":"{eng_id}","allow_private_targets":true,"redirect_policy":"deny","updated_at":"2026-12-18T12:05:00Z"}}"#
            );
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                body2.len(),
                body2
            );
            s2.write_all(resp2.as_bytes()).await.expect("write 2");
            let _ = s2.shutdown().await;

            // 3. GET -> 404 sanitized error (never leaks secret)
            let (mut s3, _) = listener.accept().await.expect("accept 3");
            let _ = s3.read(&mut buf).await.expect("read 3");
            let body3 = r#"{"detail":"Not found"}"#;
            let resp3 = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                body3.len(),
                body3
            );
            s3.write_all(resp3.as_bytes()).await.expect("write 3");
            let _ = s3.shutdown().await;
        });

        let got = resolve_get_engagement_policy_settings(
            &client,
            GetEngagementPolicySettingsRequest {
                engagement_id: eng_id.to_string(),
            },
        )
        .await
        .expect("GET policy settings");
        assert!(!got.allow_private_targets);
        assert_eq!(got.redirect_policy, RedirectPolicy::Deny);

        let updated = resolve_update_engagement_policy_settings(
            &client,
            UpdateEngagementPolicySettingsRequest {
                engagement_id: eng_id.to_string(),
                allow_private_targets: Some(true),
                redirect_policy: None,
            },
        )
        .await
        .expect("PATCH policy settings");
        assert!(updated.allow_private_targets);

        let err = resolve_get_engagement_policy_settings(
            &client,
            GetEngagementPolicySettingsRequest {
                engagement_id: eng_id.to_string(),
            },
        )
        .await
        .expect_err("404 must fail");
        assert_eq!(err.code, IpcErrorCode::NotFound);
        assert!(!err.message.contains(&token));

        server.await.expect("server join");
        let _ = mgr.shutdown();
    }

    #[test]
    fn policy_and_exclusion_requests_reject_unknown_fields() {
        let bad_excl: Result<ListScopeExclusionsRequest, _> = serde_json::from_str(
            r#"{"engagementId":"11111111-1111-4111-8111-111111111111","extra":1}"#,
        );
        assert!(bad_excl.is_err());

        let bad_eval: Result<EvaluateEngagementPolicyRequest, _> = serde_json::from_str(
            r#"{"engagementId":"11111111-1111-4111-8111-111111111111","allowsExecution":true}"#,
        );
        assert!(bad_eval.is_err());
    }

    #[tokio::test]
    async fn policy_evaluate_rejects_invalid_target_uuid_before_http() {
        let (mgr, client, _tok) = running_client(1);
        let err = resolve_evaluate_engagement_policy(
            &client,
            EvaluateEngagementPolicyRequest {
                engagement_id: "11111111-1111-4111-8111-111111111111".to_string(),
                target_id: Some("not-a-uuid".to_string()),
                checkpoint: Some(PolicyCheckpointKind::AssessmentCreate),
                require_target: Some(true),
            },
        )
        .await
        .expect_err("invalid target uuid must fail");
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        let _ = mgr.shutdown();
    }

    #[test]
    fn policy_decision_validator_rejects_allows_execution_true_and_mismatches() {
        let eng_id = ValidatedUuid::parse("11111111-1111-4111-8111-111111111111").unwrap();
        let target_id = ValidatedUuid::parse("33333333-3333-4333-8333-333333333333").unwrap();
        let other_target = ValidatedUuid::parse("44444444-4444-4444-8444-444444444444").unwrap();
        let make_payload = || BackendPolicyDecisionPayload {
            decision_id: "22222222-2222-4222-8222-222222222222".to_string(),
            outcome: "allow".to_string(),
            allows_execution: false,
            engagement_id: eng_id.as_str().to_string(),
            target_id: Some(target_id.as_str().to_string()),
            assessment_id: None,
            checkpoint: PolicyCheckpointKind::AssessmentCreate,
            evaluated_at: "2026-12-23T14:00:00Z".to_string(),
            policy_version: "1.0".to_string(),
            reason_codes: vec!["SCOPE_MATCHED_OFFLINE".to_string()],
            explanation: "test".to_string(),
            matched_authorization_ids: vec![],
            retryable: false,
            scope_status: None,
            address_tier: None,
            address_category: None,
            dns_verified: false,
            matcher_version: None,
            classifier_version: None,
        };

        let mut bad_exec = make_payload();
        bad_exec.allows_execution = true;
        assert!(
            crate::backend::engagements::validate_policy_decision_payload(
                bad_exec,
                &eng_id,
                Some(&target_id),
                PolicyCheckpointKind::AssessmentCreate,
            )
            .is_err()
        );

        let mut bad_checkpoint = make_payload();
        bad_checkpoint.checkpoint = PolicyCheckpointKind::PreExecution;
        assert!(
            crate::backend::engagements::validate_policy_decision_payload(
                bad_checkpoint,
                &eng_id,
                Some(&target_id),
                PolicyCheckpointKind::AssessmentCreate,
            )
            .is_err()
        );

        let mut bad_target = make_payload();
        bad_target.target_id = Some(other_target.as_str().to_string());
        assert!(
            crate::backend::engagements::validate_policy_decision_payload(
                bad_target,
                &eng_id,
                Some(&target_id),
                PolicyCheckpointKind::AssessmentCreate,
            )
            .is_err()
        );

        let mut missing_target_allow = make_payload();
        missing_target_allow.target_id = None;
        assert!(
            crate::backend::engagements::validate_policy_decision_payload(
                missing_target_allow,
                &eng_id,
                Some(&target_id),
                PolicyCheckpointKind::AssessmentCreate,
            )
            .is_err()
        );

        let mut missing_target_deny = make_payload();
        missing_target_deny.outcome = "deny".to_string();
        missing_target_deny.target_id = None;
        assert!(
            crate::backend::engagements::validate_policy_decision_payload(
                missing_target_deny,
                &eng_id,
                Some(&target_id),
                PolicyCheckpointKind::AssessmentCreate,
            )
            .is_ok()
        );

        let mut empty_reasons = make_payload();
        empty_reasons.reason_codes = vec![];
        assert!(
            crate::backend::engagements::validate_policy_decision_payload(
                empty_reasons,
                &eng_id,
                Some(&target_id),
                PolicyCheckpointKind::AssessmentCreate,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn transport_exclusions_policy_evaluate_and_adapters_validate_routes_auth_and_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (mgr, client, token) = running_client(port);
        let expected_token = token.clone();
        let eng_id = "11111111-1111-4111-8111-111111111111";
        let tgt_id = "22222222-2222-4222-8222-222222222222";
        let excl_id = "33333333-3333-4333-8333-333333333333";
        let dec_id = "44444444-4444-4444-8444-444444444444";

        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];

            // 1. GET exclusions -> 200
            let (mut s1, _) = listener.accept().await.expect("accept 1");
            let n1 = s1.read(&mut buf).await.expect("read 1");
            let req1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(req1.starts_with(&format!(
                "GET /api/v1/engagements/{eng_id}/exclusions?limit=100&offset=0 HTTP/1.1"
            )));
            assert!(
                req1.contains(&format!("authorization: Bearer {expected_token}"))
                    || req1.contains(&format!("Authorization: Bearer {expected_token}"))
            );
            let b1 = format!(
                r#"{{"items":[{{"id":"{excl_id}","engagement_id":"{eng_id}","exclusion_type":"hostname","submitted_value":"admin.example.com","canonical_value":"admin.example.com","include_subdomains":false,"description":null,"created_at":"2026-12-23T14:00:00Z","updated_at":"2026-12-23T14:00:00Z"}}],"total":1,"limit":100,"offset":0}}"#
            );
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                b1.len(),
                b1
            );
            s1.write_all(r1.as_bytes()).await.expect("write 1");
            let _ = s1.shutdown().await;

            // 2. POST policy/evaluate -> 200 (must include Idempotency-Key + X-Request-Expires-At)
            let (mut s2, _) = listener.accept().await.expect("accept 2");
            let n2 = s2.read(&mut buf).await.expect("read 2");
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            let lower2 = req2.to_ascii_lowercase();
            assert!(req2.starts_with(&format!(
                "POST /api/v1/engagements/{eng_id}/policy/evaluate HTTP/1.1"
            )));
            assert!(lower2.contains("idempotency-key:"));
            assert!(lower2.contains("x-request-expires-at:"));
            assert!(lower2.contains(&format!(
                "authorization: bearer {}",
                expected_token.to_ascii_lowercase()
            )));
            let b2 = format!(
                r#"{{"decision_id":"{dec_id}","outcome":"allow","allows_execution":false,"engagement_id":"{eng_id}","target_id":"{tgt_id}","assessment_id":null,"checkpoint":"assessment_create","evaluated_at":"2026-12-23T14:00:00Z","policy_version":"3b.2","reason_codes":["SCOPE_MATCHED_OFFLINE"],"explanation":"ok","matched_authorization_ids":[],"retryable":false,"scope_status":"in_scope","address_tier":"public","address_category":"global","dns_verified":false,"matcher_version":"1.0","classifier_version":"1.0"}}"#
            );
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                b2.len(),
                b2
            );
            s2.write_all(r2.as_bytes()).await.expect("write 2");
            let _ = s2.shutdown().await;

            // 3. POST policy/evaluate -> 302 redirect (must be rejected)
            let (mut s3, _) = listener.accept().await.expect("accept 3");
            let _ = s3.read(&mut buf).await.expect("read 3");
            let r3 = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            s3.write_all(r3.as_bytes()).await.expect("write 3");
            let _ = s3.shutdown().await;

            // 4. GET /api/v1/executions/adapters -> 200
            let (mut s4, _) = listener.accept().await.expect("accept 4");
            let n4 = s4.read(&mut buf).await.expect("read 4");
            let req4 = String::from_utf8_lossy(&buf[..n4]);
            assert!(req4.starts_with("GET /api/v1/executions/adapters HTTP/1.1"));
            assert!(
                req4.contains(&format!("authorization: Bearer {expected_token}"))
                    || req4.contains(&format!("Authorization: Bearer {expected_token}"))
            );
            let b4 = r#"{"items":[{"tool_id":"mock-scanner","tool_version":"1.0.0","display_name":"Mock Scanner","pinned_commit_sha":null,"supported_target_types":["url"],"requires_llm_broker":false,"requires_temporal_sidecar":false,"requires_source_mount_ro":false,"network_mode":"none","output_formats":["json"],"is_simulated":true,"default_timeout_seconds":30,"max_timeout_seconds":120,"ready":true,"readiness_reason_code":"READY","readiness_detail":"ready"}],"builder_isolation_mode":"rootless_docker","builder_isolation_note":"Rootless active"}"#;
            let r4 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                b4.len(),
                b4
            );
            s4.write_all(r4.as_bytes()).await.expect("write 4");
            let _ = s4.shutdown().await;

            // 5. GET /api/v1/executions/adapters -> 500 sanitized error
            let (mut s5, _) = listener.accept().await.expect("accept 5");
            let _ = s5.read(&mut buf).await.expect("read 5");
            let b5 = format!(r#"{{"detail":"boom {expected_token}"}}"#);
            let r5 = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                b5.len(),
                b5
            );
            s5.write_all(r5.as_bytes()).await.expect("write 5");
            let _ = s5.shutdown().await;
        });

        let excl = resolve_list_scope_exclusions(
            &client,
            ListScopeExclusionsRequest {
                engagement_id: eng_id.to_string(),
                limit: Some(100),
                offset: Some(0),
            },
        )
        .await
        .expect("list exclusions");
        assert_eq!(excl.items.len(), 1);
        assert_eq!(excl.items[0].canonical_value, "admin.example.com");

        let decision = resolve_evaluate_engagement_policy(
            &client,
            EvaluateEngagementPolicyRequest {
                engagement_id: eng_id.to_string(),
                target_id: Some(tgt_id.to_string()),
                checkpoint: Some(PolicyCheckpointKind::AssessmentCreate),
                require_target: Some(true),
            },
        )
        .await
        .expect("evaluate policy");
        assert_eq!(decision.outcome, "allow");
        assert!(!decision.allows_execution);

        let redir_err = resolve_evaluate_engagement_policy(
            &client,
            EvaluateEngagementPolicyRequest {
                engagement_id: eng_id.to_string(),
                target_id: Some(tgt_id.to_string()),
                checkpoint: Some(PolicyCheckpointKind::AssessmentCreate),
                require_target: Some(true),
            },
        )
        .await
        .expect_err("302 must fail");
        assert!(!redir_err.message.contains(&token));

        let adapters = client
            .list_execution_adapters()
            .await
            .expect("list adapters");
        assert_eq!(adapters.items.len(), 1);
        assert_eq!(adapters.builder_isolation_mode, "rootless_docker");

        let err500 = client
            .list_execution_adapters()
            .await
            .expect_err("500 must fail");
        let ipc_err = IpcError::from(err500);
        assert!(!ipc_err.message.contains(&token));

        server.await.expect("server join");
        let _ = mgr.shutdown();
    }
}
