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
    BackendEngagementUpdatePayload, BackendTargetCreatePayload, BackendTargetPayload,
    BackendTargetUpdatePayload, EngagementStatus, EngagementsListQuery, PaginationQuery,
    TargetType, ValidatedUuid,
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
pub async fn update_authorization(
    request: UpdateAuthorizationRequest,
    client: State<'_, BackendApiClient>,
) -> Result<AuthorizationDto, IpcError> {
    resolve_update_authorization(client.inner(), request).await
}
