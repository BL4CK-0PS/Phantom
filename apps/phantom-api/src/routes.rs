//! `/api/v1` handlers. Every protected handler checks the caller's role with
//! [`require`]; no handler accepts a shell command, a free-form address or raw rules.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::Instant;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use phantom_api_contracts::{
    error_code, AssetRelationship, AuditRecord, CanonicalEvent, DashboardOverview, Enrichment, EnvironmentState,
    FirewallState, InvestigationGraph, InvestigationReport, InvestigationSummary, LoginRequest, Me, Notification, Page,
    PcapRef, Policy, PolicyCreateRequest, PolicyExecution, ReportParts, RiskAssessment, Role, SensorHealthRecord,
    SensorSummary, SessionSummary,
};
use phantom_controller::audit::{action, record};
use phantom_domain::asset::{Asset, AssetKind};
use phantom_domain::investigation::InvestigationStatus;
use phantom_domain::policy::ActionSpec;
use phantom_domain::{EventType, EvidenceType, SensorKind};
use phantom_storage::events::EventFilter;
use phantom_storage::{clamp_limit, control, events, investigations, notify, views, TimeCursor};
use serde::Deserialize;
use serde_json::json;

use crate::auth::{require, valid_username, AuthSession, Credentials};
use crate::error::{ApiError, ApiResult};
use crate::extract::{ApiJson, ApiQuery};
use crate::AppState;

/// Events returned by the evidence and graph endpoints.
const MAX_INVESTIGATION_EVENTS: i64 = 1000;

pub fn public() -> Router<AppState> {
    Router::new().route("/auth/login", post(login))
}

pub fn protected() -> Router<AppState> {
    Router::new()
        .route("/auth/logout", post(logout))
        .route("/me", get(me))
        .route("/dashboard/overview", get(overview))
        .route("/sensors", get(sensors))
        .route("/sensors/{id}/health", get(sensor_health))
        .route("/events", get(search_events))
        .route("/events/{id}", get(get_event))
        .route("/events/{id}/enrichments", get(event_enrichments))
        .route("/events/{id}/pcap", get(event_pcap))
        .route("/assets", get(assets))
        .route("/assets/{id}/relationships", get(asset_relationships))
        .route("/sessions", get(sessions))
        .route("/investigations", get(list_investigations))
        .route("/investigations/{id}", get(get_investigation))
        .route("/investigations/{id}/evidence", get(investigation_evidence))
        .route("/investigations/{id}/graph", get(investigation_graph))
        .route("/investigations/{id}/risk", get(investigation_risk))
        .route("/policies", get(list_policies).post(create_policy))
        .route("/actions", get(list_actions))
        .route("/environment", get(environment))
        .route("/environment/decoys", get(decoys))
        .route("/environment/firewall", get(firewall))
        .route("/reports", get(reports))
        .route("/audit", get(audit))
        .route("/notifications", get(notifications))
        .route("/ws", get(crate::ws::handler))
}

fn parse_cursor(c: Option<&str>) -> ApiResult<Option<TimeCursor>> {
    c.map(|s| TimeCursor::decode(s).ok_or_else(|| ApiError::bad_request("invalid cursor"))).transpose()
}

fn parse_enum<T: FromStr>(field: &str, v: Option<&str>) -> ApiResult<Option<T>> {
    v.map(|s| T::from_str(s).map_err(|_| ApiError::bad_request(format!("unknown {field} {s:?}")))).transpose()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    cursor: Option<String>,
    limit: Option<i64>,
}

// Auth ---------------------------------------------------------------------------

fn invalid_login() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, error_code::UNAUTHORIZED, "invalid username or password")
}

async fn login(State(st): State<AppState>, auth: AuthSession, ApiJson(req): ApiJson<LoginRequest>) -> ApiResult<Json<Me>> {
    if !valid_username(&req.username) || req.password.is_empty() || req.password.len() > 1024 {
        return Err(invalid_login());
    }
    let now = Instant::now();
    if st.limiter.is_blocked(&req.username, now) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            error_code::RATE_LIMITED,
            "too many failed sign-in attempts; try again later",
        ));
    }
    let creds = Credentials { username: req.username.clone(), password: req.password };
    let user = auth.authenticate(creds).await.map_err(|e| ApiError::internal(&e))?;
    let Some(user) = user else {
        st.limiter.record_failure(&req.username, now);
        let rec = record("anonymous", action::USER_LOGIN_FAILED, &req.username, json!({}), Utc::now());
        control::audit(&st.pool, &rec).await?;
        return Err(invalid_login());
    };
    st.limiter.reset(&req.username);
    auth.login(&user).await.map_err(|e| ApiError::internal(&e))?;
    control::audit(&st.pool, &record(&user.id, action::USER_LOGIN, &user.id, json!({}), Utc::now())).await?;
    Ok(Json(user.me()))
}

async fn logout(State(st): State<AppState>, auth: AuthSession) -> ApiResult<StatusCode> {
    let user = require(&auth, Role::Analyst).await?;
    auth.logout().await.map_err(|e| ApiError::internal(&e))?;
    control::audit(&st.pool, &record(&user.id, action::USER_LOGOUT, &user.id, json!({}), Utc::now())).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn me(auth: AuthSession) -> ApiResult<Json<Me>> {
    Ok(Json(require(&auth, Role::Analyst).await?.me()))
}

// Dashboard and sensors ----------------------------------------------------------

async fn overview(State(st): State<AppState>, auth: AuthSession) -> ApiResult<Json<DashboardOverview>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(views::overview(&st.pool, Utc::now()).await?))
}

async fn sensors(State(st): State<AppState>, auth: AuthSession) -> ApiResult<Json<Page<SensorSummary>>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(Page { items: views::sensors(&st.pool).await?, next_cursor: None }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitQuery {
    limit: Option<i64>,
}

async fn sensor_health(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
    ApiQuery(q): ApiQuery<LimitQuery>,
) -> ApiResult<Json<Page<SensorHealthRecord>>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(Page { items: views::sensor_health(&st.pool, &id, clamp_limit(q.limit)).await?, next_cursor: None }))
}

// Events -------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventQuery {
    sensor: Option<String>,
    event_type: Option<String>,
    evidence_type: Option<String>,
    session_id: Option<String>,
    asset_id: Option<String>,
    community_id: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    cursor: Option<String>,
    limit: Option<i64>,
}

async fn search_events(
    State(st): State<AppState>,
    auth: AuthSession,
    ApiQuery(q): ApiQuery<EventQuery>,
) -> ApiResult<Json<Page<CanonicalEvent>>> {
    require(&auth, Role::Analyst).await?;
    let filter = EventFilter {
        sensor: parse_enum::<SensorKind>("sensor", q.sensor.as_deref())?,
        event_type: parse_enum::<EventType>("event_type", q.event_type.as_deref())?,
        evidence_type: parse_enum::<EvidenceType>("evidence_type", q.evidence_type.as_deref())?,
        session_id: q.session_id,
        asset_id: q.asset_id,
        community_id: q.community_id,
        from: q.from,
        to: q.to,
    };
    let cursor = parse_cursor(q.cursor.as_deref())?;
    Ok(Json(events::search(&st.pool, &filter, cursor.as_ref(), clamp_limit(q.limit)).await?))
}

async fn get_event(State(st): State<AppState>, auth: AuthSession, Path(id): Path<String>) -> ApiResult<Json<CanonicalEvent>> {
    require(&auth, Role::Analyst).await?;
    events::get(&st.pool, &id).await?.map(Json).ok_or_else(|| ApiError::not_found("event"))
}

async fn event_enrichments(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> ApiResult<Json<Page<Enrichment>>> {
    require(&auth, Role::Analyst).await?;
    if events::get(&st.pool, &id).await?.is_none() {
        return Err(ApiError::not_found("event"));
    }
    Ok(Json(Page { items: events::enrichments(&st.pool, &id).await?, next_cursor: None }))
}

async fn event_pcap(State(st): State<AppState>, auth: AuthSession, Path(id): Path<String>) -> ApiResult<Json<PcapRef>> {
    require(&auth, Role::Analyst).await?;
    let event = events::get(&st.pool, &id).await?.ok_or_else(|| ApiError::not_found("event"))?;
    events::pcap_for(&st.pool, &event).await?.map(Json).ok_or_else(|| ApiError::not_found("packet capture"))
}

// Assets and sessions ------------------------------------------------------------

async fn assets(State(st): State<AppState>, auth: AuthSession) -> ApiResult<Json<Page<Asset>>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(Page { items: control::assets(&st.pool, None).await?, next_cursor: None }))
}

async fn asset_relationships(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> ApiResult<Json<Page<AssetRelationship>>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(Page { items: control::asset_relationships(&st.pool, &id).await?, next_cursor: None }))
}

async fn sessions(
    State(st): State<AppState>,
    auth: AuthSession,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<SessionSummary>>> {
    require(&auth, Role::Analyst).await?;
    let cursor = parse_cursor(q.cursor.as_deref())?;
    Ok(Json(views::sessions(&st.pool, cursor.as_ref(), clamp_limit(q.limit)).await?))
}

// Investigations -----------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvestigationQuery {
    status: Option<String>,
    cursor: Option<String>,
    limit: Option<i64>,
}

async fn list_investigations(
    State(st): State<AppState>,
    auth: AuthSession,
    ApiQuery(q): ApiQuery<InvestigationQuery>,
) -> ApiResult<Json<Page<InvestigationSummary>>> {
    require(&auth, Role::Analyst).await?;
    let status = match q.status.as_deref() {
        None => None,
        Some("open") => Some(InvestigationStatus::Open),
        Some("closed") => Some(InvestigationStatus::Closed),
        Some(other) => return Err(ApiError::bad_request(format!("unknown status {other:?}"))),
    };
    let cursor = parse_cursor(q.cursor.as_deref())?;
    Ok(Json(investigations::list(&st.pool, status, cursor.as_ref(), clamp_limit(q.limit)).await?))
}

async fn existing_investigation(st: &AppState, id: &str) -> ApiResult<InvestigationSummary> {
    investigations::get(&st.pool, id).await?.ok_or_else(|| ApiError::not_found("investigation"))
}

async fn get_investigation(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> ApiResult<Json<InvestigationSummary>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(existing_investigation(&st, &id).await?))
}

async fn investigation_evidence(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> ApiResult<Json<Page<CanonicalEvent>>> {
    require(&auth, Role::Analyst).await?;
    existing_investigation(&st, &id).await?;
    Ok(Json(Page { items: investigations::events(&st.pool, &id, MAX_INVESTIGATION_EVENTS).await?, next_cursor: None }))
}

async fn investigation_graph(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> ApiResult<Json<InvestigationGraph>> {
    require(&auth, Role::Analyst).await?;
    existing_investigation(&st, &id).await?;
    let evs = investigations::events(&st.pool, &id, MAX_INVESTIGATION_EVENTS).await?;
    let links = investigations::links(&st.pool, &id).await?;
    Ok(Json(phantom_correlation::build_graph(&evs, &links)))
}

async fn investigation_risk(
    State(st): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> ApiResult<Json<RiskAssessment>> {
    require(&auth, Role::Analyst).await?;
    existing_investigation(&st, &id).await?;
    investigations::latest_risk(&st.pool, &id).await?.map(Json).ok_or_else(|| ApiError::not_found("risk assessment"))
}

// Policies and actions -----------------------------------------------------------

async fn list_policies(State(st): State<AppState>, auth: AuthSession) -> ApiResult<Json<Page<Policy>>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(control::list_policies(&st.pool).await?))
}

async fn create_policy(
    State(st): State<AppState>,
    auth: AuthSession,
    ApiJson(req): ApiJson<PolicyCreateRequest>,
) -> ApiResult<(StatusCode, Json<Policy>)> {
    let user = require(&auth, Role::Admin).await?;
    req.validate().map_err(ApiError::bad_request)?;
    if let ActionSpec::ApplyFirewallProfile { profile_id, profile_version, .. } = &req.action {
        let approved = control::firewall_profile_keys(&st.pool).await?;
        if !approved.iter().any(|(id, v)| id == profile_id && v == profile_version) {
            return Err(ApiError::bad_request(format!("firewall profile {profile_id} v{profile_version} is not approved")));
        }
    }
    let policy = control::create_policy(&st.pool, &req, &user.id, Utc::now()).await.map_err(|e| match e {
        phantom_storage::StorageError::NotFound => ApiError::not_found("policy"),
        other => other.into(),
    })?;
    Ok((StatusCode::CREATED, Json(policy)))
}

async fn list_actions(
    State(st): State<AppState>,
    auth: AuthSession,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<PolicyExecution>>> {
    require(&auth, Role::Analyst).await?;
    let cursor = parse_cursor(q.cursor.as_deref())?;
    Ok(Json(control::list_executions(&st.pool, cursor.as_ref(), clamp_limit(q.limit)).await?))
}

// Environment --------------------------------------------------------------------

async fn environment(State(st): State<AppState>, auth: AuthSession) -> ApiResult<Json<EnvironmentState>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(EnvironmentState {
        assets: control::assets(&st.pool, None).await?,
        firewall: control::firewall_state(&st.pool).await?,
    }))
}

async fn decoys(State(st): State<AppState>, auth: AuthSession) -> ApiResult<Json<Page<Asset>>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(Page { items: control::assets(&st.pool, Some(AssetKind::Decoy)).await?, next_cursor: None }))
}

async fn firewall(State(st): State<AppState>, auth: AuthSession) -> ApiResult<Json<Page<FirewallState>>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(Page { items: control::firewall_state(&st.pool).await?, next_cursor: None }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportQuery {
    investigation_id: Option<String>,
}

async fn reports(
    State(st): State<AppState>,
    auth: AuthSession,
    ApiQuery(q): ApiQuery<ReportQuery>,
) -> ApiResult<Json<InvestigationReport>> {
    require(&auth, Role::Analyst).await?;
    let investigation = match q.investigation_id {
        Some(id) => existing_investigation(&st, &id).await?,
        None => investigations::list(&st.pool, None, None, 1)
            .await?
            .items
            .into_iter()
            .next()
            .ok_or_else(|| ApiError::not_found("investigation"))?,
    };
    let evs = investigations::events(&st.pool, &investigation.id, MAX_INVESTIGATION_EVENTS).await?;
    let links = investigations::links(&st.pool, &investigation.id).await?;
    let graph = phantom_correlation::build_graph(&evs, &links);
    let risk = investigations::latest_risk(&st.pool, &investigation.id).await?;
    let mut enrichments = Vec::new();
    let mut seen_enrichments = BTreeSet::new();
    for event in &evs {
        for item in events::enrichments(&st.pool, &event.id).await? {
            if seen_enrichments.insert(item.id.clone()) {
                enrichments.push(item);
            }
        }
    }
    let executions = control::list_executions(&st.pool, None, 200)
        .await?
        .items
        .into_iter()
        .filter(|execution| execution.investigation_id == investigation.id)
        .collect();
    let now = Utc::now();
    let overview = views::overview(&st.pool, now).await?;
    Ok(Json(InvestigationReport::from_parts(ReportParts {
        investigation,
        events: evs,
        graph,
        risk,
        enrichments,
        executions,
        sensors: overview.sensors,
        quarantined_last_24h: overview.quarantined_last_24h,
        generated_at: now,
    })))
}

// Audit and notifications ------------------------------------------------------------

async fn audit(
    State(st): State<AppState>,
    auth: AuthSession,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<AuditRecord>>> {
    require(&auth, Role::Admin).await?;
    let cursor = parse_cursor(q.cursor.as_deref())?;
    Ok(Json(control::list_audit(&st.pool, cursor.as_ref(), clamp_limit(q.limit)).await?))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationQuery {
    after_seq: Option<i64>,
    limit: Option<i64>,
}

async fn notifications(
    State(st): State<AppState>,
    auth: AuthSession,
    ApiQuery(q): ApiQuery<NotificationQuery>,
) -> ApiResult<Json<Page<Notification>>> {
    require(&auth, Role::Analyst).await?;
    Ok(Json(notify::after(&st.pool, q.after_seq.unwrap_or(0).max(0), clamp_limit(q.limit)).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_and_enum_parsing_reject_bad_input() {
        assert!(parse_cursor(Some("garbage")).is_err());
        assert_eq!(parse_cursor(None).ok(), Some(None));
        assert!(parse_enum::<SensorKind>("sensor", Some("nmap")).is_err());
        assert_eq!(parse_enum::<SensorKind>("sensor", Some("zeek")).ok(), Some(Some(SensorKind::Zeek)));
    }
}
