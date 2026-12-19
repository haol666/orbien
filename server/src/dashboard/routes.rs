use super::model::{
    ApiResponse, ClientInfo, Page, SystemConfig, SystemInfo, SystemStatus, TunnelInfo,
    TunnelTrafficPoint, TunnelTrafficResp,
};
use super::DashState;
use crate::metrics::{TrafficWindow, TunnelTrafficHistory};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use orbien_core::config::{ClientAuth, TunnelRule};
use orbien_core::VERSION;
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
#[derive(Embed)]
#[folder = "assets/"]
struct Assets;

/// Dashboard-managed pages (token/policy admin) — kept in a separate folder
/// so the npm-built SPA in `assets/` never clobbers them.
#[derive(Embed)]
#[folder = "assets_admin/"]
struct AdminAssets;
pub fn router(state: Arc<DashState>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/", get(index_html))
        .route("/favicon.ico", get(favicon))
        .route("/api/v1/system/info", get(system_info))
        .route("/api/v1/system/traffic", get(system_traffic))
        .route("/api/v1/clients", get(list_clients))
        .route("/api/v1/clients/{session_id}", get(get_client))
        .route("/api/v1/clients/{session_id}/kick", post(kick_client))
        .route("/api/v1/tunnels", get(list_tunnels))
        .route("/api/v1/tunnels/{name}/traffic", get(tunnel_traffic))
        .route("/api/v1/policies", get(list_policies).post(create_policy))
        .route(
            "/api/v1/policies/{name}",
            put(update_policy).delete(delete_policy),
        )
        .route("/api/v1/policies/{name}/token", post(rotate_token))
        .route("/api/v1/policies/{name}/config", get(policy_client_config))
        .route("/clients", get(admin_page))
        .route("/clients.html", get(admin_page))
        .route("/{*path}", get(static_file))
        .with_state(state)
}
pub async fn basic_auth(
    State(state): State<Arc<DashState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    if authorized(&state, req.headers()) {
        return Ok(next.run(req).await);
    }
    let mut res = (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    res.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"Restricted\""),
    );
    Err(res)
}
fn authorized(state: &DashState, headers: &HeaderMap) -> bool {
    let Some(h) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(b64) = h
        .strip_prefix("Basic ")
        .or_else(|| h.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(s) = String::from_utf8(raw) else {
        return false;
    };
    let Some((u, p)) = s.split_once(':') else {
        return false;
    };
    u == state.cfg.user && p == state.cfg.password
}
async fn index_html() -> Response {
    serve_asset("index.html")
}
async fn favicon() -> Response {
    try_embedded("favicon.ico").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}
async fn static_file(Path(path): Path<String>) -> Response {
    let rel = path.trim_start_matches('/');
    if !is_safe_asset_path(rel) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(res) = try_embedded(rel) {
        return res;
    }
    serve_asset("index.html")
}
fn serve_asset(path: &str) -> Response {
    if let Some(res) = try_embedded(path) {
        return res;
    }
    (
        StatusCode::NOT_FOUND,
        "dashboard assets missing — run `make web` then rebuild orbien-server",
    )
        .into_response()
}
fn try_embedded(path: &str) -> Option<Response> {
    let file = Assets::get(path)?;
    Some(bytes_response(content_type(path), file.data.into_owned()))
}
#[derive(Deserialize)]
struct PageQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size", rename = "pageSize")]
    page_size: usize,
}
fn default_page() -> usize {
    1
}
fn default_page_size() -> usize {
    50
}
#[derive(Deserialize)]
struct TrafficQuery {
    #[serde(default)]
    range: String,
}
fn traffic_window(q: &TrafficQuery) -> TrafficWindow {
    TrafficWindow::parse(&q.range)
}
fn traffic_resp(hist: TunnelTrafficHistory) -> TunnelTrafficResp {
    TunnelTrafficResp {
        name: hist.name,
        unit: hist.unit,
        granularity: hist.granularity,
        history: hist
            .history
            .into_iter()
            .map(|p| TunnelTrafficPoint {
                date: p.date,
                traffic_in: p.traffic_in,
                traffic_out: p.traffic_out,
            })
            .collect(),
    }
}
async fn system_info(State(state): State<Arc<DashState>>) -> Json<ApiResponse<SystemInfo>> {
    let snap = state.svc.dashboard_snapshot().await;
    Json(ApiResponse::ok(SystemInfo {
        version: VERSION.to_string(),
        config: SystemConfig {
            listen: state.svc.cfg().listen.clone(),
            quic_port: state.svc.cfg().quic_port,
            kcp_port: state.svc.cfg().kcp_port,
            http_gw_port: state.svc.cfg().http_gw_port,
            https_gw_port: state.svc.cfg().https_gw_port,
            root_domain: state.svc.cfg().root_domain.clone(),
            tcp_mux: state.svc.cfg().transport.tcp_mux,
            tls_force: state.svc.cfg().transport.tls.force,
            max_conn_pool: state.svc.cfg().transport.max_conn_pool,
            heartbeat_timeout: state.svc.cfg().transport.heartbeat_timeout,
        },
        status: SystemStatus {
            client_counts: snap
                .clients
                .iter()
                .filter(|c| c.status.is_empty() || c.status == "online")
                .count(),
            total_client_counts: snap.total_client_counts,
            tunnel_type_count: snap.tunnel_type_count,
            active_connections: snap.active_connections,
            total_traffic_in: snap.total_traffic_in,
            total_traffic_out: snap.total_traffic_out,
        },
    }))
}
async fn system_traffic(
    State(state): State<Arc<DashState>>,
    Query(q): Query<TrafficQuery>,
) -> Json<ApiResponse<TunnelTrafficResp>> {
    let hist = state.svc.metrics().server_traffic(traffic_window(&q));
    Json(ApiResponse::ok(traffic_resp(hist)))
}
async fn list_clients(
    State(state): State<Arc<DashState>>,
    Query(q): Query<PageQuery>,
) -> Json<ApiResponse<Page<ClientInfo>>> {
    let page = q.page.max(1);
    let page_size = q.page_size.clamp(1, 200);
    let snap = state.svc.dashboard_snapshot().await;
    let total = snap.clients.len();
    let start = (page - 1).saturating_mul(page_size);
    Json(ApiResponse::ok(Page {
        total,
        page,
        page_size,
        items: snap
            .clients
            .into_iter()
            .skip(start)
            .take(page_size)
            .collect(),
    }))
}

async fn get_client(
    State(state): State<Arc<DashState>>,
    Path(session_id): Path<String>,
) -> Result<Json<ApiResponse<ClientInfo>>, StatusCode> {
    let session_id = urlencoding_decode(&session_id);
    let snap = state.svc.dashboard_snapshot().await;
    match snap
        .clients
        .into_iter()
        .find(|c| c.session_id == session_id || c.agent_id == session_id)
    {
        Some(c) => Ok(Json(ApiResponse::ok(c))),
        None => Err(StatusCode::NOT_FOUND),
    }
}
async fn kick_client(
    State(state): State<Arc<DashState>>,
    Path(session_id): Path<String>,
) -> Json<ApiResponse<()>> {
    let session_id = urlencoding_decode(&session_id);
    match state.svc.kick_client(&session_id).await {
        Ok(()) => Json(ApiResponse::ok(())),
        Err(e) => Json(ApiResponse {
            code: 404,
            msg: e.to_string(),
            data: (),
        }),
    }
}
#[derive(Deserialize)]
struct TunnelListQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size", rename = "pageSize")]
    page_size: usize,
    #[serde(default, rename = "sessionId")]
    session_id: String,
    #[serde(default)]
    q: String,
}
async fn list_tunnels(
    State(state): State<Arc<DashState>>,
    Query(q): Query<TunnelListQuery>,
) -> Json<ApiResponse<Page<TunnelInfo>>> {
    let page = q.page.max(1);
    let page_size = q.page_size.clamp(1, 200);
    let snap = state.svc.dashboard_snapshot().await;
    let session_id = q.session_id.trim();
    let needle = q.q.trim().to_ascii_lowercase();
    let filtered: Vec<TunnelInfo> = snap
        .tunnels
        .into_iter()
        .filter(|p| session_id.is_empty() || p.session_id == session_id)
        .filter(|p| needle.is_empty() || p.name.to_ascii_lowercase().contains(&needle))
        .collect();
    let total = filtered.len();
    let start = (page - 1).saturating_mul(page_size);
    Json(ApiResponse::ok(Page {
        total,
        page,
        page_size,
        items: filtered.into_iter().skip(start).take(page_size).collect(),
    }))
}
async fn tunnel_traffic(
    State(state): State<Arc<DashState>>,
    Path(name): Path<String>,
    Query(q): Query<TrafficQuery>,
) -> Result<Json<ApiResponse<TunnelTrafficResp>>, StatusCode> {
    let name = urlencoding_decode(&name);
    match state
        .svc
        .metrics()
        .tunnel_traffic(&name, traffic_window(&q))
    {
        Some(hist) => Ok(Json(ApiResponse::ok(traffic_resp(hist)))),
        None => Err(StatusCode::NOT_FOUND),
    }
}
fn urlencoding_decode(raw: &str) -> String {
    percent_decode(raw).unwrap_or_else(|| raw.to_string())
}
fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let h = from_hex(bytes[i + 1])?;
                let l = from_hex(bytes[i + 2])?;
                out.push((h << 4) | l);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}
fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
fn is_safe_asset_path(path: &str) -> bool {
    !path.is_empty() && !path.contains("..")
}
fn content_type(path: &str) -> &'static str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else if path.ends_with(".map") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

fn bytes_response(content_type: &'static str, body: Vec<u8>) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body).into_response()
}

// ================= policy / token management =================

#[derive(Serialize, Clone)]
struct PolicyTunnelDto {
    name: String,
    port: u16,
    protocol: String,
    enabled: bool,
    window: Vec<String>,
}

#[derive(Serialize, Clone)]
struct PolicyItemDto {
    name: String,
    enabled: bool,
    window: Vec<String>,
    protocols: Vec<String>,
    tunnels: Vec<PolicyTunnelDto>,
    /// true = managed from this dashboard (writable)
    managed: bool,
    /// first chars of the plaintext token, for recognition only
    token_preview: String,
}

fn tunnel_dto(t: &TunnelRule) -> PolicyTunnelDto {
    PolicyTunnelDto {
        name: t.name.clone(),
        port: t.port,
        protocol: t.protocol.clone(),
        enabled: t.enabled,
        window: t.window.clone(),
    }
}

fn item_dto(c: &ClientAuth, managed: bool) -> PolicyItemDto {
    let tok = c.token.trim();
    let preview = if tok.len() > 8 {
        format!("{}…", &tok[..8])
    } else if !tok.is_empty() {
        tok.to_string()
    } else {
        "(sha256)".to_string()
    };
    PolicyItemDto {
        name: c.name.clone(),
        enabled: c.enabled,
        window: c.window.clone(),
        protocols: c.protocols.clone(),
        tunnels: c.tunnels.iter().map(tunnel_dto).collect(),
        managed,
        token_preview: preview,
    }
}

fn merged_static_and_managed(svc: &crate::service::Service) -> Vec<ClientAuth> {
    let mut v = svc.cfg().clients.clone();
    if let Some(st) = &svc.store {
        let s = st.lock().unwrap();
        v.extend(s.entries().iter().cloned());
    }
    v
}

async fn admin_page() -> Response {
    match AdminAssets::get("clients.html") {
        Some(f) => bytes_response("text/html; charset=utf-8", f.data.into_owned()),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn list_policies(State(state): State<Arc<DashState>>) -> Response {
    let svc = &state.svc;
    let mut items: Vec<PolicyItemDto> = svc
        .cfg()
        .clients
        .iter()
        .map(|c| item_dto(c, false))
        .collect();
    if let Some(st) = &svc.store {
        let s = st.lock().unwrap();
        items.extend(s.entries().iter().map(|c| item_dto(c, true)));
    }
    let managed_enabled = svc.store.is_some();
    Json(ApiResponse::ok(serde_json::json!({
        "items": items,
        "managedEnabled": managed_enabled,
    })))
    .into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PolicyBody {
    name: String,
    enabled: bool,
    window: Vec<String>,
    protocols: Vec<String>,
    token: Option<String>,
    tunnels: Vec<PolicyTunnelBody>,
}

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
struct PolicyTunnelBody {
    name: String,
    port: u16,
    protocol: String,
    enabled: bool,
    window: Vec<String>,
}

fn body_to_client_auth(b: &PolicyBody, token: String) -> ClientAuth {
    ClientAuth {
        name: b.name.trim().to_string(),
        token,
        token_sha256: String::new(),
        enabled: b.enabled,
        window: if b.window.is_empty() {
            vec!["always".into()]
        } else {
            b.window.clone()
        },
        protocols: b.protocols.clone(),
        tunnels: b
            .tunnels
            .iter()
            .map(|t| TunnelRule {
                name: t.name.trim().to_string(),
                port: t.port,
                protocol: if t.protocol.trim().is_empty() {
                    "tcp".into()
                } else {
                    t.protocol.trim().to_ascii_lowercase()
                },
                enabled: t.enabled,
                window: if t.window.is_empty() {
                    vec!["always".into()]
                } else {
                    t.window.clone()
                },
            })
            .collect(),
    }
}

fn err_json(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "code": status.as_u16() as i32, "msg": msg })),
    )
        .into_response()
}

fn store_guard(svc: &crate::service::Service) -> Result<(), Response> {
    if svc.store.is_none() {
        Err(err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "[policy].store not configured on this server — set it to a writable path (e.g. /data/clients.json) and mount the directory read-write",
        ))
    } else {
        Ok(())
    }
}

async fn create_policy(
    State(state): State<Arc<DashState>>,
    Json(body): Json<PolicyBody>,
) -> Response {
    let svc = &state.svc;
    if let Err(r) = store_guard(svc) {
        return r;
    }
    let name = body.name.trim().to_string();
    if svc.cfg().clients.iter().any(|c| c.name == name) {
        return err_json(
            StatusCode::CONFLICT,
            "name already exists in static server.toml clients",
        );
    }
    let token = match &body.token {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => crate::service::generate_token(),
    };
    let client = body_to_client_auth(&body, token.clone());
    let others = merged_static_and_managed(svc);
    if let Err(e) = crate::service::validate_entry(&client, &others) {
        return err_json(StatusCode::BAD_REQUEST, &format!("{e}"));
    }
    let result = {
        if let Some(st) = &svc.store {
            let mut s = st.lock().unwrap();
            s.upsert(client.clone())
        } else {
            unreachable!()
        }
    };
    match result {
        Ok(()) => {
            if let Err(e) = svc.rebuild_identity() {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("rebuild identity failed: {e}"),
                );
            }
            tracing::info!(client = %name, "policy created from dashboard");
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "code": 201, "msg": "success",
                    "token": token,
                    "item": item_dto(&client, true),
                })),
            )
                .into_response()
        }
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("persist failed: {e}"),
        ),
    }
}

async fn update_policy(
    State(state): State<Arc<DashState>>,
    Path(name): Path<String>,
    Json(body): Json<PolicyBody>,
) -> Response {
    let svc = &state.svc;
    if let Err(r) = store_guard(svc) {
        return r;
    }
    if svc.cfg().clients.iter().any(|c| c.name == name) {
        return err_json(
            StatusCode::FORBIDDEN,
            "static server.toml clients are read-only; edit the config on the server",
        );
    }
    // keep existing token; body.name (if any) must match the path
    let existing = {
        match &svc.store {
            Some(st) => match st.lock().unwrap().get(&name) {
                Some(c) => c.clone(),
                None => return err_json(StatusCode::NOT_FOUND, "unknown client"),
            },
            None => return err_json(StatusCode::SERVICE_UNAVAILABLE, "store disabled"),
        }
    };
    let token = existing.token.clone();
    let mut body = body;
    body.name = name.clone();
    let client = body_to_client_auth(&body, token);
    let others: Vec<ClientAuth> = merged_static_and_managed(svc)
        .into_iter()
        .filter(|c| c.name != name)
        .collect();
    if let Err(e) = crate::service::validate_entry(&client, &others) {
        return err_json(StatusCode::BAD_REQUEST, &format!("{e}"));
    }
    let result = {
        if let Some(st) = &svc.store {
            let mut s = st.lock().unwrap();
            s.upsert(client.clone())
        } else {
            unreachable!()
        }
    };
    match result {
        Ok(()) => {
            if let Err(e) = svc.rebuild_identity() {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("rebuild identity failed: {e}"),
                );
            }
            let disabled_now = !client.enabled;
            let reason = if disabled_now {
                "client disabled by policy"
            } else {
                "policy updated, please reconnect"
            };
            let kicked = svc.kick_by_client(&name, reason).await;
            tracing::info!(client = %name, kicked, "policy updated from dashboard");
            Json(ApiResponse::ok(serde_json::json!({
                "item": item_dto(&client, true),
                "kicked": kicked,
            })))
            .into_response()
        }
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("persist failed: {e}"),
        ),
    }
}

async fn rotate_token(State(state): State<Arc<DashState>>, Path(name): Path<String>) -> Response {
    let svc = &state.svc;
    if let Err(r) = store_guard(svc) {
        return r;
    }
    if svc.cfg().clients.iter().any(|c| c.name == name) {
        return err_json(
            StatusCode::FORBIDDEN,
            "static server.toml clients are read-only",
        );
    }
    let mut client = {
        match &svc.store {
            Some(st) => match st.lock().unwrap().get(&name) {
                Some(c) => c.clone(),
                None => return err_json(StatusCode::NOT_FOUND, "unknown client"),
            },
            None => return err_json(StatusCode::SERVICE_UNAVAILABLE, "store disabled"),
        }
    };
    let token = crate::service::generate_token();
    client.token = token.clone();
    client.token_sha256 = String::new();
    let result = {
        if let Some(st) = &svc.store {
            let mut s = st.lock().unwrap();
            s.upsert(client.clone())
        } else {
            unreachable!()
        }
    };
    match result {
        Ok(()) => {
            if let Err(e) = svc.rebuild_identity() {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("rebuild identity failed: {e}"),
                );
            }
            let kicked = svc
                .kick_by_client(&name, "token rotated by administrator")
                .await;
            tracing::warn!(client = %name, kicked, "token rotated from dashboard");
            Json(serde_json::json!({
                "code": 200, "msg": "success", "token": token,
            }))
            .into_response()
        }
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("persist failed: {e}"),
        ),
    }
}

async fn delete_policy(State(state): State<Arc<DashState>>, Path(name): Path<String>) -> Response {
    let svc = &state.svc;
    if let Err(r) = store_guard(svc) {
        return r;
    }
    if svc.cfg().clients.iter().any(|c| c.name == name) {
        return err_json(
            StatusCode::FORBIDDEN,
            "static server.toml clients are read-only",
        );
    }
    let removed = {
        match &svc.store {
            Some(st) => st.lock().unwrap().remove(&name),
            None => return err_json(StatusCode::SERVICE_UNAVAILABLE, "store disabled"),
        }
    };
    match removed {
        Ok(true) => {
            if let Err(e) = svc.rebuild_identity() {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("rebuild identity failed: {e}"),
                );
            }
            let kicked = svc
                .kick_by_client(&name, "client removed by administrator")
                .await;
            tracing::warn!(client = %name, kicked, "client removed from dashboard; its next login will be rejected");
            Json(ApiResponse::ok(serde_json::json!({ "removed": name }))).into_response()
        }
        Ok(false) => err_json(StatusCode::NOT_FOUND, "unknown client"),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("persist failed: {e}"),
        ),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ClientConfigQuery {
    server: Option<String>,
    #[serde(rename = "serverName")]
    server_name: Option<String>,
    tls: Option<bool>,
}

async fn policy_client_config(
    State(state): State<Arc<DashState>>,
    Path(name): Path<String>,
    Query(q): Query<ClientConfigQuery>,
) -> Response {
    let svc = &state.svc;
    let client = svc
        .cfg()
        .clients
        .iter()
        .find(|c| c.name == name)
        .cloned()
        .or_else(|| {
            svc.store
                .as_ref()
                .and_then(|st| st.lock().unwrap().get(&name).cloned())
        });
    let Some(client) = client else {
        return err_json(StatusCode::NOT_FOUND, "unknown client");
    };
    if client.token.trim().is_empty() {
        return err_json(
            StatusCode::CONFLICT,
            "this entry stores only a sha256 digest; config generation needs the plaintext token",
        );
    }
    let server = q
        .server
        .unwrap_or_else(|| "YOUR_SERVER_HOST:9527".to_string());
    let tls = q.tls.unwrap_or(svc.cfg().transport.tls.force);
    let server_name = q.server_name.unwrap_or_else(|| {
        server
            .rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| server.clone())
    });
    let body = crate::service::render_client_config(&client, &server, &server_name, tls);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
        .into_response()
}
