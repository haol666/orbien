mod agent_registry;
mod ingress;
mod policy_store;
mod session_registry;
mod session_table;

pub(crate) use policy_store::{generate_token, render_client_config, validate_entry, PolicyStore};

use crate::metrics::MemMetrics;
use crate::tunnel::{
    run_http_gw_listener, run_https_gw_listener, HttpGw, HttpsGw, PortTable, TunnelRegistry,
};
use agent_registry::AgentRegistry;
use anyhow::{anyhow, Context, Result};
use chrono::Local;
use orbien_core::auth::AuthTable;
use orbien_core::config::ServerConfig;
use orbien_core::policy::ClientPolicy;
use orbien_core::transport;
use session_table::SessionMap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinSet;

pub struct Service {
    cfg: ServerConfig,
    pub(crate) controls: Arc<Mutex<SessionMap>>,
    pub(crate) agents: Arc<AgentRegistry>,
    /// Auth table, rebuilt whenever the managed policy store changes.
    pub(crate) auth: std::sync::RwLock<AuthTable>,
    /// Replay cache for legacy (v3.10.0) HMAC login digests.
    pub(crate) replay: orbien_core::auth::ReplayCache,
    /// Client policies (static + managed), rebuilt with `auth`.
    pub(crate) policies: std::sync::RwLock<HashMap<String, Arc<ClientPolicy>>>,
    /// Dashboard-managed [[clients]] store, when [policy].store is configured.
    pub(crate) store: Option<std::sync::Mutex<PolicyStore>>,
    /// Client upgrade manifest, when `[update]` is enabled and loaded.
    pub(crate) update: Option<Arc<crate::update::Manifest>>,
    http_gw: Option<Arc<HttpGw>>,
    https_gw: Option<Arc<HttpsGw>>,
    tls_config: Arc<rustls::ServerConfig>,
    pub(crate) metrics: Arc<MemMetrics>,
    tunnel_registry: Arc<TunnelRegistry>,
    tcp_ports: Arc<PortTable>,
    udp_ports: Arc<PortTable>,
    next_generation: AtomicU64,
}

impl Service {
    pub fn new(cfg: ServerConfig) -> Result<Self> {
        let store = if cfg.policy.store.trim().is_empty() {
            None
        } else {
            match PolicyStore::open(&cfg.policy.store).map(std::sync::Mutex::new) {
                Ok(st) => {
                    tracing::info!(
                        path = %cfg.policy.store,
                        managed = st.lock().unwrap().entries().len(),
                        "managed client policy store loaded"
                    );
                    Some(st)
                }
                Err(e) => {
                    tracing::error!(error = %e, "failed to open policy store; dashboard management disabled");
                    None
                }
            }
        };
        let merged: Vec<orbien_core::config::ClientAuth> = {
            let mut v = cfg.clients.clone();
            if let Some(st) = &store {
                v.extend(st.lock().unwrap().entries().iter().cloned());
            }
            v
        };
        let (auth, policies) = build_identity(&cfg, &merged)?;
        if auth.is_empty() {
            tracing::error!(
                "no token configured (auth.token empty and no [[clients]]): all client logins will be rejected"
            );
        } else if !cfg.auth.token.is_empty() {
            tracing::warn!(
                "legacy [auth] token is set: it authenticates as ANY client name; prefer [[clients]] entries"
            );
        }
        let update = if cfg.update.enabled {
            match crate::update::load_optional(&cfg.update.manifest) {
                Ok(Some(m)) => {
                    tracing::info!(
                        version = %m.version,
                        assets = m.assets.len(),
                        "client update manifest loaded"
                    );
                    Some(Arc::new(m))
                }
                Ok(None) => {
                    tracing::warn!("[update].enabled=true but update.manifest is empty");
                    None
                }
                Err(e) => {
                    tracing::error!(error = %e, "failed to load update manifest; clients will not be upgraded");
                    None
                }
            }
        } else {
            None
        };
        let http_gw = if cfg.http_gw_enabled() {
            Some(Arc::new(HttpGw::new(cfg.http_gw_port)))
        } else {
            None
        };
        let https_gw = if cfg.https_gw_enabled() {
            Some(Arc::new(HttpsGw::new(cfg.https_gw_port)))
        } else {
            None
        };
        let tls = &cfg.transport.tls;
        let tls_config =
            transport::new_server_tls_config(&tls.cert_file, &tls.key_file, &tls.trusted_ca_file)?;
        if tls.force {
            tracing::info!("transport.tls.force=true, rejecting non-TLS control connections");
        }
        Ok(Self {
            cfg,
            controls: Arc::new(Mutex::new(HashMap::new())),
            agents: Arc::new(AgentRegistry::new()),
            auth: std::sync::RwLock::new(auth),
            replay: orbien_core::auth::ReplayCache::new(),
            policies: std::sync::RwLock::new(policies),
            store,
            update,
            http_gw,
            https_gw,
            tls_config,
            metrics: MemMetrics::new(),
            tunnel_registry: Arc::new(TunnelRegistry::new()),
            tcp_ports: Arc::new(PortTable::new()),
            udp_ports: Arc::new(PortTable::new()),
            next_generation: AtomicU64::new(1),
        })
    }

    pub async fn run(self) -> Result<()> {
        let this = Arc::new(self);

        let tcp_addr = this.cfg.listen.clone();
        let tcp_listener = TcpListener::bind(&tcp_addr).await?;
        tracing::info!(
            %tcp_addr,
            ws_path = %this.cfg.transport.ws_path,
            tcp_mux = this.cfg.transport.tcp_mux,
            "tcp or websocket control or data listener ready"
        );

        let gw_shutdown = Arc::new(Notify::new());
        let mut set = JoinSet::new();
        let listen_host = this
            .cfg
            .listen_host()
            .map_err(|e| anyhow!("invalid listen: {e}"))?;
        if let Some(ref gw) = this.http_gw {
            let bind = this.cfg.proxy_addr.clone();
            let port = this.cfg.http_gw_port;
            let gw = Arc::clone(gw);
            let shutdown = Arc::clone(&gw_shutdown);
            let keepalive = this.cfg.transport.tcp_keepalive();
            // HTTP
            set.spawn(
                async move { run_http_gw_listener(bind, port, gw, keepalive, shutdown).await },
            );
        }

        if let Some(ref gw) = this.https_gw {
            let bind = this.cfg.proxy_addr.clone();
            let port = this.cfg.https_gw_port;
            let gw = Arc::clone(gw);
            let shutdown = Arc::clone(&gw_shutdown);
            let keepalive = this.cfg.transport.tcp_keepalive();
            // HTTPS
            set.spawn(
                async move { run_https_gw_listener(bind, port, gw, keepalive, shutdown).await },
            );
        }

        if this.cfg.quic_enabled() {
            let quic_addr: SocketAddr = format!("{}:{}", listen_host, this.cfg.quic_port)
                .parse()
                .map_err(|e| anyhow!("invalid quic bind addr: {e}"))?;
            let endpoint = transport::build_server_endpoint(
                quic_addr,
                this.cfg.transport.quic.keepalive(),
                this.cfg.transport.quic.idle_timeout(),
                this.cfg.transport.quic.max_incoming_streams,
                &this.cfg.transport.tls.cert_file,
                &this.cfg.transport.tls.key_file,
                &this.cfg.transport.tls.trusted_ca_file,
            )?;
            tracing::info!(%quic_addr, "quic control or data listener ready");
            let svc = Arc::clone(&this);
            // QUIC
            set.spawn(async move { svc.run_quic(endpoint).await });
        }

        if this.cfg.kcp_enabled() {
            let kcp_addr: SocketAddr = format!("{}:{}", listen_host, this.cfg.kcp_port)
                .parse()
                .map_err(|e| anyhow!("invalid kcp bind addr: {e}"))?;
            let listener = transport::bind_kcp_listener(kcp_addr).await?;
            tracing::info!(
                %kcp_addr,
                tcp_mux = this.cfg.transport.tcp_mux,
                "kcp control or data listener ready"
            );
            let svc = Arc::clone(&this);
            // KCP
            set.spawn(async move { svc.run_kcp(listener).await });
        }

        if this.cfg.dashboard.enabled() {
            let web_cfg = this.cfg.dashboard.clone();
            let svc = Arc::clone(&this);
            // Dashboard
            set.spawn(async move { crate::dashboard::run(svc, web_cfg).await });
        }

        let svc = Arc::clone(&this);
        // Policy window sweep
        set.spawn(async move {
            policy_sweep(svc).await;
            Ok::<(), anyhow::Error>(())
        });

        let svc = Arc::clone(&this);
        // TCP
        set.spawn(async move { svc.run_tcp(tcp_listener).await });

        let first = set
            .join_next()
            .await
            .ok_or_else(|| anyhow!("no listener tasks"))?;
        gw_shutdown.notify_waiters();
        set.abort_all();
        while set.join_next().await.is_some() {}

        match first {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(e) if e.is_cancelled() => Ok(()),
            Err(e) => Err(anyhow!("listener task join: {e}")),
        }
    }

    /// Rebuild auth table + policy map from static config plus the managed
    /// store. Called after every dashboard-driven mutation; affects the next
    /// login of each client (existing control sessions keep their policy).
    pub(crate) fn rebuild_identity(&self) -> Result<()> {
        let merged: Vec<orbien_core::config::ClientAuth> = {
            let mut v = self.cfg.clients.clone();
            if let Some(st) = &self.store {
                let s = st.lock().unwrap();
                v.extend(s.entries().iter().cloned());
            }
            v
        };
        let (auth, policies) = build_identity(&self.cfg, &merged)?;
        *self.auth.write().unwrap() = auth;
        *self.policies.write().unwrap() = policies;
        Ok(())
    }

    pub fn cfg(&self) -> &ServerConfig {
        &self.cfg
    }

    pub fn metrics(&self) -> &Arc<MemMetrics> {
        &self.metrics
    }

    /// Kick every online session belonging to `client_name` (policy changed
    /// from the dashboard). The client reconnects within seconds and picks
    /// up the new policy/token — or gets rejected if the token is gone.
    pub async fn kick_by_client(&self, client_name: &str, reason: &str) -> usize {
        let mut hit = 0;
        let targets: Vec<Arc<crate::control::Control>> = {
            let map = self.controls.lock().await;
            map.values()
                .filter(|e| e.control.client_name == client_name)
                .map(|e| Arc::clone(&e.control))
                .collect()
        };
        for control in targets {
            tracing::warn!(client = %client_name, session_id = %control.session_id, %reason, "kicking client sessions after policy change");
            control.kick(reason).await;
            hit += 1;
        }
        hit
    }

    pub async fn kick_client(&self, session_id: &str) -> Result<()> {
        let (gate, control) = {
            let map = self.controls.lock().await;
            match map.get(session_id) {
                Some(entry) => (Arc::clone(&entry.gate), Arc::clone(&entry.control)),
                None => return Err(anyhow!("client not online: {session_id}")),
            }
        };

        let guard = gate.lock_owned().await;
        {
            let map = self.controls.lock().await;
            let still = map
                .get(session_id)
                .map(|e| Arc::ptr_eq(&e.control, &control))
                .unwrap_or(false);
            if !still {
                return Err(anyhow!("client not online: {session_id}"));
            }
        }

        let tunnel_count = control.tunnel_count().await;
        let generation = control.generation;
        control.kick("kicked from dashboard").await;

        {
            let mut map = self.controls.lock().await;
            if map
                .get(session_id)
                .map(|cur| Arc::ptr_eq(&cur.control, &control))
                .unwrap_or(false)
            {
                map.remove(session_id);
            }
        }
        drop(guard);

        self.agents.release(session_id, generation, tunnel_count);
        Ok(())
    }
}

/// Periodic enforcement of policy windows: closes tunnels whose client-level
/// or tunnel-level open window has ended. The client-side scheduler is
/// best-effort; this sweep is the authority.
fn build_identity(
    cfg: &ServerConfig,
    clients: &[orbien_core::config::ClientAuth],
) -> Result<(AuthTable, HashMap<String, Arc<ClientPolicy>>)> {
    let client_entries: Vec<(String, String, String)> = clients
        .iter()
        .map(|c| (c.name.clone(), c.token.clone(), c.token_sha256.clone()))
        .collect();
    let mut policies = HashMap::new();
    for c in clients {
        let policy = ClientPolicy::from_config(c)
            .with_context(|| format!("client '{}': invalid policy", c.name))?;
        policies.insert(c.name.trim().to_string(), Arc::new(policy));
    }
    Ok((
        AuthTable::build(&cfg.auth.token, &client_entries)?,
        policies,
    ))
}

async fn policy_sweep(svc: Arc<Service>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
    loop {
        tick.tick().await;
        let now = Local::now();
        let controls: Vec<Arc<crate::control::Control>> = {
            let map = svc.controls.lock().await;
            map.values().map(|e| Arc::clone(&e.control)).collect()
        };
        for control in controls {
            control.enforce_windows(&now).await;
        }
    }
}
