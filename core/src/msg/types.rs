use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

pub const TYPE_LOGIN: u8 = b'A';
pub const TYPE_LOGIN_RESP: u8 = b'a';
pub const TYPE_NEW_TUNNEL: u8 = b'T';
pub const TYPE_NEW_TUNNEL_RESP: u8 = b't';
pub const TYPE_CLOSE_TUNNEL: u8 = b'X';
pub const TYPE_NEW_DATA_CONN: u8 = b'W';
pub const TYPE_REQ_DATA_CONN: u8 = b'Q';
pub const TYPE_START_DATA_CONN: u8 = b'S';
pub const TYPE_PING: u8 = b'G';
pub const TYPE_PONG: u8 = b'g';
pub const TYPE_UDP_PACKET: u8 = b'D';
pub const TYPE_KICK_OUT: u8 = b'E';
pub const TYPE_POLICY_REQ: u8 = b'P';
pub const TYPE_POLICY: u8 = b'p';

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Login {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub auth_digest: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub pool_count: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResp {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub error: String,
    /// Server capability flags (e.g. "policy"). Absent on upstream servers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Authorization policy for this client, delivered inline at login.
    /// Absent (None) on upstream servers = unrestricted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    /// Client self-upgrade advertisement (version + artifact for this target).
    /// Absent = the server does not ask this client to upgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateInfo>,
}

/// Where a client can fetch a newer build of itself.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateInfo {
    /// Target version, compared against the client's own version.
    #[serde(default)]
    pub version: String,
    /// Direct download URL (https) for the client's os/arch target.
    #[serde(default)]
    pub url: String,
    /// Hex SHA-256 of the downloaded artifact (tarball or bare binary).
    #[serde(default)]
    pub sha256: String,
    /// Upgrade even when `[update].auto` is false (operator override).
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewTunnel {
    pub tunnel_name: String,
    pub protocol: String,

    #[serde(default)]
    pub remote_port: i32,

    #[serde(default)]
    pub local_ip: String,
    #[serde(default)]
    pub local_port: i32,

    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub locations: Vec<String>,
    #[serde(default)]
    pub basic_auth_user: String,
    #[serde(default)]
    pub basic_auth_password: String,
    #[serde(default)]
    pub host_header_rewrite: String,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub response_headers: std::collections::HashMap<String, String>,

    #[serde(default)]
    pub bandwidth: f64,

    #[serde(default)]
    pub bandwidth_limit_side: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewTunnelResp {
    pub tunnel_name: String,
    #[serde(default)]
    pub remote_addr: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloseTunnel {
    pub tunnel_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReqDataConn {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewDataConn {
    pub session_id: String,
    #[serde(default)]
    pub auth_digest: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartDataConn {
    pub tunnel_name: String,
    #[serde(default)]
    pub src_addr: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_addr: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Ping {
    #[serde(default)]
    pub auth_digest: String,
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Pong {
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KickOut {
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyReq {}

/// Server-side authorization policy delivered to a client over the
/// authenticated control stream. Contains permissions only — never local
/// service targets.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Policy {
    /// true for legacy `[auth] token` logins: no restrictions.
    #[serde(default)]
    pub unrestricted: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub window: Vec<String>,
    #[serde(default)]
    pub tunnels: Vec<PolicyTunnel>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyTunnel {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub window: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct UdpSocketAddr {
    pub ip: String,
    pub port: u16,
}

impl UdpSocketAddr {
    pub fn from_std(addr: SocketAddr) -> Self {
        Self {
            ip: addr.ip().to_string(),
            port: addr.port(),
        }
    }

    pub fn to_std(&self) -> Option<SocketAddr> {
        let ip: IpAddr = self.ip.parse().ok()?;
        Some(SocketAddr::new(ip, self.port))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpPacket {
    #[serde(default, with = "b64_bytes", skip_serializing_if = "Vec::is_empty")]
    pub content: Vec<u8>,
    #[serde(rename = "local", default, skip_serializing_if = "Option::is_none")]
    pub local_addr: Option<UdpSocketAddr>,
    #[serde(rename = "remote", default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<UdpSocketAddr>,
}

impl UdpPacket {
    pub fn new(content: Vec<u8>, remote: Option<SocketAddr>) -> Self {
        Self {
            content,
            local_addr: None,
            remote_addr: remote.map(UdpSocketAddr::from_std),
        }
    }
}

mod b64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(data))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.is_empty() {
            return Ok(Vec::new());
        }
        STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone)]
pub enum Message {
    Login(Login),
    LoginResp(LoginResp),
    NewTunnel(NewTunnel),
    NewTunnelResp(NewTunnelResp),
    CloseTunnel(CloseTunnel),
    ReqDataConn(ReqDataConn),
    NewDataConn(NewDataConn),
    StartDataConn(StartDataConn),
    Ping(Ping),
    Pong(Pong),
    UdpPacket(UdpPacket),
    KickOut(KickOut),
    PolicyReq(PolicyReq),
    Policy(Policy),
}

impl Message {
    pub fn type_byte(&self) -> u8 {
        match self {
            Self::Login(_) => TYPE_LOGIN,
            Self::LoginResp(_) => TYPE_LOGIN_RESP,
            Self::NewTunnel(_) => TYPE_NEW_TUNNEL,
            Self::NewTunnelResp(_) => TYPE_NEW_TUNNEL_RESP,
            Self::CloseTunnel(_) => TYPE_CLOSE_TUNNEL,
            Self::ReqDataConn(_) => TYPE_REQ_DATA_CONN,
            Self::NewDataConn(_) => TYPE_NEW_DATA_CONN,
            Self::StartDataConn(_) => TYPE_START_DATA_CONN,
            Self::Ping(_) => TYPE_PING,
            Self::Pong(_) => TYPE_PONG,
            Self::UdpPacket(_) => TYPE_UDP_PACKET,
            Self::KickOut(_) => TYPE_KICK_OUT,
            Self::PolicyReq(_) => TYPE_POLICY_REQ,
            Self::Policy(_) => TYPE_POLICY,
        }
    }
}
