//! Per-client authorization policy: enabled flag, open windows, allowed
//! protocols and a fixed name→port tunnel table. Default is deny: a client
//! entry without `enabled = true` and a non-empty window cannot register any
//! tunnel.

use crate::config::ClientAuth;
use crate::window::WindowSet;
use anyhow::Result;
use chrono::{DateTime, Local};

#[derive(Debug, Clone)]
pub struct ClientPolicy {
    /// Legacy `[auth] token` clients keep the upstream behavior: no
    /// restrictions at all.
    pub unrestricted: bool,
    pub enabled: bool,
    pub window: WindowSet,
    /// Empty = no protocol restriction.
    pub protocols: Vec<String>,
    pub tunnels: Vec<TunnelPolicy>,
}

#[derive(Debug, Clone)]
pub struct TunnelPolicy {
    pub name: String,
    pub port: u16,
    pub protocol: String,
    pub enabled: bool,
    pub window: WindowSet,
}

impl ClientPolicy {
    pub fn unrestricted() -> Self {
        ClientPolicy {
            unrestricted: true,
            enabled: true,
            window: WindowSet::from_list(&["always".into()]).expect("valid"),
            protocols: Vec::new(),
            tunnels: Vec::new(),
        }
    }

    pub fn from_config(c: &ClientAuth) -> Result<Self> {
        let window = WindowSet::from_list(&c.window)?;
        let mut tunnels = Vec::with_capacity(c.tunnels.len());
        for t in &c.tunnels {
            tunnels.push(TunnelPolicy {
                name: t.name.clone(),
                port: t.port,
                protocol: t.protocol.clone(),
                enabled: t.enabled,
                window: WindowSet::from_list(&t.window)?,
            });
        }
        Ok(ClientPolicy {
            unrestricted: false,
            enabled: c.enabled,
            window,
            protocols: c.protocols.clone(),
            tunnels,
        })
    }

    /// Is the client allowed to keep tunnels open right now (ignores the
    /// tunnel table itself)?
    pub fn client_open_at(&self, now: &DateTime<Local>) -> bool {
        if self.unrestricted {
            return true;
        }
        self.enabled && self.window.contains(now)
    }

    /// May the named tunnel stay open right now? (No port/protocol check —
    /// those were validated at registration time.)
    pub fn allows_tunnel_at(&self, name: &str, now: &DateTime<Local>) -> Result<(), String> {
        if self.unrestricted {
            return Ok(());
        }
        if !self.enabled {
            return Err("client disabled by policy".into());
        }
        if !self.window.contains(now) {
            return Err("outside client open window".into());
        }
        match self.tunnels.iter().find(|t| t.name == name) {
            None => Err(format!("tunnel `{name}` is not allowed for this client")),
            Some(t) => {
                if !t.enabled {
                    return Err(format!("tunnel `{name}` is disabled by policy"));
                }
                if !t.window.contains(now) {
                    return Err(format!("tunnel `{name}` is outside its open window"));
                }
                Ok(())
            }
        }
    }

    /// Full registration-time check (name, port, protocol, windows).
    pub fn check_registration(
        &self,
        name: &str,
        protocol: &str,
        port: u16,
        now: &DateTime<Local>,
    ) -> Result<(), String> {
        if self.unrestricted {
            return Ok(());
        }
        self.allows_tunnel_at(name, now)?;
        if !self.protocols.is_empty() && !self.protocols.iter().any(|p| p == protocol) {
            return Err(format!(
                "protocol `{protocol}` is not allowed for this client"
            ));
        }
        if let Some(t) = self.tunnels.iter().find(|t| t.name == name) {
            if t.port != 0 && t.port != port {
                return Err(format!("tunnel `{name}` must use remotePort {}", t.port));
            }
            if !t.protocol.is_empty() && !t.protocol.eq_ignore_ascii_case(protocol) {
                return Err(format!(
                    "tunnel `{name}` must use protocol `{}`",
                    t.protocol
                ));
            }
        }
        Ok(())
    }

    pub fn find_tunnel(&self, name: &str) -> Option<&TunnelPolicy> {
        self.tunnels.iter().find(|t| t.name == name)
    }

    /// Wire form delivered to the client at login. Permissions only — never
    /// local service targets.
    pub fn to_message(&self) -> crate::msg::Policy {
        crate::msg::Policy {
            unrestricted: self.unrestricted,
            enabled: self.enabled,
            window: self.window.specs().to_vec(),
            tunnels: self
                .tunnels
                .iter()
                .map(|t| crate::msg::PolicyTunnel {
                    name: t.name.clone(),
                    port: t.port as i32,
                    protocol: t.protocol.clone(),
                    enabled: t.enabled,
                    window: t.window.specs().to_vec(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientAuth, TunnelRule};
    use chrono::TimeZone;

    fn now(day: &str, h: u32, m: u32) -> DateTime<Local> {
        let idx = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            .iter()
            .position(|d| *d == day)
            .unwrap() as i64;
        let date =
            chrono::NaiveDate::from_ymd_opt(2026, 12, 7).unwrap() + chrono::Duration::days(idx);
        let time = chrono::NaiveTime::from_hms_opt(h, m, 0).unwrap();
        Local
            .from_local_datetime(&date.and_time(time))
            .single()
            .unwrap()
    }

    fn cfg() -> ClientAuth {
        ClientAuth {
            name: "test".into(),
            token: "t".into(),
            token_sha256: String::new(),
            enabled: true,
            window: vec!["always".into()],
            protocols: vec!["tcp".into()],
            tunnels: vec![TunnelRule {
                name: "ssh".into(),
                port: 19022,
                protocol: "tcp".into(),
                enabled: true,
                window: vec!["Mon-Fri 08:00-20:00".into()],
            }],
        }
    }

    #[test]
    fn default_is_deny() {
        let c = ClientAuth {
            name: "x".into(),
            token: "t".into(),
            token_sha256: String::new(),
            ..Default::default()
        };
        let p = ClientPolicy::from_config(&c).unwrap();
        assert!(!p.client_open_at(&now("Mon", 10, 0)));
        assert!(p
            .check_registration("ssh", "tcp", 19022, &now("Mon", 10, 0))
            .is_err());
    }

    #[test]
    fn allows_within_window() {
        let p = ClientPolicy::from_config(&cfg()).unwrap();
        assert!(p
            .check_registration("ssh", "tcp", 19022, &now("Wed", 10, 0))
            .is_ok());
    }

    #[test]
    fn rejects_wrong_port_protocol_day() {
        let p = ClientPolicy::from_config(&cfg()).unwrap();
        // wrong port
        assert!(p
            .check_registration("ssh", "tcp", 19023, &now("Wed", 10, 0))
            .is_err());
        // wrong protocol
        assert!(p
            .check_registration("ssh", "udp", 19022, &now("Wed", 10, 0))
            .is_err());
        // outside tunnel window (Saturday)
        assert!(p
            .check_registration("ssh", "tcp", 19022, &now("Sat", 10, 0))
            .is_err());
    }

    #[test]
    fn unknown_tunnel_rejected() {
        let p = ClientPolicy::from_config(&cfg()).unwrap();
        assert!(p
            .check_registration("other", "tcp", 19022, &now("Wed", 10, 0))
            .is_err());
    }
}
