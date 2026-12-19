//! Dashboard-managed client credentials & policies.
//!
//! `server.toml` keeps read-only/static configuration, while this store holds
//! the `[[clients]]` entries created from the WebUI in a small JSON file
//! (`[policy] store`, must live on a writable mount). Every mutation
//! re-validates the merged (static + managed) client table and rebuilds the
//! in-memory `AuthTable`/policy map, so changes apply to new logins
//! immediately — no restart required.

use anyhow::{bail, Context, Result};
use orbien_core::config::{ClientAuth, TunnelRule};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

/// A managed-clients store backed by a JSON file.
pub struct PolicyStore {
    path: PathBuf,
    entries: Vec<ClientAuth>,
}

fn valid_client_name(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Validate one client entry and make sure it does not collide with the rest
/// of the merged table (names must be unique, tunnel ports must not conflict
/// between clients). Entries sharing the candidate's name (its own previous
/// version in an upsert flow) are ignored.
pub fn validate_entry(entry: &ClientAuth, all: &[ClientAuth]) -> Result<()> {
    let all: Vec<&ClientAuth> = all
        .iter()
        .filter(|c| c.name.trim() != entry.name.trim())
        .collect();
    let all = all.as_slice();
    let name = entry.name.trim();
    if !valid_client_name(name) {
        bail!("client name must be 1-64 chars of [A-Za-z0-9_-]");
    }
    if entry.token.trim().is_empty() && entry.token_sha256.trim().is_empty() {
        bail!("client '{name}': token is required");
    }
    // Window / protocol / tunnel syntax — reuse the policy parser.
    orbien_core::policy::ClientPolicy::from_config(entry)
        .with_context(|| format!("client '{name}': invalid policy"))?;

    // Cross-client uniqueness of tunnel ports (same protocol).
    let mut occupied: HashSet<(String, u16)> = HashSet::new();
    for other in all {
        for t in &other.tunnels {
            let proto = t.protocol.trim().to_ascii_lowercase();
            if proto.is_empty() {
                continue;
            }
            occupied.insert((proto, t.port));
        }
    }
    for t in &entry.tunnels {
        let proto = t.protocol.trim().to_ascii_lowercase();
        if occupied.contains(&(proto.clone(), t.port)) {
            bail!(
                "client '{name}': tunnel '{}' port {}/{} already used by another client",
                t.name,
                t.port,
                proto
            );
        }
        occupied.insert((proto, t.port));
    }
    Ok(())
}

impl PolicyStore {
    /// Load (or start empty at) the given JSON path.
    pub fn open(path: &str) -> Result<Self> {
        let p = PathBuf::from(path.trim());
        if p.exists() {
            let raw = std::fs::read_to_string(&p)
                .with_context(|| format!("read policy store {}", p.display()))?;
            let entries: Vec<ClientAuth> = serde_json::from_str(&raw)
                .with_context(|| format!("parse policy store {}", p.display()))?;
            Ok(Self { path: p, entries })
        } else {
            // Create parent dirs lazily on first save; just start empty.
            Ok(Self {
                path: p,
                entries: Vec::new(),
            })
        }
    }

    pub fn entries(&self) -> &[ClientAuth] {
        &self.entries
    }

    pub fn get(&self, name: &str) -> Option<&ClientAuth> {
        self.entries.iter().find(|c| c.name == name)
    }

    /// Insert or replace an entry and persist. The caller is responsible for
    /// validating against the merged table first (see `validate_entry`).
    pub fn upsert(&mut self, entry: ClientAuth) -> Result<()> {
        match self.entries.iter().position(|c| c.name == entry.name) {
            Some(i) => self.entries[i] = entry,
            None => self.entries.push(entry),
        }
        self.save()
    }

    pub fn remove(&mut self, name: &str) -> Result<bool> {
        let before = self.entries.len();
        self.entries.retain(|c| c.name != name);
        if self.entries.len() == before {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            if !dir.as_os_str().is_empty() && !dir.exists() {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("create {}", dir.display()))?;
            }
        }
        let tmp = self.path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(&self.entries)?;
        {
            let mut f =
                std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
            f.write_all(json.as_bytes())?;
            f.sync_all().ok();
        }
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("replace {}", self.path.display()))?;
        set_owner_private(&self.path);
        Ok(())
    }
}

#[cfg(unix)]
fn set_owner_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perm = meta.permissions();
        perm.set_mode(0o600);
        let _ = std::fs::set_permissions(path, perm);
    }
}

#[cfg(not(unix))]
fn set_owner_private(_path: &Path) {}

/// Generate a fresh 64-hex-char token (32 random bytes).
pub fn generate_token() -> String {
    use std::io::Read;
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return hex::encode(buf);
        }
    }
    // Fallback: two UUIDv4s (still 122 bits of entropy each).
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Build a complete client `orbien.toml` for a managed client entry.
pub fn render_client_config(
    entry: &ClientAuth,
    server_addr: &str,
    server_name: &str,
    tls: bool,
) -> String {
    let mut out = String::new();
    out.push_str("# orbien client config (generated by server dashboard)\n");
    out.push_str("# token 是该机专用凭据，请勿共享；文件权限保持 600\n\n");
    out.push_str(&format!("server = \"{server_addr}\"\n"));
    out.push_str(&format!("user = \"{}\"\n\n", entry.name));
    out.push_str("[auth]\ntype = \"token\"\n");
    out.push_str(&format!("token = \"{}\"\n\n", entry.token));
    out.push_str("[transport]\nprotocol = \"tcp\"\ntcpMux = true\n\n");
    if tls {
        out.push_str("[transport.tls]\nenable = true\n");
        out.push_str(&format!("serverName = \"{server_name}\"\n\n"));
    }
    if !entry.tunnels.is_empty() {
        for t in &entry.tunnels {
            out.push_str(&format!("[[tunnels]]\n"));
            out.push_str(&format!("name = \"{}\"\n", t.name));
            out.push_str(&format!(
                "protocol = \"{}\"\n",
                if t.protocol.is_empty() {
                    "tcp"
                } else {
                    &t.protocol
                }
            ));
            out.push_str("# TODO: 改成这台机器上实际提供的服务地址与端口\n");
            out.push_str("service = \"127.0.0.1:22\"\n");
            out.push_str(&format!("remotePort = {}\n\n", t.port));
        }
    }
    out.push_str(&format!(
        "[log]\nfile = \"orbien.log\"\nlevel = \"info\"\nmaxDays = 7\n\n"
    ));
    out.push_str("[update]\nauto = true\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> ClientAuth {
        ClientAuth {
            name: name.into(),
            token: "t".into(),
            token_sha256: String::new(),
            enabled: true,
            window: vec!["always".into()],
            protocols: vec![],
            tunnels: vec![TunnelRule {
                name: "ssh".into(),
                port: 19099,
                protocol: "tcp".into(),
                enabled: true,
                window: vec!["always".into()],
            }],
        }
    }

    fn entry_with_port(name: &str, port: u16) -> ClientAuth {
        let mut e = entry(name);
        e.tunnels[0].port = port;
        e
    }

    #[test]
    fn accepts_unique_ports() {
        // different ports, different clients — fine
        assert!(
            validate_entry(&entry_with_port("a", 19001), &[entry_with_port("b", 19002)]).is_ok()
        );
        // replacing client "a" must not conflict with its own previous copy
        let old = entry_with_port("a", 19001);
        let new = entry_with_port("a", 19001);
        assert!(validate_entry(&new, &[old]).is_ok());
        // caller excludes the entry being replaced from `all`
        let all = vec![entry_with_port("b", 19002)];
        assert!(validate_entry(&entry_with_port("a", 19001), &all).is_ok());
    }

    #[test]
    fn rejects_port_conflicts() {
        let a = entry("a");
        let b = entry("b");
        assert!(validate_entry(&b, &[a]).is_err()); // same port 19099
    }

    #[test]
    fn rejects_bad_names_and_windows() {
        let mut bad = entry("bad name!");
        assert!(validate_entry(&bad, &[]).is_err());
        bad = entry("x");
        bad.window = vec!["not-a-window".into()];
        assert!(validate_entry(&bad, &[]).is_err());
        bad = entry("x");
        bad.token = String::new();
        assert!(validate_entry(&bad, &[]).is_err());
    }

    #[test]
    fn token_shape() {
        let t = generate_token();
        assert_eq!(t.len(), 64);
        assert!(t.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn config_render_contains_token_and_ports() {
        let e = entry("cli-a");
        let cfg = render_client_config(&e, "lan.v.yt6.cn:9527", "lan.v.yt6.cn", true);
        assert!(cfg.contains("server = \"lan.v.yt6.cn:9527\""));
        assert!(cfg.contains("token = \"t\""));
        assert!(cfg.contains("remotePort = 19099"));
        assert!(cfg.contains("[update]"));
    }
}
