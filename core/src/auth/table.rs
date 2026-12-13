//! Per-client token table with constant-time comparison.
//!
//! Auth model (fork change): the client sends its token **inside the TLS
//! channel**; the server looks it up by the client name (`Login.user`) and
//! compares in constant time. Tokens may be stored in plaintext (`token`) or
//! as a SHA-256 hex digest (`tokenSha256`), so a leaked config file does not
//! hand out live credentials.

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// A stored credential for one client.
#[derive(Debug, Clone)]
pub enum TokenValue {
    Plain(String),
    Sha256([u8; 32]),
}

impl TokenValue {
    /// Build from config fields. Returns `Ok(None)` when neither field is set.
    pub fn from_config(plain: &str, hash_hex: &str) -> Result<Option<Self>> {
        let plain = plain.trim();
        let hash_hex = hash_hex.trim();
        match (plain.is_empty(), hash_hex.is_empty()) {
            (true, true) => Ok(None),
            (false, false) => bail!("token and tokenSha256 are mutually exclusive"),
            (false, true) => Ok(Some(TokenValue::Plain(plain.to_string()))),
            (true, false) => {
                let raw = hex::decode(hash_hex)
                    .map_err(|_| anyhow::anyhow!("tokenSha256 must be hex"))?;
                if raw.len() != 32 {
                    bail!("tokenSha256 must decode to 32 bytes (got {})", raw.len());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                Ok(Some(TokenValue::Sha256(arr)))
            }
        }
    }

    /// Constant-time verification. Empty presented tokens are always rejected.
    pub fn verify(&self, presented: &str) -> bool {
        if presented.is_empty() {
            return false;
        }
        match self {
            TokenValue::Plain(stored) => ct_eq(stored.as_bytes(), presented.as_bytes()),
            TokenValue::Sha256(stored) => {
                let digest = Sha256::digest(presented.as_bytes());
                ct_eq(stored, digest.as_slice())
            }
        }
    }
}

/// Client lookup table: `name -> TokenValue`, plus an optional legacy
/// any-user token (from `[auth] token`) for backward compatibility.
#[derive(Debug, Default)]
pub struct AuthTable {
    by_name: HashMap<String, TokenValue>,
    any_user: Option<TokenValue>,
    /// Plaintext copy of the legacy `[auth] token`, kept only because the
    /// v3.10.0 protocol authenticates with an HMAC digest keyed by it. New
    /// clients send `token` in the clear (inside TLS) instead.
    legacy_plain: Option<String>,
}

impl AuthTable {
    pub fn build(legacy_token: &str, clients: &[(String, String, String)]) -> Result<Self> {
        let mut table = AuthTable::default();
        if !legacy_token.trim().is_empty() {
            let tok = legacy_token.trim().to_string();
            table.any_user = Some(TokenValue::Plain(tok.clone()));
            table.legacy_plain = Some(tok);
        }
        for (name, plain, hash_hex) in clients {
            let name = name.trim();
            if name.is_empty() {
                bail!("client name must not be empty");
            }
            let value = TokenValue::from_config(plain, hash_hex)?
                .ok_or_else(|| anyhow::anyhow!("client '{name}' has no token configured"))?;
            if table.by_name.insert(name.to_string(), value).is_some() {
                bail!("duplicate client name '{name}'");
            }
        }
        Ok(table)
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty() && self.any_user.is_none()
    }

    /// Legacy `[auth] token` in plaintext, for v3.10.0 HMAC digest auth.
    pub fn legacy_token(&self) -> Option<&str> {
        self.legacy_plain.as_deref()
    }

    pub fn is_empty_for(&self, user: &str) -> bool {
        !self.by_name.contains_key(user) && self.any_user.is_none()
    }

    /// Returns the matched client name on success.
    ///
    /// A known client must present its own token: no fallback to the legacy
    /// any-user token, so one client can never authenticate as another.
    pub fn verify(&self, user: &str, presented: &str) -> Option<String> {
        if presented.is_empty() {
            return None;
        }
        if let Some(value) = self.by_name.get(user) {
            return if value.verify(presented) {
                Some(user.to_string())
            } else {
                None
            };
        }
        if let Some(value) = &self.any_user {
            if value.verify(presented) {
                return Some(String::new());
            }
        }
        None
    }
}

/// Byte-wise comparison without early exit (length mismatch is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> AuthTable {
        AuthTable::build(
            "",
            &[
                ("a".into(), "tok-a".into(), "".into()),
                ("b".into(), "".into(), hex::encode(Sha256::digest(b"tok-b"))),
            ],
        )
        .unwrap()
    }

    #[test]
    fn own_token_only() {
        let t = table();
        assert_eq!(t.verify("a", "tok-a").as_deref(), Some("a"));
        assert_eq!(t.verify("b", "tok-b").as_deref(), Some("b"));
        // cross-client must fail
        assert!(t.verify("a", "tok-b").is_none());
        assert!(t.verify("b", "tok-a").is_none());
        assert!(t.verify("c", "tok-a").is_none());
        assert!(t.verify("a", "").is_none());
    }

    #[test]
    fn legacy_any_user() {
        let t = AuthTable::build("legacy", &[]).unwrap();
        assert_eq!(t.verify("anything", "legacy").as_deref(), Some(""));
        assert!(t.verify("anything", "nope").is_none());
        // known client does not fall back to legacy token
        let t2 = AuthTable::build("legacy", &[("a".into(), "tok-a".into(), "".into())]).unwrap();
        assert!(t2.verify("a", "legacy").is_none());
    }

    #[test]
    fn empty_table_rejects_everything() {
        let t = AuthTable::build("", &[]).unwrap();
        assert!(t.is_empty());
        assert!(t.verify("a", "x").is_none());
    }
}
