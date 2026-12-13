//! Client self-upgrade manifest.
//!
//! The operator drops a JSON file next to the server config:
//!
//! ```json
//! {
//!   "version": "3.11.0-fork.1",
//!   "required": false,
//!   "assets": {
//!     "linux_amd64": { "url": "https://host/.../orbien_3.11.0-fork.1_linux_amd64_gnu.tar.gz", "sha256": "..." }
//!   }
//! }
//! ```
//!
//! On login the server looks up the client's `os`/`arch`, and – if the
//! manifest version is newer than the client's – hands back an `UpdateInfo`
//! inside `LoginResp`. Nothing is pushed to clients that are already current,
//! and upstream (v3.10.0) clients simply ignore the unknown field.

use orbien_core::msg::UpdateInfo;
use orbien_core::version;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Manifest {
    #[serde(default)]
    pub version: String,
    /// Ask every outdated client to upgrade even if it did not opt in.
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub assets: HashMap<String, Asset>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Asset {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub sha256: String,
}

impl Manifest {
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("read update manifest {path}: {e}"))?;
        let m: Manifest = serde_json::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("parse update manifest {path}: {e}"))?;
        if m.version.trim().is_empty() {
            anyhow::bail!("update manifest {path}: version is empty");
        }
        Ok(m)
    }
}

/// Normalise `(os, arch)` from `Login` into a manifest key like `linux_amd64`.
pub fn target_key(os: &str, arch: &str) -> String {
    let os = os.trim().to_ascii_lowercase();
    let arch = arch.trim().to_ascii_lowercase();
    let arch = match arch.as_str() {
        "x86_64" | "x86-64" | "amd64" => "amd64",
        "aarch64" | "arm64" => "arm64",
        "x86" | "i386" | "i686" => "386",
        other => other,
    };
    format!("{os}_{arch}")
}

impl Manifest {
    /// Update advertisement for a client, if strictly newer and available.
    pub fn pick(&self, client_version: &str, os: &str, arch: &str) -> Option<UpdateInfo> {
        if self.version.trim().is_empty() || !version::is_newer(&self.version, client_version) {
            return None;
        }
        let key = target_key(os, arch);
        let asset = self
            .assets
            .get(&key)
            .or_else(|| self.assets.get(&format!("{os}_{arch}")))
            .or_else(|| self.assets.get("any"))?;
        if asset.url.trim().is_empty() {
            return None;
        }
        Some(UpdateInfo {
            version: self.version.trim().to_string(),
            url: asset.url.trim().to_string(),
            sha256: asset.sha256.trim().to_ascii_lowercase(),
            required: self.required,
        })
    }
}

/// Convenience for `--update-manifest` style validation at startup.
pub fn load_optional(path: &str) -> anyhow::Result<Option<Manifest>> {
    if path.trim().is_empty() {
        return Ok(None);
    }
    if !Path::new(path).exists() {
        anyhow::bail!("update manifest not found: {path}");
    }
    Ok(Some(Manifest::load(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Manifest {
        let raw = r#"{
            "version": "3.11.0-fork.1",
            "assets": {
                "linux_amd64": {"url": "https://x/a.tgz", "sha256": "ABCD"},
                "any": {"url": "https://x/any.tgz", "sha256": "ff"}
            }
        }"#;
        serde_json::from_str(raw).unwrap()
    }

    #[test]
    fn picks_newer_for_target() {
        let m = manifest();
        let u = m.pick("3.10.0", "linux", "x86_64").unwrap();
        assert_eq!(u.version, "3.11.0-fork.1");
        assert_eq!(u.sha256, "abcd", "sha256 is normalised to lowercase");
    }

    #[test]
    fn skips_current_and_newer() {
        let m = manifest();
        assert!(m.pick("3.11.0-fork.1", "linux", "x86_64").is_none());
        assert!(m.pick("3.12.0", "linux", "x86_64").is_none());
    }

    #[test]
    fn falls_back_to_any() {
        let m = manifest();
        assert!(m.pick("3.10.0", "plan9", "vax").is_some());
    }

    #[test]
    fn target_keys() {
        assert_eq!(target_key("Linux", "x86_64"), "linux_amd64");
        assert_eq!(target_key("darwin", "aarch64"), "darwin_arm64");
    }
}
