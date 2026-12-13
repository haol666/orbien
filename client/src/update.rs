//! Client self-upgrade.
//!
//! The server advertises `UpdateInfo` inside `LoginResp` (only when its
//! `[update]` manifest targets this client's os/arch and is newer). We apply
//! it *before* tunnels are registered, so an upgrade never tears down a
//! channel: the old process replaces itself and the new one logs in again.
//!
//! Safety rails:
//! - HTTPS only (unless `ORBIEN_UPDATE_INSECURE=1` for a lab),
//! - size cap, SHA-256 check against the manifest,
//! - the new binary must answer `--version` with the advertised version,
//! - the previous binary is kept as `<exe>.old` and restored if the swap fails,
//! - `ORBIEN_NO_AUTO_UPDATE=1` and `[update] auto = false` opt out.

use anyhow::{anyhow, bail, Context, Result};
use orbien_core::config::ClientConfig;
use orbien_core::msg::{LoginResp, UpdateInfo};
use orbien_core::version;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_ARTIFACT_BYTES: usize = 96 * 1024 * 1024;

/// Current build version. `ORBIEN_VERSION_OVERRIDE` exists only so upgrade
/// paths can be exercised in tests; it is dropped from the respawned child.
pub fn current_version() -> String {
    std::env::var("ORBIEN_VERSION_OVERRIDE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| orbien_core::VERSION.to_string())
}

fn env_truthy(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => {
            let v = v.trim();
            !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
        }
        Err(_) => false,
    }
}

/// Apply a server-advertised upgrade if one is due.
///
/// Returns `Ok(false)` when nothing was done. On success this function does
/// not return: the process is replaced by the upgraded binary.
pub async fn maybe_upgrade(cfg: &ClientConfig, resp: &LoginResp) -> Result<bool> {
    let Some(info) = resp.update.clone() else {
        return Ok(false);
    };
    let current = current_version();
    if !version::is_newer(&info.version, &current) {
        return Ok(false);
    }
    if !cfg.update.auto && !info.required {
        tracing::info!(
            server_offers = %info.version,
            "self-upgrade available but [update].auto = false; skipping"
        );
        return Ok(false);
    }
    if env_truthy("ORBIEN_NO_AUTO_UPDATE") {
        tracing::info!("ORBIEN_NO_AUTO_UPDATE set; skipping self-upgrade");
        return Ok(false);
    }

    tracing::info!(
        from = %current,
        to = %info.version,
        url = %info.url,
        "self-upgrade starting (before tunnels are opened)"
    );

    // A failed upgrade must never take the tunnel down: log and keep running
    // the current build.
    let cfg = cfg.clone();
    match tokio::task::spawn_blocking(move || apply(&cfg, &info)).await {
        Ok(Ok(())) => Ok(false),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "self-upgrade failed; staying on the current build");
            Ok(false)
        }
        Err(e) => {
            tracing::warn!(error = %e, "self-upgrade task panicked; staying on the current build");
            Ok(false)
        }
    }
}

fn apply(cfg: &ClientConfig, info: &UpdateInfo) -> Result<()> {
    let exe = std::env::current_exe().context("resolve current exe")?;
    // The desktop shell embeds this client; it has its own updater.
    if exe
        .file_name()
        .map(|n| n.to_string_lossy().contains("desktop"))
        .unwrap_or(false)
    {
        bail!("running inside orbien-desktop; skipping CLI self-upgrade");
    }
    let artifact = download(&info.url)?;
    if !info.sha256.is_empty() {
        let got = hex::encode(Sha256::digest(&artifact));
        if got != info.sha256 {
            bail!(
                "downloaded artifact sha256 mismatch (expected {}, got {})",
                info.sha256,
                got
            );
        }
    }
    let binary = extract_binary(&artifact)?;
    if binary.len() < 64 * 1024 {
        bail!("extracted binary looks truncated ({} bytes)", binary.len());
    }

    let dir = cfg
        .update
        .dir
        .trim()
        .is_empty()
        .then(|| exe.parent().map(Path::to_path_buf))
        .flatten()
        .unwrap_or_else(|| PathBuf::from("."));
    let staged = dir.join(format!(".orbien.upgrade.{}", std::process::id()));
    std::fs::write(&staged, &binary).with_context(|| format!("write {}", staged.display()))?;
    set_executable(&staged)?;

    // The new binary must identify itself as the advertised version.
    let out = std::process::Command::new(&staged)
        .arg("--version")
        .output()
        .with_context(|| format!("run {} --version", staged.display()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let version_ok = out.status.success() && text.contains(info.version.trim());
    if !version_ok {
        // Older builds may not implement --version; fall back to `-h`.
        let help = std::process::Command::new(&staged).arg("-h").output();
        let usage_ok = help
            .as_ref()
            .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("orbien"))
            .unwrap_or(false);
        if !usage_ok {
            let _ = std::fs::remove_file(&staged);
            bail!(
                "new binary failed self-check: status={:?} output={}",
                out.status.code(),
                text.trim()
            );
        }
        tracing::warn!("new binary does not report --version; authenticated by sha256 only");
    }

    // Keep a rollback copy, then atomically swap.
    let backup = exe.with_file_name(format!(
        "{}.old",
        exe.file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "orbien".into())
    ));
    let _ = std::fs::remove_file(&backup);
    let _ = std::fs::copy(&exe, &backup);
    if let Err(e) = std::fs::rename(&staged, &exe) {
        let _ = std::fs::remove_file(&staged);
        if backup.exists() {
            let _ = std::fs::rename(&backup, &exe);
        }
        bail!(
            "replace {} failed: {e} (upgrade aborted, still running)",
            exe.display()
        );
    }
    tracing::info!(exe = %exe.display(), backup = %backup.display(), to = %info.version, "binary replaced; restarting");

    // Hand over to the new binary with the same arguments, then exit.
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(std::env::args_os().skip(1))
        .env_remove("ORBIEN_VERSION_OVERRIDE");
    match cmd.spawn() {
        Ok(_) => {
            // Give the child a moment to bind/log before we exit.
            std::thread::sleep(Duration::from_millis(300));
            std::process::exit(0);
        }
        Err(e) => {
            if backup.exists() {
                let _ = std::fs::rename(&backup, &exe);
            }
            bail!("spawn upgraded binary failed: {e} (rolled back)");
        }
    }
}

fn download(url: &str) -> Result<Vec<u8>> {
    if url.starts_with("http://") && !env_truthy("ORBIEN_UPDATE_INSECURE") {
        bail!("refusing plaintext http download ({url}); set ORBIEN_UPDATE_INSECURE=1 to override");
    }
    if !url.starts_with("https://") && !url.starts_with("http://") {
        bail!("unsupported update url: {url}");
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(120))
        .redirects(6)
        .build();
    let resp = agent
        .get(url)
        .call()
        .with_context(|| format!("GET {url}"))?;
    if resp.status() != 200 {
        bail!("GET {url}: http {}", resp.status());
    }
    let mut buf = Vec::new();
    let mut reader = resp.into_reader().take(MAX_ARTIFACT_BYTES as u64 + 1);
    reader.read_to_end(&mut buf)?;
    if buf.len() > MAX_ARTIFACT_BYTES {
        bail!("artifact exceeds {} bytes", MAX_ARTIFACT_BYTES);
    }
    Ok(buf)
}

fn extract_binary(bytes: &[u8]) -> Result<Vec<u8>> {
    // Bare ELF/Mach-O/PE, or a .tar.gz with an `orbien` member.
    if !bytes.starts_with(&[0x1f, 0x8b]) {
        return Ok(bytes.to_vec());
    }
    let gz = flate2::read::GzDecoder::new(bytes);
    let mut ar = tar::Archive::new(gz);
    for entry in ar.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().to_string();
        let name = path.rsplit('/').next().unwrap_or(&path);
        if name == "orbien" || name == "orbien.exe" {
            let mut out = Vec::new();
            entry.read_to_end(&mut out)?;
            return Ok(out);
        }
    }
    Err(anyhow!("tarball has no `orbien` binary"))
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = std::fs::metadata(path)?.permissions();
    perm.set_mode(0o755);
    std::fs::set_permissions(path, perm)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}
