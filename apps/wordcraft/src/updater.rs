//! Native desktop auto-updater for DuyLong Word (`Long2902/wordcraft` GitHub Releases).
//!
//! Zero external crates: uses OS-native HTTPS (`curl.exe` with `CREATE_NO_WINDOW` + PowerShell
//! env-var fallback on Windows, `/usr/bin/curl` on macOS, `curl` on Linux), pure safe-Rust
//! FIPS 180-4 streaming SHA-256 verification against mandatory `SHA256SUMS.txt` (both on download
//! and again immediately before install), strict HTTPS + GitHub host allowlisting, per-user cache
//! storage (`0o700` on Unix), and platform-specific installer / self-swap execution.

use std::cmp::Ordering;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::mpsc;
use std::time::Duration;

use wordcraft_ui_egui::updater::{InstallKind, UpdateEvent, UpdateInfo, UpdaterService};

/// Default GitHub Releases API endpoint for DuyLong Word.
pub const DEFAULT_RELEASE_URL: &str = "https://api.github.com/repos/Long2902/wordcraft/releases/latest";

const USER_AGENT: &str = concat!("DuyLongWord/", env!("CARGO_PKG_VERSION"));
const MAX_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: usize = 1024 * 1024;
#[cfg(target_os = "windows")]
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Build the desktop [`UpdaterService`] to attach to [`wordcraft_ui_egui::Services`].
pub fn service() -> UpdaterService {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let install_kind = detect_install_kind();
    UpdaterService {
        check: Box::new(move |ctx| {
            let (tx, rx) = mpsc::channel();
            let current = current_version.clone();
            std::thread::spawn(move || {
                let (url, allow_custom) = release_endpoint();
                let event = match check_release_at(&url, &current, install_kind, allow_custom) {
                    Ok(Some(info)) => UpdateEvent::Available(info),
                    Ok(None) => UpdateEvent::UpToDate { current },
                    Err(e) => UpdateEvent::Error(e),
                };
                let _ = tx.send(event);
                ctx.request_repaint();
            });
            rx
        }),
        download: Box::new(move |info, ctx| {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let (_, allow_custom) = release_endpoint();
                let dir = match update_cache_dir() {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = tx.send(UpdateEvent::Error(e));
                        ctx.request_repaint();
                        return;
                    }
                };
                let progress_tx = tx.clone();
                let progress_ctx = ctx.clone();
                let result = download_release(&info, &dir, allow_custom, move |downloaded, total| {
                    let _ = progress_tx.send(UpdateEvent::Progress { downloaded, total });
                    progress_ctx.request_repaint();
                });
                let event = match result {
                    Ok((file, expected_sha256)) => UpdateEvent::ReadyToInstall { info, file, expected_sha256 },
                    Err(e) => UpdateEvent::Error(e),
                };
                let _ = tx.send(event);
                ctx.request_repaint();
            });
            rx
        }),
        apply: Box::new(apply_update_native),
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        install_kind,
    }
}

fn release_endpoint() -> (String, bool) {
    match std::env::var("DUYLONG_UPDATE_URL") {
        Ok(u) if !u.trim().is_empty() => (u.trim().to_string(), true),
        _ => (DEFAULT_RELEASE_URL.to_string(), false),
    }
}

/// Per-user cache directory for downloaded updates (never a world-writable shared temp directory).
pub fn update_cache_dir() -> Result<PathBuf, String> {
    let dir = resolve_cache_dir()?;
    ensure_private_dir(&dir)?;
    Ok(dir)
}

fn resolve_cache_dir() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("DuyLong Word").join("updates"));
        }
        if let Some(settings) = wordcraft_control_key::settings_dir() {
            return Ok(settings.join("updates"));
        }
        Err("cannot locate per-user LOCALAPPDATA directory for updates".into())
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home).join("Library").join("Caches").join("WordCraft").join("updates"));
        }
        if let Some(settings) = wordcraft_control_key::settings_dir() {
            return Ok(settings.join("updates"));
        }
        Err("cannot locate per-user cache directory for updates".into())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("wordcraft").join("updates"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home).join(".cache").join("wordcraft").join("updates"));
        }
        if let Some(settings) = wordcraft_control_key::settings_dir() {
            return Ok(settings.join("updates"));
        }
        Err("cannot locate per-user cache directory for updates".into())
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("cannot create updates folder: {e}"))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot secure updates folder permissions: {e}"))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create updates folder: {e}"))
    }
}

/// Component-aware case-insensitive `Path::starts_with` (prevents `C:\Program Files Evil` matching `C:\Program Files`).
#[cfg(any(target_os = "windows", test))]
fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    let mut p_iter = path.components();
    let mut saw_any = false;
    for pre in prefix.components() {
        saw_any = true;
        let Some(c) = p_iter.next() else { return false };
        if !c.as_os_str().to_string_lossy().eq_ignore_ascii_case(&pre.as_os_str().to_string_lossy()) {
            return false;
        }
    }
    saw_any
}

/// Detect how the current desktop binary was installed.
pub fn detect_install_kind() -> InstallKind {
    #[cfg(target_os = "windows")]
    {
        if let Ok(exe) = std::env::current_exe() {
            let pf_dirs: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"]
                .into_iter()
                .filter_map(|var| std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from))
                .collect();
            if pf_dirs.iter().any(|dir| path_starts_with_ci(&exe, dir)) {
                return InstallKind::WindowsMsi;
            }
        }
        InstallKind::WindowsPortable
    }
    #[cfg(target_os = "macos")]
    {
        InstallKind::MacOsDmg
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if std::env::var_os("APPIMAGE").is_some_and(|v| !v.is_empty()) { InstallKind::LinuxAppImage } else { InstallKind::LinuxManual }
    }
}

// ---------------------------------------------------------------------------
// Security: URL validation & GitHub host allowlist
// ---------------------------------------------------------------------------

/// Validate a URL before passing it to an external HTTP client or opening it.
///
/// Unless `allow_custom` is true (when `DUYLONG_UPDATE_URL` is explicitly set for local tests),
/// enforces strict `https://` and a tight GitHub host allowlist with no userinfo or alternate ports.
pub fn validate_url(url: &str, allow_custom: bool) -> Result<(), String> {
    if url.is_empty() || url.len() > 2048 {
        return Err("invalid update URL length".into());
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\') {
        return Err("update URL contains disallowed characters".into());
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err("update URL is missing a scheme".into());
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..authority_end).unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("update URL has an invalid authority".into());
    }

    let (host, is_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inside, after_close)) = after_open.split_once(']') else {
            return Err("update URL has unclosed IPv6 bracket".into());
        };
        if inside.is_empty() || !inside.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return Err("update URL has invalid IPv6 host".into());
        }
        if !after_close.is_empty() {
            let Some(port_str) = after_close.strip_prefix(':') else {
                return Err("update URL has trailing garbage after IPv6 bracket".into());
            };
            validate_port(port_str, allow_custom)?;
        }
        (inside.to_ascii_lowercase(), true)
    } else {
        if authority.contains(['[', ']']) {
            return Err("update URL has misplaced brackets".into());
        }
        let host_raw = match authority.split_once(':') {
            Some((h, port_str)) => {
                if port_str.contains(':') {
                    return Err("update URL has multiple colons in authority".into());
                }
                validate_port(port_str, allow_custom)?;
                h
            }
            None => authority,
        };
        let host = host_raw.to_ascii_lowercase();
        if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
            return Err("update URL has an invalid host".into());
        }
        if !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
            return Err("update URL host contains disallowed characters".into());
        }
        if host.split('.').any(|lbl| lbl.is_empty() || lbl.starts_with('-') || lbl.ends_with('-')) {
            return Err("update URL host has a malformed label".into());
        }
        (host, false)
    };

    if allow_custom {
        if scheme != "https" && scheme != "http" {
            return Err(format!("unsupported URL scheme `{scheme}`"));
        }
        return Ok(());
    }
    if scheme != "https" {
        return Err("update URL must use HTTPS".into());
    }
    if is_ipv6 {
        return Err("IPv6 literal host is not in the GitHub allowlist".into());
    }
    let allowed = matches!(
        host.as_str(),
        "api.github.com"
            | "github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
    );
    if !allowed {
        return Err(format!("update URL host `{host}` is not in the GitHub allowlist"));
    }
    Ok(())
}

fn validate_port(port_str: &str, allow_custom: bool) -> Result<(), String> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("update URL has an invalid port".into());
    }
    let port: u16 = port_str.parse().map_err(|_| "update URL has an invalid port".to_string())?;
    if port == 0 {
        return Err("update URL has port 0".into());
    }
    if !allow_custom && port != 443 {
        return Err(format!("update URL port {port} is not allowed"));
    }
    Ok(())
}

/// Ensure a release asset file name cannot traverse directories or inject special path syntax.
pub fn sanitize_asset_name(name: &str) -> Result<&str, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 200
        || name.contains(['/', '\\', '\0', ':'])
        || name.chars().any(char::is_control)
    {
        return Err(format!("unsafe release asset name `{name}`"));
    }
    Ok(name)
}

// ---------------------------------------------------------------------------
// SemVer 2.0.0 parsing and precedence
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreId {
    Num(u64),
    Str(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreId::Num(a), PreId::Num(b)) => a.cmp(b),
            (PreId::Num(_), PreId::Str(_)) => Ordering::Less,
            (PreId::Str(_), PreId::Num(_)) => Ordering::Greater,
            (PreId::Str(a), PreId::Str(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<PreId>,
}

impl SemVer {
    /// Parse a SemVer 2.0.0 string with optional leading `v`/`V`, prerelease (`-alpha.1`), and ignored `+build`.
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
        let s = s.split_once('+').map_or(s, |(before, _)| before);
        let (core, pre_str) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (s, None),
        };
        let mut nums = core.split('.');
        let major: u64 = nums.next()?.parse().ok()?;
        let minor: u64 = nums.next()?.parse().ok()?;
        let patch: u64 = nums.next()?.parse().ok()?;
        if nums.next().is_some() {
            return None;
        }
        let mut pre = Vec::new();
        if let Some(p) = pre_str {
            if p.is_empty() {
                return None;
            }
            for part in p.split('.') {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return None;
                }
                if part.bytes().all(|b| b.is_ascii_digit()) {
                    if part.len() > 1 && part.starts_with('0') {
                        return None;
                    }
                    pre.push(PreId::Num(part.parse().ok()?));
                } else {
                    pre.push(PreId::Str(part.to_string()));
                }
            }
        }
        Some(SemVer { major, minor, patch, pre })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)).then_with(|| {
            match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            }
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Returns `true` iff `latest` and `current` both parse as SemVer and `latest > current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (SemVer::parse(latest), SemVer::parse(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Pure safe-Rust FIPS 180-4 streaming SHA-256
// ---------------------------------------------------------------------------

const SHA256_IV: [u32; 8] = [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher (100% safe Rust, zero external crates).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self { state: SHA256_IV, buf: [0u8; 64], buf_len: 0, total_bytes: 0 }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            if let (Some(dst), Some(src)) = (self.buf.get_mut(self.buf_len..self.buf_len + take), data.get(..take)) {
                dst.copy_from_slice(src);
            }
            self.buf_len += take;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            if let Some(chunk) = data.get(..64) {
                block.copy_from_slice(chunk);
            }
            self.compress(&block);
            data = data.get(64..).unwrap_or(&[]);
        }
        if !data.is_empty() {
            if let Some(dst) = self.buf.get_mut(..data.len()) {
                dst.copy_from_slice(data);
            }
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let o = i * 4;
            *word = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in self.buf.iter_mut().skip(self.buf_len) {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        } else {
            for b in self.buf.iter_mut().skip(self.buf_len) {
                *b = 0;
            }
        }
        let len_bytes = bit_len.to_be_bytes();
        self.buf[56..64].copy_from_slice(&len_bytes);
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Format a 32-byte digest as 64 lowercase hexadecimal characters.
    pub fn hex(digest: &[u8; 32]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for &b in digest {
            s.push(char::from(HEX[(b >> 4) as usize]));
            s.push(char::from(HEX[(b & 0x0f) as usize]));
        }
        s
    }

    /// Stream-hash a file on disk into a 64-char lowercase hex SHA-256 digest.
    pub fn hash_file(path: &Path) -> Result<String, String> {
        let mut file = std::fs::File::open(path).map_err(|e| format!("cannot open downloaded file for checksum: {e}"))?;
        let mut hasher = Sha256::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut chunk).map_err(|e| format!("error reading downloaded file: {e}"))?;
            if n == 0 {
                break;
            }
            if let Some(slice) = chunk.get(..n) {
                hasher.update(slice);
            }
        }
        Ok(Self::hex(&hasher.finalize()))
    }
}

/// Find the expected lowercase 64-hex SHA-256 digest for `asset_name` in a `SHA256SUMS.txt` file.
///
/// Malformed lines (including single-token lines) are skipped via `continue` rather than aborting parsing.
pub fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    for line in content.trim_start_matches('\u{feff}').lines() {
        let trimmed = line.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next().map(str::trim) else {
            continue;
        };
        let Some(rest) = parts.next().map(str::trim) else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let name = rest.strip_prefix('*').unwrap_or(rest).trim();
        let name = name.strip_prefix("./").unwrap_or(name);
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if name.eq_ignore_ascii_case(target) || base.eq_ignore_ascii_case(target) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Release JSON parsing & asset selection
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ReleaseAsset {
    name: String,
    url: String,
    size: Option<u64>,
}

fn current_arch_tokens() -> &'static [&'static str] {
    if cfg!(target_arch = "aarch64") {
        &["arm64", "aarch64"]
    } else if cfg!(target_arch = "x86") {
        &["x86", "i686", "win32"]
    } else {
        &["x64", "x86_64", "amd64"]
    }
}

fn matches_arch(lower_name: &str, tokens: &[&str]) -> bool {
    tokens.iter().any(|t| lower_name.contains(t))
}

fn select_asset(assets: &[ReleaseAsset], kind: InstallKind, arch_tokens: &[&str]) -> (Option<ReleaseAsset>, Option<String>) {
    let checksums = assets.iter().find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt")).map(|a| a.url.clone());
    let picked = match kind {
        InstallKind::WindowsMsi => assets.iter().find(|a| {
            let l = a.name.to_ascii_lowercase();
            l.ends_with(".msi") && matches_arch(&l, arch_tokens)
        }),
        InstallKind::WindowsPortable => assets.iter().find(|a| {
            let l = a.name.to_ascii_lowercase();
            l.ends_with(".zip") && l.contains("portable") && matches_arch(&l, arch_tokens)
        }),
        InstallKind::MacOsDmg => assets.iter().find(|a| {
            let l = a.name.to_ascii_lowercase();
            l.ends_with(".dmg") && (matches_arch(&l, arch_tokens) || l.contains("universal"))
        }),
        InstallKind::LinuxAppImage => assets.iter().find(|a| {
            let l = a.name.to_ascii_lowercase();
            l.ends_with(".appimage") && matches_arch(&l, arch_tokens)
        }),
        InstallKind::LinuxManual => None,
    };
    (picked.cloned(), checksums)
}

/// Parse a GitHub Releases JSON payload into `Ok(Some(UpdateInfo))` if newer, `Ok(None)` if up-to-date/draft.
pub fn parse_release_json(bytes: &[u8], current_version: &str, install_kind: InstallKind, allow_custom: bool) -> Result<Option<UpdateInfo>, String> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| format!("invalid release metadata JSON: {e}"))?;
    if v.get("draft").and_then(serde_json::Value::as_bool) == Some(true) {
        return Ok(None);
    }
    let tag_name = v.get("tag_name").and_then(serde_json::Value::as_str).map(str::trim).filter(|s| !s.is_empty()).ok_or("release has no tag_name")?;
    if !is_newer(tag_name, current_version) {
        return Ok(None);
    }
    let version = tag_name.strip_prefix('v').or_else(|| tag_name.strip_prefix('V')).unwrap_or(tag_name).to_string();
    let html_url = v.get("html_url").and_then(serde_json::Value::as_str).unwrap_or("").trim().to_string();
    if !html_url.is_empty() {
        validate_url(&html_url, allow_custom)?;
    }
    let notes = v.get("body").and_then(serde_json::Value::as_str).unwrap_or("").to_string();
    let assets: Vec<ReleaseAsset> = v
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let name = item.get("name")?.as_str()?.trim().to_string();
                    let url = item.get("browser_download_url")?.as_str()?.trim().to_string();
                    let size = item.get("size").and_then(serde_json::Value::as_u64);
                    Some(ReleaseAsset { name, url, size })
                })
                .collect()
        })
        .unwrap_or_default();

    let (asset, checksums_url) = select_asset(&assets, install_kind, current_arch_tokens());
    let (asset_url, asset_name, asset_size) = match asset {
        Some(a) => {
            validate_url(&a.url, allow_custom)?;
            sanitize_asset_name(&a.name)?;
            (Some(a.url), Some(a.name), a.size)
        }
        None => (None, None, None),
    };
    if let Some(ref c_url) = checksums_url {
        validate_url(c_url, allow_custom)?;
    }
    Ok(Some(UpdateInfo { version, tag_name: tag_name.to_string(), html_url, notes, asset_url, asset_name, asset_size, checksums_url, install_kind }))
}

// ---------------------------------------------------------------------------
// OS-native HTTPS transport (zero extra Rust crates)
// ---------------------------------------------------------------------------

fn curl_binary() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "curl.exe"
    }
    #[cfg(target_os = "macos")]
    {
        "/usr/bin/curl"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "curl"
    }
}

fn configure_hidden(cmd: &mut Command) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = cmd;
    }
}

/// Apply strict protocol restrictions to curl:
/// - In production (`!allow_custom`), allow only HTTPS initially and on redirects.
/// - Even in custom mode, whenever the URL itself is `https://`, still require `--proto-redir =https`
///   to prevent HTTPS→HTTP downgrade redirects.
fn apply_curl_proto_flags(cmd: &mut Command, url: &str, allow_custom: bool) {
    if !allow_custom {
        cmd.args(["--proto", "=https", "--proto-redir", "=https"]);
    } else if url.starts_with("https://") {
        cmd.args(["--proto-redir", "=https"]);
    }
}

/// Fetch a small HTTPS resource into memory (JSON metadata or `SHA256SUMS.txt`) with streaming
/// size bounding so oversized responses fail before buffering unbounded data in RAM.
fn http_get_bytes(url: &str, accept: Option<&str>, max_bytes: usize, allow_custom: bool) -> Result<Vec<u8>, String> {
    validate_url(url, allow_custom)?;
    let mut cmd = Command::new(curl_binary());
    configure_hidden(&mut cmd);
    cmd.args(["--silent", "--show-error", "--fail", "--location", "--max-redirs", "5", "--connect-timeout", "15", "--max-time", "30"]);
    apply_curl_proto_flags(&mut cmd, url, allow_custom);
    cmd.args(["-H", &format!("User-Agent: {USER_AGENT}")]);
    if let Some(acc) = accept {
        cmd.args(["-H", &format!("Accept: {acc}")]);
    }
    cmd.arg("--").arg(url);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        #[cfg(target_os = "windows")]
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return windows_ps_get_bytes(url, accept, max_bytes, allow_custom),
        Err(e) => return Err(format!("could not launch {}: {e}", curl_binary())),
    };

    let mut buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let mut limited = stdout.take((max_bytes as u64).saturating_add(1));
        if let Err(e) = limited.read_to_end(&mut buf) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("error reading HTTP response: {e}"));
        }
        if buf.len() > max_bytes {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("response exceeded {max_bytes} bytes"));
        }
    }
    let mut err_buf = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(64 * 1024).read_to_end(&mut err_buf);
    }
    let status = child.wait().map_err(|e| format!("failed waiting for {}: {e}", curl_binary()))?;
    if !status.success() {
        let err = String::from_utf8_lossy(&err_buf).trim().to_string();
        return Err(if err.is_empty() { format!("HTTP request failed ({status})") } else { err });
    }
    Ok(buf)
}

/// PowerShell 5.1-safe binary download script: uses `HttpWebRequest` with manual redirect validation
/// (blocking userinfo, HTTPS→HTTP downgrades, and non-GitHub hosts/ports when `DUYLONG_STRICT_HOST=1`),
/// TLS 1.2+, streaming 64 KiB chunk copy enforcing `DUYLONG_FETCH_MAX_BYTES`, and writes raw bytes
/// directly to `$env:DUYLONG_FETCH_OUT` so OEM codepages never corrupt UTF-8 or binary payloads.
#[cfg(any(target_os = "windows", test))]
fn windows_ps_fetch_script() -> &'static str {
    r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$requireHttps = ($env:DUYLONG_REQUIRE_HTTPS -eq '1')
$strictHost = ($env:DUYLONG_STRICT_HOST -eq '1')
$timeoutMs = [int]$env:DUYLONG_FETCH_TIMEOUT_MS
$maxBytes = [int64]$env:DUYLONG_FETCH_MAX_BYTES
$allowedHosts = @(
    'api.github.com',
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com',
    'github-releases.githubusercontent.com'
)
$uri = [Uri]$env:DUYLONG_FETCH_URL
$hops = 0
while ($true) {
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        throw "Blocked URL containing userinfo"
    }
    if ($requireHttps -and $uri.Scheme -ne 'https') {
        throw "Blocked non-HTTPS redirect to $uri"
    }
    if ($strictHost) {
        if ($uri.Scheme -ne 'https') {
            throw "Blocked non-HTTPS URL under strict host policy: $uri"
        }
        if ($uri.Port -ne 443) {
            throw "Blocked non-443 port under strict host policy: $($uri.Port)"
        }
        if ($allowedHosts -notcontains $uri.Host.ToLowerInvariant()) {
            throw "Blocked redirect to non-allowlisted host: $($uri.Host)"
        }
    }
    $req = [System.Net.HttpWebRequest]::Create($uri)
    $req.Method = 'GET'
    $req.AllowAutoRedirect = $false
    $req.UserAgent = $env:DUYLONG_FETCH_UA
    $req.Timeout = $timeoutMs
    $req.ReadWriteTimeout = $timeoutMs
    if ($env:DUYLONG_FETCH_ACCEPT) {
        $req.Accept = $env:DUYLONG_FETCH_ACCEPT
    }
    $resp = $null
    try {
        $resp = $req.GetResponse()
    } catch [System.Net.WebException] {
        if ($_.Exception.Response -and ([int]$_.Exception.Response.StatusCode -in @(301, 302, 303, 307, 308))) {
            $resp = $_.Exception.Response
        } else {
            throw
        }
    }
    try {
        $code = [int]$resp.StatusCode
        if ($code -in @(301, 302, 303, 307, 308)) {
            $loc = $resp.Headers['Location']
            if (-not $loc) { throw "Redirect missing Location header" }
            $hops++
            if ($hops -gt 5) { throw "Too many HTTP redirects" }
            $uri = New-Object System.Uri($uri, $loc)
            continue
        }
        if ($code -lt 200 -or $code -ge 300) {
            throw "HTTP request failed with status $code"
        }
        $inStream = $resp.GetResponseStream()
        $outStream = [System.IO.File]::Create($env:DUYLONG_FETCH_OUT)
        try {
            $buf = New-Object byte[] 65536
            [int64]$total = 0
            while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
                $total += $read
                if ($maxBytes -gt 0 -and $total -gt $maxBytes) {
                    throw "Response exceeded maximum allowed size ($maxBytes bytes)"
                }
                $outStream.Write($buf, 0, $read)
            }
        } catch {
            $outStream.Dispose()
            Remove-Item -LiteralPath $env:DUYLONG_FETCH_OUT -Force -ErrorAction SilentlyContinue
            throw
        } finally {
            $outStream.Dispose()
            $inStream.Dispose()
        }
        break
    } finally {
        if ($resp) { $resp.Dispose() }
    }
}
"#
}

#[cfg(target_os = "windows")]
fn windows_ps_get_bytes(url: &str, accept: Option<&str>, max_bytes: usize, allow_custom: bool) -> Result<Vec<u8>, String> {
    let dir = update_cache_dir()?;
    let seq = TEMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp = dir.join(format!("fetch-{}-{seq}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let require_https = !allow_custom || url.starts_with("https://");
    let mut cmd = Command::new("powershell.exe");
    configure_hidden(&mut cmd);
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", windows_ps_fetch_script()])
        .env("DUYLONG_FETCH_URL", url)
        .env("DUYLONG_FETCH_OUT", &tmp)
        .env("DUYLONG_FETCH_UA", USER_AGENT)
        .env("DUYLONG_FETCH_ACCEPT", accept.unwrap_or(""))
        .env("DUYLONG_FETCH_TIMEOUT_MS", "30000")
        .env("DUYLONG_FETCH_MAX_BYTES", max_bytes.to_string())
        .env("DUYLONG_REQUIRE_HTTPS", if require_https { "1" } else { "0" })
        .env("DUYLONG_STRICT_HOST", if !allow_custom { "1" } else { "0" });
    let out = cmd.output().map_err(|e| format!("PowerShell fallback failed: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { format!("PowerShell HTTP request failed ({})", out.status) } else { err });
    }
    let bytes = std::fs::read(&tmp).map_err(|e| format!("cannot read fetched response: {e}"))?;
    let _ = std::fs::remove_file(&tmp);
    if bytes.len() > max_bytes {
        return Err(format!("response exceeded {max_bytes} bytes"));
    }
    Ok(bytes)
}

/// Download a release asset to `part_path`, streaming progress callbacks while downloading.
fn http_download_file<F>(url: &str, part_path: &Path, total_hint: Option<u64>, allow_custom: bool, mut on_progress: F) -> Result<(), String>
where
    F: FnMut(u64, Option<u64>),
{
    validate_url(url, allow_custom)?;
    let _ = std::fs::remove_file(part_path);
    let mut cmd = Command::new(curl_binary());
    configure_hidden(&mut cmd);
    cmd.args(["--silent", "--show-error", "--fail", "--location", "--max-redirs", "5", "--connect-timeout", "15", "--max-time", "600"]);
    apply_curl_proto_flags(&mut cmd, url, allow_custom);
    cmd.args(["-H", &format!("User-Agent: {USER_AGENT}")]);
    cmd.arg("-o").arg(part_path);
    cmd.arg("--").arg(url);
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        #[cfg(target_os = "windows")]
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return windows_ps_download_file(url, part_path, total_hint, allow_custom, on_progress);
        }
        Err(e) => return Err(format!("could not launch {}: {e}", curl_binary())),
    };

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut err_buf = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut err_buf);
                }
                if !status.success() {
                    let _ = std::fs::remove_file(part_path);
                    let msg = err_buf.trim();
                    return Err(if msg.is_empty() { format!("download failed ({status})") } else { msg.to_string() });
                }
                let final_size = std::fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
                on_progress(final_size, total_hint.or(Some(final_size)));
                return Ok(());
            }
            Ok(None) => {
                let current_size = std::fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
                on_progress(current_size, total_hint);
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = std::fs::remove_file(part_path);
                return Err(format!("download wait error: {e}"));
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_ps_download_file<F>(url: &str, part_path: &Path, total_hint: Option<u64>, allow_custom: bool, mut on_progress: F) -> Result<(), String>
where
    F: FnMut(u64, Option<u64>),
{
    let require_https = !allow_custom || url.starts_with("https://");
    let mut cmd = Command::new("powershell.exe");
    configure_hidden(&mut cmd);
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", windows_ps_fetch_script()])
        .env("DUYLONG_FETCH_URL", url)
        .env("DUYLONG_FETCH_OUT", part_path)
        .env("DUYLONG_FETCH_UA", USER_AGENT)
        .env("DUYLONG_FETCH_ACCEPT", "")
        .env("DUYLONG_FETCH_TIMEOUT_MS", "600000")
        .env("DUYLONG_FETCH_MAX_BYTES", MAX_DOWNLOAD_BYTES.to_string())
        .env("DUYLONG_REQUIRE_HTTPS", if require_https { "1" } else { "0" })
        .env("DUYLONG_STRICT_HOST", if !allow_custom { "1" } else { "0" })
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("PowerShell download failed to start: {e}"))?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut err_buf = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut err_buf);
                }
                if !status.success() {
                    let _ = std::fs::remove_file(part_path);
                    let msg = err_buf.trim();
                    return Err(if msg.is_empty() { format!("PowerShell download failed ({status})") } else { msg.to_string() });
                }
                let final_size = std::fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
                on_progress(final_size, total_hint.or(Some(final_size)));
                return Ok(());
            }
            Ok(None) => {
                let current_size = std::fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
                on_progress(current_size, total_hint);
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = std::fs::remove_file(part_path);
                return Err(format!("PowerShell download wait error: {e}"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// High-level check and strictly verified download flows
// ---------------------------------------------------------------------------

/// Query `url` for the latest release and return `Some(UpdateInfo)` if newer than `current_version`.
pub fn check_release_at(url: &str, current_version: &str, install_kind: InstallKind, allow_custom: bool) -> Result<Option<UpdateInfo>, String> {
    let body = http_get_bytes(url, Some("application/vnd.github+json"), MAX_JSON_BYTES, allow_custom)?;
    parse_release_json(&body, current_version, install_kind, allow_custom)
}

/// Download `info`'s selected asset into `cache_dir` and strictly verify against `SHA256SUMS.txt`.
///
/// Refuses releases without `SHA256SUMS.txt`, downloads into a PID-unique `.part.<pid>.<seq>` file,
/// deletes `.part` on any failure or checksum mismatch, and renames into place only after verification
/// passes. Returns `(final_path, verified_sha256_hex)`.
pub fn download_release<F>(info: &UpdateInfo, cache_dir: &Path, allow_custom: bool, on_progress: F) -> Result<(PathBuf, String), String>
where
    F: FnMut(u64, Option<u64>),
{
    let asset_url = info.asset_url.as_deref().ok_or("no downloadable package is available for this platform")?;
    let asset_name = info.asset_name.as_deref().ok_or("release asset has no file name")?;
    let safe_name = sanitize_asset_name(asset_name)?;
    let checksums_url = info.checksums_url.as_deref().ok_or("release is missing SHA256SUMS.txt; refusing unverified download")?;

    // Fail-fast: fetch and verify the SHA256SUMS.txt entry BEFORE downloading the installer binary.
    let sum_bytes =
        http_get_bytes(checksums_url, None, MAX_CHECKSUMS_BYTES, allow_custom).map_err(|e| format!("failed to download SHA256SUMS.txt: {e}"))?;
    let sum_text = String::from_utf8_lossy(&sum_bytes);
    let expected = parse_sha256sums(&sum_text, safe_name).ok_or_else(|| format!("SHA256SUMS.txt does not list `{safe_name}`"))?;

    ensure_private_dir(cache_dir)?;

    let seq = TEMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let part_path = cache_dir.join(format!("{safe_name}.part.{}.{seq}", std::process::id()));
    let final_path = cache_dir.join(safe_name);

    http_download_file(asset_url, &part_path, info.asset_size, allow_custom, on_progress)?;

    let actual = match Sha256::hash_file(&part_path) {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_file(&part_path);
            return Err(e);
        }
    };
    if actual != expected {
        let _ = std::fs::remove_file(&part_path);
        return Err(format!("SHA-256 checksum mismatch for `{safe_name}` (expected {expected}, got {actual})"));
    }

    let _ = std::fs::remove_file(&final_path);
    if let Err(e) = std::fs::rename(&part_path, &final_path) {
        let _ = std::fs::remove_file(&part_path);
        return Err(format!("cannot finalize downloaded update: {e}"));
    }
    Ok((final_path, expected))
}

// ---------------------------------------------------------------------------
// Platform self-update execution (with pre-exec SHA-256 re-verification)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "windows", test))]
fn windows_msi_script() -> &'static str {
    r#"param(
    [Parameter(Mandatory=$true)][int]$AppPid,
    [Parameter(Mandatory=$true)][string]$MsiPath,
    [Parameter(Mandatory=$true)][string]$ExePath
)
$ErrorActionPreference = 'SilentlyContinue'
if ($MsiPath -match '["\r\n\x00-\x1f]') { exit 1 }
try { Wait-Process -Id $AppPid -Timeout 30 -ErrorAction SilentlyContinue } catch {}
Start-Sleep -Milliseconds 400
$quotedMsi = '"' + $MsiPath + '"'
$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', $quotedMsi, '/passive', '/norestart') -Wait -PassThru
$code = if ($p) { $p.ExitCode } else { 1 }
if ($code -eq 0 -or $code -eq 3010) {
    if (Test-Path -LiteralPath $ExePath) {
        Start-Process -FilePath $ExePath
    }
}
Remove-Item -LiteralPath $MsiPath -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
"#
}

#[cfg(any(target_os = "windows", test))]
fn validate_portable_exe_name(exe_name: &str) -> Result<&str, String> {
    if exe_name.trim().is_empty()
        || exe_name.trim() == "."
        || exe_name.contains("..")
        || exe_name.contains(['/', '\\', ':'])
        || exe_name.chars().any(char::is_control)
    {
        return Err(format!("invalid portable executable name `{exe_name}`"));
    }
    Ok(exe_name)
}

#[cfg(any(target_os = "windows", test))]
fn windows_portable_script() -> &'static str {
    r#"param(
    [Parameter(Mandatory=$true)][int]$AppPid,
    [Parameter(Mandatory=$true)][string]$ZipPath,
    [Parameter(Mandatory=$true)][string]$TargetDir,
    [Parameter(Mandatory=$true)][string]$ExeName
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($ExeName) -or $ExeName.Trim() -eq '.' -or $ExeName.Contains('..') -or $ExeName -match '[/\\:\x00-\x1f\x7f-\x9f]') {
    if ($PSCommandPath) { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue }
    exit 1
}
try { Wait-Process -Id $AppPid -Timeout 30 -ErrorAction SilentlyContinue } catch {}
Start-Sleep -Milliseconds 400
$stageParent = [IO.Path]::GetDirectoryName($ZipPath)
if (-not $stageParent) { $stageParent = [IO.Path]::GetTempPath() }
$stage = Join-Path $stageParent ("duylong-word-stage-" + [Guid]::NewGuid().ToString('N'))
$backups = @()
$created = @()
try {
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $stage -Force
    $stageFiles = @(Get-ChildItem -LiteralPath $stage -Recurse -File)
    $guiFile = $stageFiles | Where-Object { $_.Name -ieq 'wordcraft.exe' } | Select-Object -First 1
    if (-not $guiFile) {
        $guiFile = $stageFiles | Where-Object { $_.Name -ieq $ExeName } | Select-Object -First 1
    }
    if (-not $guiFile) {
        throw "Portable update archive does not contain wordcraft.exe or $ExeName"
    }
    $srcDir = $guiFile.Directory.FullName
    $isCanonical = ($ExeName -ieq 'wordcraft.exe')
    $ops = @()
    $ops += [PSCustomObject]@{ Src = $guiFile.FullName; Dst = (Join-Path $TargetDir $ExeName) }
    $cliFile = Join-Path $srcDir 'wordcraft-cli.exe'
    if (Test-Path -LiteralPath $cliFile -PathType Leaf) {
        $stem = [IO.Path]::GetFileNameWithoutExtension($ExeName)
        $cliCandidates = if ([string]::IsNullOrWhiteSpace($stem)) {
            @('wordcraft-cli.exe')
        } else {
            @("$stem CLI.exe", "$stem-cli.exe", "${stem}cli.exe", 'wordcraft-cli.exe')
        }
        $seenCli = @{}
        $matchedCli = $false
        foreach ($cand in $cliCandidates) {
            if ([string]::IsNullOrWhiteSpace($cand) -or $cand -ieq $ExeName) { continue }
            $key = $cand.ToLowerInvariant()
            if ($seenCli.ContainsKey($key)) { continue }
            $seenCli[$key] = $true
            $candPath = Join-Path $TargetDir $cand
            if (Test-Path -LiteralPath $candPath -PathType Leaf) {
                $ops += [PSCustomObject]@{ Src = $cliFile; Dst = $candPath }
                $matchedCli = $true
            }
        }
        if (-not $matchedCli -and $isCanonical) {
            $ops += [PSCustomObject]@{ Src = $cliFile; Dst = (Join-Path $TargetDir 'wordcraft-cli.exe') }
        }
    }
    foreach ($item in @(Get-ChildItem -LiteralPath $srcDir -File | Where-Object { $_.Extension -ine '.exe' })) {
        if ($item.Name -ieq $ExeName) { continue }
        $dest = Join-Path $TargetDir $item.Name
        if ($isCanonical -or (Test-Path -LiteralPath $dest -PathType Leaf)) {
            $ops += [PSCustomObject]@{ Src = $item.FullName; Dst = $dest }
        }
    }
    foreach ($op in $ops) {
        if (Test-Path -LiteralPath $op.Dst) {
            $bak = "$($op.Dst).bak"
            $moved = $false
            for ($i = 0; $i -lt 10; $i++) {
                try {
                    if (Test-Path -LiteralPath $bak) {
                        Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue
                    }
                    Move-Item -LiteralPath $op.Dst -Destination $bak -Force
                    $moved = $true
                    break
                } catch {
                    if ($i -eq 9) { throw }
                    Start-Sleep -Milliseconds 300
                }
            }
            if ($moved) {
                $backups += ,@($op.Dst, $bak)
            }
        } else {
            $created += $op.Dst
        }
    }
    foreach ($op in $ops) {
        Copy-Item -LiteralPath $op.Src -Destination $op.Dst -Force
    }
    foreach ($pair in $backups) {
        Remove-Item -LiteralPath $pair[1] -Force -ErrorAction SilentlyContinue
    }
    $backups = @()
    $created = @()
    Remove-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue
    $launch = Join-Path $TargetDir $ExeName
    if (Test-Path -LiteralPath $launch) {
        Start-Process -FilePath $launch
    }
} catch {
    foreach ($pair in $backups) {
        if (Test-Path -LiteralPath $pair[1]) {
            if (Test-Path -LiteralPath $pair[0]) {
                Remove-Item -LiteralPath $pair[0] -Force -ErrorAction SilentlyContinue
            }
            Move-Item -LiteralPath $pair[1] -Destination $pair[0] -Force -ErrorAction SilentlyContinue
        }
    }
    foreach ($path in $created) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
    }
    exit 1
} finally {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($PSCommandPath) {
        Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
    }
}
"#
}

/// Re-verify `file`'s SHA-256 against `expected_sha256` immediately before install (TOCTOU defense).
pub fn verify_before_install(file: &Path, expected_sha256: &str) -> Result<(), String> {
    if !file.is_file() {
        return Err("downloaded update file is missing".into());
    }
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("missing valid expected SHA-256 digest before install".into());
    }
    let actual = Sha256::hash_file(file)?;
    if actual != expected {
        return Err(format!("pre-install SHA-256 verification failed (expected {expected}, got {actual})"));
    }
    Ok(())
}

/// Apply the downloaded update according to [`UpdateInfo::install_kind`], re-verifying SHA-256 first.
///
/// Returns `Ok(true)` if the running app should quit cleanly so the update can take effect.
pub fn apply_update_native(info: &UpdateInfo, file: &Path, expected_sha256: &str) -> Result<bool, String> {
    verify_before_install(file, expected_sha256)?;
    match info.install_kind {
        InstallKind::WindowsMsi => apply_windows_msi(file),
        InstallKind::WindowsPortable => apply_windows_portable(file),
        InstallKind::MacOsDmg => apply_macos_dmg(file),
        InstallKind::LinuxAppImage => apply_linux_appimage(file),
        InstallKind::LinuxManual => apply_linux_manual(file),
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_msi(file: &Path) -> Result<bool, String> {
    use std::os::windows::process::CommandExt;
    let msi_str = file.to_str().ok_or("MSI path is not valid UTF-8")?;
    if msi_str.contains('"') || msi_str.chars().any(char::is_control) {
        return Err("MSI path contains disallowed quote or control characters".into());
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))?;
    let seq = TEMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let script_path = update_cache_dir()?.join(format!("duylong-msi-update-{}-{seq}.ps1", std::process::id()));
    std::fs::write(&script_path, windows_msi_script()).map_err(|e| format!("cannot write update helper script: {e}"))?;
    let spawned = Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"])
        .arg(&script_path)
        .arg("-AppPid")
        .arg(std::process::id().to_string())
        .arg("-MsiPath")
        .arg(file)
        .arg("-ExePath")
        .arg(&exe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Err(e) = spawned {
        let _ = std::fs::remove_file(&script_path);
        return Err(format!("cannot launch Windows Installer helper: {e}"));
    }
    Ok(true)
}

#[cfg(not(target_os = "windows"))]
fn apply_windows_msi(_file: &Path) -> Result<bool, String> {
    Err("Windows MSI installer is only supported on Windows".into())
}

#[cfg(target_os = "windows")]
fn apply_windows_portable(file: &Path) -> Result<bool, String> {
    use std::os::windows::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))?;
    let target_dir = exe.parent().ok_or("cannot determine installation folder")?;
    let exe_name = exe.file_name().and_then(|n| n.to_str()).unwrap_or("wordcraft.exe");
    let exe_name = validate_portable_exe_name(exe_name)?;
    let seq = TEMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let script_path = update_cache_dir()?.join(format!("duylong-portable-update-{}-{seq}.ps1", std::process::id()));
    std::fs::write(&script_path, windows_portable_script()).map_err(|e| format!("cannot write portable update helper: {e}"))?;
    let spawned = Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"])
        .arg(&script_path)
        .arg("-AppPid")
        .arg(std::process::id().to_string())
        .arg("-ZipPath")
        .arg(file)
        .arg("-TargetDir")
        .arg(target_dir)
        .arg("-ExeName")
        .arg(exe_name)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Err(e) = spawned {
        let _ = std::fs::remove_file(&script_path);
        return Err(format!("cannot launch portable update helper: {e}"));
    }
    Ok(true)
}

#[cfg(not(target_os = "windows"))]
fn apply_windows_portable(_file: &Path) -> Result<bool, String> {
    Err("Windows portable updater is only supported on Windows".into())
}

#[cfg(target_os = "macos")]
fn apply_macos_dmg(file: &Path) -> Result<bool, String> {
    Command::new("/usr/bin/open")
        .arg(file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot open DMG package: {e}"))?;
    Ok(false)
}

#[cfg(not(target_os = "macos"))]
fn apply_macos_dmg(_file: &Path) -> Result<bool, String> {
    Err("macOS DMG installer is only supported on macOS".into())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn apply_linux_appimage(file: &Path) -> Result<bool, String> {
    use std::os::unix::fs::PermissionsExt;
    let appimage = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()).ok_or("APPIMAGE environment variable is not set")?;
    let target = PathBuf::from(appimage);
    let parent = target.parent().ok_or("AppImage has no parent directory")?;
    let file_name = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "wordcraft.AppImage".into());
    let staged = parent.join(format!(".{file_name}.{}.new", std::process::id()));
    std::fs::copy(file, &staged).map_err(|e| format!("cannot stage new AppImage: {e}"))?;
    if let Err(e) = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)) {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("cannot mark AppImage executable: {e}"));
    }
    if let Err(e) = std::fs::rename(&staged, &target) {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("cannot replace AppImage atomically: {e}"));
    }
    let _ = std::fs::remove_file(file);
    Command::new(&target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("AppImage updated, but relaunch failed: {e}"))?;
    Ok(true)
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
fn apply_linux_appimage(_file: &Path) -> Result<bool, String> {
    Err("Linux AppImage swap is only supported on Linux".into())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn apply_linux_manual(file: &Path) -> Result<bool, String> {
    Command::new("xdg-open")
        .arg(file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot open update file with xdg-open: {e}"))?;
    Ok(false)
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
fn apply_linux_manual(_file: &Path) -> Result<bool, String> {
    Err("Linux manual update opener is only supported on Linux".into())
}

// ---------------------------------------------------------------------------
// Tests (100% offline: SemVer, NIST SHA-256, URL security, local TcpListener)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn semver_parsing_and_precedence() {
        assert!(is_newer("v0.10.0", "0.9.0"));
        assert!(is_newer("V1.0.0", "v0.9.9"));
        assert!(is_newer("0.9.1", "0.9.0"));
        assert!(!is_newer("v0.9.0", "0.9.0"));
        assert!(!is_newer("0.8.9", "0.9.0"));

        // SemVer 2.0.0 prerelease precedence: stable > rc > beta.11 > beta.2 > alpha.
        assert!(is_newer("1.0.0", "1.0.0-rc.1"));
        assert!(!is_newer("1.0.0-rc.1", "1.0.0"));
        assert!(is_newer("1.0.0-rc.1", "1.0.0-beta.11"));
        assert!(is_newer("1.0.0-beta.11", "1.0.0-beta.2"));
        assert!(is_newer("1.0.0-alpha.beta", "1.0.0-alpha.1"));
        assert!(is_newer("0.10.0-rc.1", "0.9.0"));
        // Build metadata is ignored for precedence.
        assert!(!is_newer("0.9.0+20261025", "0.9.0"));
        // Invalid SemVer / invalid prerelease characters & leading zero numeric prerelease rejected.
        assert!(SemVer::parse("not-a-version").is_none());
        assert!(SemVer::parse("1.2.3-").is_none());
        assert!(SemVer::parse("1.2.3-a..b").is_none());
        assert!(SemVer::parse("1.2.3-rc_1").is_none());
        assert!(SemVer::parse("1.2.3-01").is_none());
        assert!(SemVer::parse("1.2.3-rc-1.0").is_some());
    }

    #[test]
    fn nist_fips_180_4_sha256_vectors() {
        let hash = |input: &[u8]| {
            let mut h = Sha256::new();
            h.update(input);
            Sha256::hex(&h.finalize())
        };
        assert_eq!(hash(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hash(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            hash(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Streaming 1,000,000 'a' bytes in irregular chunks across block boundaries.
        let mut streaming = Sha256::new();
        let chunk = [b'a'; 137];
        let mut remaining = 1_000_000usize;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            streaming.update(&chunk[..n]);
            remaining -= n;
        }
        assert_eq!(Sha256::hex(&streaming.finalize()), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    #[test]
    fn sha256sums_parser_skips_malformed_lines_and_handles_standard_formats() {
        let h1 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let h2 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        // Include UTF-8 BOM and a single-token junk line BEFORE valid hashes to verify BOM strip + `continue`.
        let sums = format!(
            "\u{feff}# comment\nsingle_token_junk\n{h1}  wordcraft-0.10.0-windows-x64.msi\n{h2} *./dist/wordcraft-0.10.0-windows-x64-portable.zip\ninvalid line\n"
        );
        assert_eq!(parse_sha256sums(&sums, "wordcraft-0.10.0-windows-x64.msi").as_deref(), Some(h1));
        assert_eq!(parse_sha256sums(&sums, "wordcraft-0.10.0-windows-x64-portable.zip").as_deref(), Some(h2.to_ascii_lowercase().as_str()));
        // BOM directly on the first hash line also parses cleanly.
        assert_eq!(parse_sha256sums(&format!("\u{feff}{h1}  app.msi\n"), "app.msi").as_deref(), Some(h1));
        assert!(parse_sha256sums(&sums, "missing.msi").is_none());
    }

    #[test]
    fn url_allowlist_ipv6_sanitization_and_path_prefix_checks() {
        // Production mode (`allow_custom == false`): strict HTTPS + GitHub hosts only.
        assert!(validate_url(DEFAULT_RELEASE_URL, false).is_ok());
        assert!(validate_url("https://github.com/Long2902/wordcraft/releases/download/v0.10.0/app.msi", false).is_ok());
        assert!(validate_url("https://objects.githubusercontent.com/github-production-release-asset/123", false).is_ok());
        assert!(validate_url("https://release-assets.githubusercontent.com/abc", false).is_ok());
        assert!(validate_url("https://github-releases.githubusercontent.com/abc", false).is_ok());
        assert!(validate_url("https://api.github.com:443/repos/Long2902/wordcraft/releases/latest", false).is_ok());

        for bad in [
            "http://api.github.com/repos/Long2902/wordcraft/releases/latest",
            "https://evil.com/release.json",
            "https://raw.githubusercontent.com/attacker/repo/main/payload.msi",
            "https://attacker.githubusercontent.com/payload.msi",
            "https://evilgithubusercontent.com/payload.msi",
            "https://github.com.evil.com/payload.msi",
            "https://github.com@evil.com/payload.msi",
            "https://api.github.com:8443/repos/Long2902/wordcraft/releases/latest",
            "https://[::1]/latest",
            "https://[::1]garbage/latest",
            "file:///etc/passwd",
            "https://github.com/a b",
            "https://github.com/a\nEvil: header",
            "https://.githubusercontent.com/x",
            "",
        ] {
            assert!(validate_url(bad, false).is_err(), "must reject {bad:?}");
        }

        // Custom override mode (`allow_custom == true`): allows localhost IPv4/IPv6 HTTP, still rejects IPv6 garbage.
        assert!(validate_url("http://127.0.0.1:18080/latest", true).is_ok());
        assert!(validate_url("http://[::1]:18080/latest", true).is_ok());
        assert!(validate_url("http://[::1]evil/latest", true).is_err());
        assert!(validate_url("http://[::1]:bad/latest", true).is_err());
        assert!(validate_url("http://[::1/latest", true).is_err());
        assert!(validate_url("file:///tmp/x", true).is_err());
        assert!(validate_url("http://127.0.0.1/bad url", true).is_err());

        // Path traversal / unsafe asset names are rejected.
        assert!(sanitize_asset_name("wordcraft-0.10.0-windows-x64.msi").is_ok());
        for bad_name in ["", ".", "..", "../evil.msi", "a/b.msi", "a\\b.msi", "C:evil.msi", "bad\0name"] {
            assert!(sanitize_asset_name(bad_name).is_err(), "must reject {bad_name:?}");
        }

        // Component-aware Program Files prefix check rejects sibling prefixes like `Program Files Evil`.
        assert!(path_starts_with_ci(Path::new("/Program Files/DuyLong Word/wordcraft.exe"), Path::new("/program files")));
        assert!(!path_starts_with_ci(Path::new("/Program Files Evil/wordcraft.exe"), Path::new("/Program Files")));
    }

    #[test]
    fn release_json_ignores_drafts_and_selects_platform_assets() {
        let draft = br#"{"draft":true,"tag_name":"v9.9.9","html_url":"https://github.com/Long2902/wordcraft/releases/tag/v9.9.9","assets":[]}"#;
        assert!(parse_release_json(draft, "0.9.0", InstallKind::WindowsMsi, false).unwrap().is_none());

        let payload = br#"{
            "draft": false,
            "tag_name": "v0.10.0",
            "html_url": "https://github.com/Long2902/wordcraft/releases/tag/v0.10.0",
            "body": "Notes",
            "assets": [
                {"name": "wordcraft-0.10.0-windows-x64.msi", "browser_download_url": "https://github.com/Long2902/wordcraft/releases/download/v0.10.0/wordcraft-0.10.0-windows-x64.msi", "size": 1234},
                {"name": "wordcraft-0.10.0-windows-x64-portable.zip", "browser_download_url": "https://github.com/Long2902/wordcraft/releases/download/v0.10.0/wordcraft-0.10.0-windows-x64-portable.zip", "size": 5678},
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/Long2902/wordcraft/releases/download/v0.10.0/SHA256SUMS.txt", "size": 200}
            ]
        }"#;
        let msi = parse_release_json(payload, "0.9.0", InstallKind::WindowsMsi, false).unwrap().unwrap();
        assert_eq!(msi.version, "0.10.0");
        assert_eq!(msi.asset_name.as_deref(), Some("wordcraft-0.10.0-windows-x64.msi"));
        assert!(msi.checksums_url.is_some());

        let zip = parse_release_json(payload, "0.9.0", InstallKind::WindowsPortable, false).unwrap().unwrap();
        assert_eq!(zip.asset_name.as_deref(), Some("wordcraft-0.10.0-windows-x64-portable.zip"));

        // Wrong-architecture MSI/DMG must NOT be selected via fallback; universal DMG still matches.
        let arm_only = vec![
            ReleaseAsset { name: "wordcraft-0.10.0-windows-arm64.msi".into(), url: "https://github.com/a".into(), size: None },
            ReleaseAsset { name: "wordcraft-0.10.0-macos-arm64.dmg".into(), url: "https://github.com/b".into(), size: None },
        ];
        assert!(select_asset(&arm_only, InstallKind::WindowsMsi, &["x64", "x86_64"]).0.is_none());
        assert!(select_asset(&arm_only, InstallKind::MacOsDmg, &["x64", "x86_64"]).0.is_none());
        let univ_dmg = vec![ReleaseAsset { name: "wordcraft-0.10.0-macos-universal.dmg".into(), url: "https://github.com/u".into(), size: None }];
        assert!(select_asset(&univ_dmg, InstallKind::MacOsDmg, &["x64", "x86_64"]).0.is_some());

        // Windows MSI script quotes `$MsiPath` and waits via Start-Process -Wait -PassThru (safe across UAC and spaces).
        assert!(windows_msi_script().contains("$quotedMsi = '\"' + $MsiPath + '\"'"));
        assert!(windows_msi_script().contains("-Wait -PassThru"));
        assert!(windows_portable_script().contains(".bak"));
        let ps_fetch = windows_ps_fetch_script();
        assert!(ps_fetch.contains("Blocked non-HTTPS redirect"));
        assert!(ps_fetch.contains("DUYLONG_STRICT_HOST"));
        assert!(ps_fetch.contains("UserInfo"));
        assert!(ps_fetch.contains("$uri.Port -ne 443"));
        assert!(ps_fetch.contains("DUYLONG_FETCH_MAX_BYTES"));
    }

    #[test]
    fn windows_portable_script_supports_renamed_executables_and_rollback() {
        // Rust-side portable exe name validation allows spaces/brackets/Unicode and rejects traversal/control chars.
        for good in ["wordcraft.exe", "Duy Long Word.exe", "Duy Long Word [2026].exe", "Duy Long Văn Bản.exe"] {
            assert_eq!(validate_portable_exe_name(good).unwrap(), good);
        }
        for bad in [
            "",
            "   ",
            ".",
            "..",
            "../wordcraft.exe",
            "a..b.exe",
            "sub/wordcraft.exe",
            "sub\\wordcraft.exe",
            "C:wordcraft.exe",
            "a\0b.exe",
            "a\nb.exe",
        ] {
            assert!(validate_portable_exe_name(bad).is_err(), "must reject {bad:?}");
        }

        let script = windows_portable_script();
        assert!(script.is_ascii(), "portable script must stay pure ASCII for Windows PowerShell 5.1");
        assert!(script.contains("$ErrorActionPreference = 'Stop'"));
        assert!(script.contains("[int]$AppPid"));
        assert!(script.contains("[string]$ZipPath"));
        assert!(script.contains("[string]$TargetDir"));
        assert!(script.contains("[string]$ExeName"));

        // Rejects invalid $ExeName before touching files.
        assert!(script.contains("[string]::IsNullOrWhiteSpace($ExeName)"));
        assert!(script.contains("$ExeName.Contains('..')"));

        // Locates canonical wordcraft.exe first, then falls back to $ExeName.
        let canonical_idx = script.find("$_.Name -ieq 'wordcraft.exe'").expect("canonical GUI lookup");
        let fallback_idx = script.find("$_.Name -ieq $ExeName").expect("fallback GUI lookup");
        assert!(canonical_idx < fallback_idx, "must search canonical wordcraft.exe before $ExeName fallback");

        // Copies GUI binary into exact running $ExeName and handles renamed CLI candidates.
        assert!(script.contains("Join-Path $TargetDir $ExeName"));
        assert!(script.contains("'wordcraft-cli.exe'"));
        assert!(script.contains("\"$stem CLI.exe\""));
        assert!(script.contains("\"$stem-cli.exe\""));
        assert!(script.contains("\"${stem}cli.exe\""));
        assert!(script.contains("$_.Extension -ine '.exe'"));

        // Every file cmdlet uses -LiteralPath (never wildcard -Path) so spaces and `[` `]` are safe.
        assert!(script.contains("Expand-Archive -LiteralPath $ZipPath"));
        assert!(script.contains("Get-ChildItem -LiteralPath"));
        assert!(script.contains("Test-Path -LiteralPath"));
        assert!(script.contains("Move-Item -LiteralPath"));
        assert!(script.contains("Copy-Item -LiteralPath"));
        assert!(script.contains("Remove-Item -LiteralPath"));
        assert!(!script.contains(" -Path "), "portable script must use -LiteralPath instead of -Path");

        // Atomic backup, retry on transient locks, rollback of backups + created files, and relaunch.
        assert!(script.contains("$bak = \"$($op.Dst).bak\""));
        assert!(script.contains("Start-Sleep -Milliseconds 300"));
        assert!(script.contains("$backups += ,@($op.Dst, $bak)"));
        assert!(script.contains("$created += $op.Dst"));
        assert!(script.contains("foreach ($path in $created)"));
        assert!(script.contains("Start-Process -FilePath $launch"));
    }

    /// Spawn a local HTTP server on 127.0.0.1:0 mapping paths to (status, body).
    fn serve_local(routes: Vec<(String, &'static str, Vec<u8>)>, expected_requests: usize) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for _ in 0..expected_requests {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req = [0u8; 4096];
                let n = stream.read(&mut req).unwrap_or(0);
                let first_line = String::from_utf8_lossy(&req[..n]).lines().next().unwrap_or("").to_string();
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| p == path)
                    .map(|(_, s, b)| (*s, b.as_slice()))
                    .unwrap_or(("404 Not Found", b"not found".as_slice()));
                let header = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn offline_local_http_check_verified_download_tamper_and_missing_checksum_rejection() {
        let payload_bytes = b"DuyLong Word synthetic installer bytes 0123456789".to_vec();
        let mut h = Sha256::new();
        h.update(&payload_bytes);
        let good_hash = Sha256::hex(&h.finalize());
        let bad_hash = "0".repeat(64);
        let asset_name = "wordcraft-0.10.0-windows-x64.msi";

        let dir = std::env::temp_dir().join(format!("duylong-updater-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // 1) Valid check + download + SHA-256 verification + pre-install re-verification.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let release_json = serde_json::json!({
            "draft": false,
            "tag_name": "v0.10.0",
            "html_url": format!("{base}/release"),
            "body": "Ghi chú tiếng Việt",
            "assets": [
                {
                    "name": asset_name,
                    "browser_download_url": format!("{base}/files/{asset_name}"),
                    "size": payload_bytes.len()
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("{base}/files/SHA256SUMS.txt"),
                    "size": 120
                }
            ]
        })
        .to_string()
        .into_bytes();
        let sums_good = format!("{good_hash}  {asset_name}\n").into_bytes();
        let payload_clone = payload_bytes.clone();
        let server = std::thread::spawn(move || {
            let routes = [
                ("/latest".to_string(), "200 OK", release_json),
                (format!("/files/{asset_name}"), "200 OK", payload_clone),
                ("/files/SHA256SUMS.txt".to_string(), "200 OK", sums_good),
            ];
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req = [0u8; 4096];
                let n = stream.read(&mut req).unwrap_or(0);
                let first_line = String::from_utf8_lossy(&req[..n]).lines().next().unwrap_or("").to_string();
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| p == path)
                    .map(|(_, s, b)| (*s, b.as_slice()))
                    .unwrap_or(("404 Not Found", b"not found".as_slice()));
                let header = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });

        let info = check_release_at(&format!("{base}/latest"), "0.9.0", InstallKind::WindowsMsi, true).unwrap().unwrap();
        assert_eq!(info.version, "0.10.0");
        assert_eq!(info.notes, "Ghi chú tiếng Việt");
        let mut saw_progress = false;
        let (downloaded, verified_hash) = download_release(&info, &dir, true, |done, _| {
            if done > 0 {
                saw_progress = true;
            }
        })
        .unwrap();
        server.join().unwrap();

        assert!(saw_progress);
        assert_eq!(verified_hash, good_hash);
        assert_eq!(std::fs::read(&downloaded).unwrap(), payload_bytes);
        assert!(verify_before_install(&downloaded, &verified_hash).is_ok());

        // Pre-install TOCTOU check MUST reject a file tampered with after download!
        std::fs::write(&downloaded, b"tampered bytes").unwrap();
        let tamper_err = verify_before_install(&downloaded, &verified_hash).unwrap_err();
        assert!(tamper_err.contains("pre-install SHA-256 verification failed"), "{tamper_err}");

        // 2) Missing SHA256SUMS.txt MUST be refused strictly (no unverified downloads).
        let no_sum_info = UpdateInfo { checksums_url: None, ..info.clone() };
        let no_sum_err = download_release(&no_sum_info, &dir, true, |_, _| {}).unwrap_err();
        assert!(no_sum_err.contains("SHA256SUMS.txt"), "{no_sum_err}");

        // 3) Checksum mismatch MUST fail and delete `.part.*`.
        let bad_dir = dir.join("mismatch");
        let (bad_base, bad_server) = serve_local(
            vec![
                (format!("/files/{asset_name}"), "200 OK", payload_bytes),
                ("/files/SHA256SUMS.txt".to_string(), "200 OK", format!("{bad_hash}  {asset_name}\n").into_bytes()),
            ],
            2,
        );
        let bad_info = UpdateInfo {
            asset_url: Some(format!("{bad_base}/files/{asset_name}")),
            checksums_url: Some(format!("{bad_base}/files/SHA256SUMS.txt")),
            ..info
        };
        let err = download_release(&bad_info, &bad_dir, true, |_, _| {}).unwrap_err();
        bad_server.join().unwrap();
        assert!(err.contains("checksum mismatch"), "{err}");
        let leftovers: Vec<_> = std::fs::read_dir(&bad_dir).unwrap().flatten().collect();
        assert!(leftovers.is_empty(), "no .part or final files may remain on checksum mismatch: {leftovers:?}");

        // 4) Fail-fast: if SHA256SUMS.txt doesn't list the asset, fail BEFORE requesting the installer binary.
        let ff_dir = dir.join("failfast");
        let (ff_base, ff_server) =
            serve_local(vec![("/files/SHA256SUMS.txt".to_string(), "200 OK", format!("{good_hash}  other.msi\n").into_bytes())], 1);
        let ff_info = UpdateInfo {
            asset_url: Some(format!("{ff_base}/files/{asset_name}")),
            checksums_url: Some(format!("{ff_base}/files/SHA256SUMS.txt")),
            ..bad_info.clone()
        };
        let ff_err = download_release(&ff_info, &ff_dir, true, |_, _| {}).unwrap_err();
        ff_server.join().unwrap();
        assert!(ff_err.contains("does not list"), "{ff_err}");
        assert!(!ff_dir.exists(), "must not even create cache dir or download binary when checksum entry is missing");

        // 5) Streaming `http_get_bytes` rejects oversized responses without buffering unbounded data.
        let (big_base, big_server) = serve_local(vec![("/big".to_string(), "200 OK", vec![b'x'; 2048])], 1);
        let big_err = http_get_bytes(&format!("{big_base}/big"), None, 512, true).unwrap_err();
        big_server.join().unwrap();
        assert!(big_err.contains("exceeded 512 bytes"), "{big_err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
