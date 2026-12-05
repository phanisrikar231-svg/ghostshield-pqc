//! Direct cross-platform integration with standard open-source networking tools:
//! - Linux: `wg`, `wg-quick`, `nft` (nftables), `resolvectl` / `/etc/resolv.conf`, `ip`, `curl`, and `pkexec`.
//! - Windows: WireGuard for Windows (`wireguard.exe` / `wg.exe`), `sc` tunnel service status, `netsh` DNS inspection, and `curl.exe`.
//! - macOS: WireGuard macOS app (`/Applications/WireGuard.app`) / Homebrew `wg` & `wg-quick`, `scutil --dns` / `/etc/resolv.conf`, and `curl`.
//!
//! Design goals:
//!   - Compile cleanly across `linux`, `windows`, and `macos` using `#[cfg(target_os = ...)]`.
//!   - Never prompt for elevated privileges unless the user explicitly applies or removes a
//!     system-level WireGuard tunnel or Linux nftables firewall policy.
//!   - Never concatenate user strings into shell commands; pass staged file paths strictly via
//!     positional arguments.
//!   - Show calm, plain-English status messages tailored to each operating system.

use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

pub const WG_INTERFACE_NAME: &str = "wg0";
pub const NFT_TABLE_NAME: &str = "ghostshield_pqc";

#[derive(Debug, Error)]
pub enum SystemToolError {
    #[error("{0}")]
    UserFacing(String),
    #[error("Could not write local configuration file: {0}")]
    Io(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolBinaryInfo {
    pub name: String,
    pub installed: bool,
    pub path: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemDnsSummary {
    pub resolvectl_available: bool,
    pub active_servers: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemToolsStatus {
    pub platform: String,
    pub platform_label: String,
    pub wg: ToolBinaryInfo,
    pub wg_quick: ToolBinaryInfo,
    pub wireguard_app: ToolBinaryInfo,
    pub nft: ToolBinaryInfo,
    pub resolvectl: ToolBinaryInfo,
    pub pkexec: ToolBinaryInfo,
    pub curl: ToolBinaryInfo,
    pub wireguard_ready: bool,
    pub firewall_ready: bool,
    pub can_auto_connect_tunnel: bool,
    pub can_auto_apply_firewall: bool,
    pub tunnel_action_label: String,
    pub firewall_summary: String,
    pub tunnel_interface_up: bool,
    pub dns: SystemDnsSummary,
    pub plain_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemActionResult {
    pub ok: bool,
    pub active: bool,
    pub title: String,
    pub message: String,
    pub staged_path: Option<String>,
}

/// Spawn a subprocess without flashing a console window on Windows GUI builds.
fn silent_command<S: AsRef<OsStr>>(program: S) -> Command {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new(program)
    }
}

/// Atomically write a private config/state file with `0600` permissions on Unix and
/// safe existing-file replacement on Windows.
pub fn atomic_write_private(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ghostshield");
    let tmp = path.with_file_name(format!(".{file_name}.tmp"));
    fs::write(&tmp, contents).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            #[cfg(target_os = "windows")]
            {
                let _ = fs::remove_file(path);
                if fs::rename(&tmp, path).is_ok() {
                    return Ok(());
                }
            }
            let _ = fs::remove_file(&tmp);
            Err(first_err.to_string())
        }
    }
}

fn find_binary(name: &str) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let candidates: Vec<String> = if name.ends_with(".exe") {
        vec![name.to_string()]
    } else {
        vec![format!("{name}.exe"), name.to_string()]
    };
    #[cfg(not(target_os = "windows"))]
    let candidates: Vec<String> = vec![name.to_string()];

    #[cfg(target_os = "windows")]
    let mut search_dirs: Vec<PathBuf> = vec![
        PathBuf::from(r"C:\Program Files\WireGuard"),
        PathBuf::from(r"C:\Program Files (x86)\WireGuard"),
        PathBuf::from(r"C:\Windows\System32"),
    ];
    #[cfg(target_os = "windows")]
    {
        if let Ok(pf) = env::var("ProgramFiles") {
            let p = PathBuf::from(pf).join("WireGuard");
            if !search_dirs.contains(&p) {
                search_dirs.insert(0, p);
            }
        }
    }
    #[cfg(target_os = "macos")]
    let search_dirs: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/sbin"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
    ];
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let search_dirs: Vec<PathBuf> = vec![
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/sbin"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/local/sbin"),
    ];

    for dir in &search_dirs {
        for bin in &candidates {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            for bin in &candidates {
                let candidate = dir.join(bin);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn read_tool_version(path: &Path, flag: &str) -> Option<String> {
    let output = silent_command(path).arg(flag).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let first = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    Some(first.to_string())
}

fn probe_tool(name: &str, version_flag: &str) -> ToolBinaryInfo {
    match find_binary(name) {
        Some(path) => {
            let version = read_tool_version(&path, version_flag);
            ToolBinaryInfo {
                name: name.to_string(),
                installed: true,
                path: Some(path.display().to_string()),
                version,
            }
        }
        None => ToolBinaryInfo {
            name: name.to_string(),
            installed: false,
            path: None,
            version: None,
        },
    }
}

/// Detect the primary WireGuard client app/tool appropriate for each operating system.
fn detect_wireguard_app(wg_quick: &ToolBinaryInfo) -> ToolBinaryInfo {
    #[cfg(target_os = "windows")]
    {
        let _ = wg_quick;
        match find_binary("wireguard") {
            Some(path) => ToolBinaryInfo {
                name: "WireGuard for Windows".into(),
                installed: true,
                path: Some(path.display().to_string()),
                version: Some("Installed".into()),
            },
            None => ToolBinaryInfo {
                name: "WireGuard for Windows".into(),
                installed: false,
                path: None,
                version: None,
            },
        }
    }

    #[cfg(target_os = "macos")]
    {
        let app_paths = [
            PathBuf::from("/Applications/WireGuard.app"),
            env::var("HOME")
                .map(|h| PathBuf::from(h).join("Applications").join("WireGuard.app"))
                .unwrap_or_default(),
        ];
        for app_path in app_paths {
            if !app_path.as_os_str().is_empty() && app_path.exists() {
                return ToolBinaryInfo {
                    name: "WireGuard for macOS".into(),
                    installed: true,
                    path: Some(app_path.display().to_string()),
                    version: Some("App Store / Desktop App".into()),
                };
            }
        }
        if wg_quick.installed {
            return ToolBinaryInfo {
                name: "WireGuard CLI (wg-quick)".into(),
                installed: true,
                path: wg_quick.path.clone(),
                version: wg_quick.version.clone(),
            };
        }
        ToolBinaryInfo {
            name: "WireGuard for macOS".into(),
            installed: false,
            path: None,
            version: None,
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        ToolBinaryInfo {
            name: "wg-quick".into(),
            installed: wg_quick.installed,
            path: wg_quick.path.clone(),
            version: wg_quick.version.clone(),
        }
    }
}

/// Parse `nameserver <ip>` lines from `/etc/resolv.conf`.
pub fn parse_resolv_conf_nameservers(contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip) = parts.next() {
                let s = ip.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out.truncate(4);
    out
}

/// Parse IPv4/IPv6 DNS server addresses from Windows `netsh interface ip show dnsservers` output.
pub fn parse_windows_netsh_dns(contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in contents.lines() {
        for raw_token in line.split_whitespace() {
            let cleaned = raw_token.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
            if let Ok(ip) = cleaned.parse::<IpAddr>() {
                let s = ip.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out.truncate(4);
    out
}

/// Parse `nameserver[N] : <ip>` lines from macOS `scutil --dns` output.
pub fn parse_macos_scutil_dns(contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("nameserver[") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let candidate = rhs.trim();
                if let Ok(ip) = candidate.parse::<IpAddr>() {
                    let s = ip.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
    }
    out.truncate(4);
    out
}

/// Unprivileged check of whether the WireGuard `wg0` interface is currently active.
pub fn is_wg_interface_up(interface_name: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        let sys_path = Path::new("/sys/class/net").join(interface_name);
        if sys_path.exists() {
            return true;
        }
        if let Some(ip_bin) = find_binary("ip") {
            if let Ok(out) = silent_command(ip_bin)
                .args(["link", "show", interface_name])
                .output()
            {
                return out.status.success();
            }
        }
        false
    }

    #[cfg(target_os = "macos")]
    {
        let run_file = Path::new("/var/run/wireguard").join(format!("{interface_name}.name"));
        if run_file.exists() {
            return true;
        }
        if let Some(wg_bin) = find_binary("wg") {
            if let Ok(out) = silent_command(wg_bin).args(["show", "interfaces"]).output() {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout);
                    return !s.trim().is_empty();
                }
            }
        }
        false
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = silent_command("sc")
            .args(["query", &format!("WireGuardTunnel${interface_name}")])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("RUNNING") {
                return true;
            }
        }
        if let Some(wg_bin) = find_binary("wg") {
            if let Ok(out) = silent_command(wg_bin).args(["show", "interfaces"]).output() {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout);
                    return s.split_whitespace().any(|name| name.eq_ignore_ascii_case(interface_name));
                }
            }
        }
        false
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = interface_name;
        false
    }
}

/// Unprivileged cross-platform inspection of active system DNS servers.
pub fn inspect_system_dns() -> SystemDnsSummary {
    #[cfg(target_os = "linux")]
    {
        let has_resolvectl = find_binary("resolvectl").is_some();
        if let Some(bin) = find_binary("resolvectl") {
            if let Ok(output) = silent_command(bin).arg("dns").output() {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    let mut servers = Vec::new();
                    for line in text.lines() {
                        if let Some((_, rhs)) = line.split_once(':') {
                            for token in rhs.split_whitespace() {
                                if !token.is_empty() && !servers.contains(&token.to_string()) {
                                    servers.push(token.to_string());
                                }
                            }
                        }
                    }
                    servers.truncate(4);
                    if !servers.is_empty() {
                        return SystemDnsSummary {
                            resolvectl_available: true,
                            summary: format!("System DNS: {}", servers.join(", ")),
                            active_servers: servers,
                        };
                    }
                }
            }
        }
        if let Ok(contents) = fs::read_to_string("/etc/resolv.conf") {
            let servers = parse_resolv_conf_nameservers(&contents);
            if !servers.is_empty() {
                return SystemDnsSummary {
                    resolvectl_available: has_resolvectl,
                    summary: format!("System DNS: {}", servers.join(", ")),
                    active_servers: servers,
                };
            }
        }
        SystemDnsSummary {
            resolvectl_available: has_resolvectl,
            active_servers: Vec::new(),
            summary: "Using GhostShield encrypted DNS settings.".into(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(bin) = find_binary("scutil") {
            if let Ok(output) = silent_command(bin).arg("--dns").output() {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    let servers = parse_macos_scutil_dns(&text);
                    if !servers.is_empty() {
                        return SystemDnsSummary {
                            resolvectl_available: false,
                            summary: format!("macOS DNS: {}", servers.join(", ")),
                            active_servers: servers,
                        };
                    }
                }
            }
        }
        if let Ok(contents) = fs::read_to_string("/etc/resolv.conf") {
            let servers = parse_resolv_conf_nameservers(&contents);
            if !servers.is_empty() {
                return SystemDnsSummary {
                    resolvectl_available: false,
                    summary: format!("macOS DNS: {}", servers.join(", ")),
                    active_servers: servers,
                };
            }
        }
        SystemDnsSummary {
            resolvectl_available: false,
            active_servers: Vec::new(),
            summary: "Using GhostShield encrypted DNS settings.".into(),
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(netsh) = find_binary("netsh") {
            if let Ok(output) = silent_command(netsh)
                .args(["interface", "ip", "show", "dnsservers"])
                .output()
            {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    let servers = parse_windows_netsh_dns(&text);
                    if !servers.is_empty() {
                        return SystemDnsSummary {
                            resolvectl_available: false,
                            summary: format!("Windows DNS: {}", servers.join(", ")),
                            active_servers: servers,
                        };
                    }
                }
            }
        }
        SystemDnsSummary {
            resolvectl_available: false,
            active_servers: Vec::new(),
            summary: "Using GhostShield encrypted DNS settings.".into(),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        SystemDnsSummary {
            resolvectl_available: false,
            active_servers: Vec::new(),
            summary: "Using GhostShield encrypted DNS settings.".into(),
        }
    }
}

/// Build calm, non-technical status strings for Linux, Windows, and macOS.
pub fn build_plain_tools_summary(
    platform: &str,
    tunnel_interface_up: bool,
    wireguard_ready: bool,
    firewall_ready: bool,
) -> (String, String, String, String) {
    let platform_label = match platform {
        "linux" => "Linux",
        "windows" => "Windows",
        "macos" => "macOS",
        _ => "Desktop",
    }
    .to_string();

    let tunnel_action_label = if platform == "linux" {
        "Turn On System Tunnel".to_string()
    } else {
        "Save Config for WireGuard".to_string()
    };

    let firewall_summary = match platform {
        "linux" if firewall_ready => {
            "System DNS-leak firewall (nftables) is installed and ready on Linux.".to_string()
        }
        "linux" => {
            "Tracker & Ad Shield works now. Install nftables if you also want OS-level DNS-leak blocking."
                .to_string()
        }
        "windows" => {
            "On-device Tracker & Ad Shield + Encrypted DNS are ready on Windows. Use WireGuard for Windows to route all system traffic."
                .to_string()
        }
        "macos" => {
            "On-device Tracker & Ad Shield + Encrypted DNS are ready on macOS. Use the WireGuard app to route all system traffic."
                .to_string()
        }
        _ => "On-device Tracker & Ad Shield + Encrypted DNS are active.".to_string(),
    };

    let plain_summary = if tunnel_interface_up {
        format!("Quantum Tunnel (WireGuard) is connected on this {platform_label} computer.")
    } else {
        match platform {
            "linux" if wireguard_ready && firewall_ready => {
                "All Linux privacy tools are installed and ready on this computer.".into()
            }
            "linux" if wireguard_ready => {
                "WireGuard is ready on Linux. Install nftables for optional system DNS firewall rules.".into()
            }
            "linux" => "Tracker Shield is ready. Install wireguard-tools to turn on the system tunnel.".into(),
            "windows" if wireguard_ready => {
                "WireGuard for Windows is installed — pair a server and save your config to connect.".into()
            }
            "windows" => {
                "Tracker Shield is ready. Install WireGuard for Windows to connect a Quantum Tunnel.".into()
            }
            "macos" if wireguard_ready => {
                "WireGuard for macOS is installed — pair a server and save your config to connect.".into()
            }
            "macos" => {
                "Tracker Shield is ready. Install the WireGuard app for macOS to connect a Quantum Tunnel.".into()
            }
            _ => "GhostShield PQC privacy tools are ready.".into(),
        }
    };

    (
        platform_label,
        tunnel_action_label,
        firewall_summary,
        plain_summary,
    )
}

pub fn detect_system_tools() -> SystemToolsStatus {
    let wg = probe_tool("wg", "--version");
    let wg_quick_path = find_binary("wg-quick");
    let wg_quick = ToolBinaryInfo {
        name: "wg-quick".into(),
        installed: wg_quick_path.is_some(),
        path: wg_quick_path.map(|p| p.display().to_string()),
        version: wg.version.clone(),
    };
    let wireguard_app = detect_wireguard_app(&wg_quick);

    #[cfg(target_os = "linux")]
    let nft = probe_tool("nft", "--version");
    #[cfg(not(target_os = "linux"))]
    let nft = ToolBinaryInfo {
        name: "nft".into(),
        installed: false,
        path: None,
        version: None,
    };

    #[cfg(target_os = "linux")]
    let resolvectl = probe_tool("resolvectl", "--version");
    #[cfg(not(target_os = "linux"))]
    let resolvectl = ToolBinaryInfo {
        name: "resolvectl".into(),
        installed: false,
        path: None,
        version: None,
    };

    #[cfg(target_os = "linux")]
    let pkexec = probe_tool("pkexec", "--version");
    #[cfg(not(target_os = "linux"))]
    let pkexec = ToolBinaryInfo {
        name: "pkexec".into(),
        installed: false,
        path: None,
        version: None,
    };

    let curl = probe_tool("curl", "--version");

    #[cfg(target_os = "linux")]
    let wireguard_ready = wg.installed && wg_quick.installed;
    #[cfg(target_os = "windows")]
    let wireguard_ready = wireguard_app.installed || wg.installed;
    #[cfg(target_os = "macos")]
    let wireguard_ready = wireguard_app.installed || (wg.installed && wg_quick.installed);
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let wireguard_ready = wg.installed && wg_quick.installed;

    #[cfg(target_os = "linux")]
    let firewall_ready = nft.installed;
    #[cfg(not(target_os = "linux"))]
    let firewall_ready = false;

    #[cfg(target_os = "linux")]
    let can_auto_connect_tunnel = wireguard_ready && pkexec.installed;
    #[cfg(not(target_os = "linux"))]
    let can_auto_connect_tunnel = false;

    #[cfg(target_os = "linux")]
    let can_auto_apply_firewall = firewall_ready && pkexec.installed;
    #[cfg(not(target_os = "linux"))]
    let can_auto_apply_firewall = false;

    let tunnel_interface_up = is_wg_interface_up(WG_INTERFACE_NAME);
    let dns = inspect_system_dns();
    let platform = env::consts::OS.to_string();
    let (platform_label, tunnel_action_label, firewall_summary, plain_summary) =
        build_plain_tools_summary(&platform, tunnel_interface_up, wireguard_ready, firewall_ready);

    SystemToolsStatus {
        platform,
        platform_label,
        wg,
        wg_quick,
        wireguard_app,
        nft,
        resolvectl,
        pkexec,
        curl,
        wireguard_ready,
        firewall_ready,
        can_auto_connect_tunnel,
        can_auto_apply_firewall,
        tunnel_action_label,
        firewall_summary,
        tunnel_interface_up,
        dns,
        plain_summary,
    }
}

/// Cross-platform per-user config directory:
/// - Linux: `~/.config/ghostshield-pqc` (or `$XDG_CONFIG_HOME/ghostshield-pqc`)
/// - Windows: `%APPDATA%\GhostShieldPQC` (fallback `%USERPROFILE%\.config\ghostshield-pqc`)
/// - macOS: `~/Library/Application Support/GhostShieldPQC`
pub fn user_config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return PathBuf::from(appdata).join("GhostShieldPQC");
            }
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join(".config").join("ghostshield-pqc");
            }
        }
        env::temp_dir().join("GhostShieldPQC")
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("GhostShieldPQC");
            }
        }
        env::temp_dir().join("GhostShieldPQC")
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("ghostshield-pqc");
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".config").join("ghostshield-pqc");
            }
        }
        env::temp_dir().join("ghostshield-pqc")
    }
}

/// Stage a sensitive file locally with strict `0600` permissions on Unix and atomic replace.
pub fn stage_private_file(
    dir: &Path,
    filename: &str,
    contents: &str,
) -> Result<PathBuf, SystemToolError> {
    let path = dir.join(filename);
    atomic_write_private(&path, contents).map_err(SystemToolError::Io)?;
    Ok(path)
}

/// Stage a WireGuard configuration (`wg0.conf`) locally with strict `0600` permissions.
pub fn stage_wg_config_file(dir: &Path, wg_config: &str) -> Result<PathBuf, SystemToolError> {
    stage_private_file(dir, &format!("{WG_INTERFACE_NAME}.conf"), wg_config)
}

/// Render a clean `nftables` Shield Mode ruleset (Linux) that prevents unencrypted port-53 DNS leaks
/// while allowing encrypted DoH (443/853), loopback, LAN, and the WireGuard UDP tunnel port.
pub fn render_nftables_shield_ruleset(wg_udp_port: u16, allow_lan: bool) -> String {
    let lan_rule = if allow_lan {
        "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n"
    } else {
        ""
    };
    format!(
        "table inet {table} {{\n\
         \x20\x20chain output {{\n\
         \x20\x20\x20\x20type filter hook output priority 0; policy accept;\n\
         \x20\x20\x20\x20oifname \"lo\" accept\n\
         \x20\x20\x20\x20ct state established,related accept\n\
         {lan_rule}\
         \x20\x20\x20\x20udp dport {port} accept\n\
         \x20\x20\x20\x20tcp dport {{ 443, 853 }} accept\n\
         \x20\x20\x20\x20udp dport 443 accept\n\
         \x20\x20\x20\x20# Block plaintext port-53 DNS leaks when Shield firewall is active\n\
         \x20\x20\x20\x20udp dport 53 reject\n\
         \x20\x20\x20\x20tcp dport 53 reject\n\
         \x20\x20}}\n\
         }}\n",
        table = NFT_TABLE_NAME,
        lan_rule = lan_rule,
        port = wg_udp_port,
    )
}

/// Convert `pkexec` exit codes and stderr into calm, plain-English messages.
pub fn format_pkexec_error(exit_code: Option<i32>, stderr: &str, action_label: &str) -> String {
    match exit_code {
        Some(126) | Some(127) => {
            format!("Administrator permission was cancelled — {action_label} was not changed.")
        }
        _ => {
            let trimmed = stderr.trim();
            if trimmed.is_empty() {
                format!("Could not complete {action_label}. Please check your network settings and try again.")
            } else {
                format!("Could not complete {action_label}: {trimmed}")
            }
        }
    }
}

/// Apply the paired WireGuard config (`wg0.conf`) directly on Linux (`pkexec` + `wg-quick`)
/// or save a ready-to-import `wg0.conf` cleanly on Windows and macOS.
pub fn apply_system_tunnel(
    wg_config: &str,
    peer_is_paired: bool,
    allow_unpaired: bool,
    staging_dir: Option<&Path>,
) -> Result<SystemActionResult, SystemToolError> {
    if !peer_is_paired && !allow_unpaired {
        return Err(SystemToolError::UserFacing(
            "No exit server is paired yet. Paste a pairing code first (or open Advanced -> Host Your Own Exit Node) to connect.".into(),
        ));
    }

    let dir = staging_dir.map(Path::to_path_buf).unwrap_or_else(user_config_dir);
    let staged = stage_wg_config_file(&dir, wg_config)?;

    #[cfg(target_os = "linux")]
    {
        if find_binary("wg").is_none() {
            return Err(SystemToolError::UserFacing(
                "WireGuard ('wg') isn't installed yet. Run 'sudo apt install wireguard-tools' and try again.".into(),
            ));
        }
        let wg_quick = find_binary("wg-quick").ok_or_else(|| {
            SystemToolError::UserFacing(
                "WireGuard ('wg-quick') isn't installed yet. Run 'sudo apt install wireguard-tools' and try again.".into(),
            )
        })?;
        let pkexec = find_binary("pkexec").ok_or_else(|| {
            SystemToolError::UserFacing(format!(
                "System permission helper (pkexec) was not found. Your wg0.conf was saved to {} so you can run 'sudo wg-quick up' manually.",
                staged.display()
            ))
        })?;

        let script = r#"
set -e
WG_QUICK="$1"
SRC="$2"
IFACE="$3"
install -d -m 700 /etc/wireguard
install -m 600 "$SRC" "/etc/wireguard/${IFACE}.conf"
"$WG_QUICK" down "$IFACE" >/dev/null 2>&1 || true
"$WG_QUICK" up "$IFACE"
"#;

        let output = silent_command(pkexec)
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg("ghostshield-wg-up")
            .arg(&wg_quick)
            .arg(&staged)
            .arg(WG_INTERFACE_NAME)
            .output()
            .map_err(|e| SystemToolError::UserFacing(format!("Could not launch permission prompt: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(SystemToolError::UserFacing(format_pkexec_error(
                output.status.code(),
                &stderr,
                "turning on the Quantum Tunnel",
            )));
        }

        return Ok(SystemActionResult {
            ok: true,
            active: true,
            title: "Quantum Tunnel connected".into(),
            message: "Your system WireGuard tunnel (wg0) is now active.".into(),
            staged_path: Some(staged.display().to_string()),
        });
    }

    #[cfg(target_os = "macos")]
    {
        return Ok(SystemActionResult {
            ok: true,
            active: false,
            title: "WireGuard config saved for macOS".into(),
            message: format!(
                "Saved your tunnel file to {}. Open the WireGuard macOS app and click 'Import Tunnel(s) from File' (or run: sudo wg-quick up \"{}\").",
                staged.display(),
                staged.display()
            ),
            staged_path: Some(staged.display().to_string()),
        });
    }

    #[cfg(target_os = "windows")]
    {
        return Ok(SystemActionResult {
            ok: true,
            active: false,
            title: "WireGuard config saved for Windows".into(),
            message: format!(
                "Saved your tunnel file to {}. Open WireGuard for Windows and click 'Import tunnel(s) from file' to activate.",
                staged.display()
            ),
            staged_path: Some(staged.display().to_string()),
        });
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(SystemActionResult {
            ok: true,
            active: false,
            title: "WireGuard config saved".into(),
            message: format!(
                "Saved your tunnel file to {}. Import it in your OS WireGuard client to connect.",
                staged.display()
            ),
            staged_path: Some(staged.display().to_string()),
        })
    }
}

/// Disconnect the system `wg0` WireGuard interface cleanly on Linux, or guide Windows/macOS users.
pub fn disconnect_system_tunnel() -> Result<SystemActionResult, SystemToolError> {
    if !is_wg_interface_up(WG_INTERFACE_NAME) {
        return Ok(SystemActionResult {
            ok: true,
            active: false,
            title: "Quantum Tunnel disconnected".into(),
            message: "The system tunnel is already off.".into(),
            staged_path: None,
        });
    }

    #[cfg(target_os = "linux")]
    {
        let wg_quick = find_binary("wg-quick").ok_or_else(|| {
            SystemToolError::UserFacing("WireGuard tools aren't installed on this computer.".into())
        })?;
        let pkexec = find_binary("pkexec").ok_or_else(|| {
            SystemToolError::UserFacing("System permission helper (pkexec) was not found.".into())
        })?;

        let output = silent_command(pkexec)
            .arg(&wg_quick)
            .arg("down")
            .arg(WG_INTERFACE_NAME)
            .output()
            .map_err(|e| SystemToolError::UserFacing(format!("Could not launch permission prompt: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(SystemToolError::UserFacing(format_pkexec_error(
                output.status.code(),
                &stderr,
                "turning off the Quantum Tunnel",
            )));
        }

        return Ok(SystemActionResult {
            ok: true,
            active: false,
            title: "Quantum Tunnel disconnected".into(),
            message: "Your WireGuard tunnel has been safely turned off.".into(),
            staged_path: None,
        });
    }

    #[cfg(target_os = "windows")]
    {
        return Err(SystemToolError::UserFacing(
            "Open WireGuard for Windows and click 'Deactivate' on your wg0 tunnel to disconnect.".into(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        return Err(SystemToolError::UserFacing(
            "Open the WireGuard macOS app and click 'Deactivate' on wg0 (or run 'sudo wg-quick down wg0').".into(),
        ));
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err(SystemToolError::UserFacing(
            "Disconnect the tunnel from your OS WireGuard client.".into(),
        ))
    }
}

/// Apply or remove the on-device `nftables` DNS-leak Shield firewall on Linux,
/// or explain native platform protection cleanly on Windows and macOS.
pub fn set_system_shield_firewall(
    enable: bool,
    wg_udp_port: u16,
    staging_dir: Option<&Path>,
) -> Result<SystemActionResult, SystemToolError> {
    #[cfg(target_os = "windows")]
    {
        let _ = (enable, wg_udp_port, staging_dir);
        return Err(SystemToolError::UserFacing(
            "System nftables rules are Linux-only. On Windows, GhostShield Tracker Shield & Encrypted DNS protect your connection without extra firewall setup.".into(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (enable, wg_udp_port, staging_dir);
        return Err(SystemToolError::UserFacing(
            "System nftables rules are Linux-only. On macOS, GhostShield Tracker Shield & Encrypted DNS protect your connection without extra firewall setup.".into(),
        ));
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (enable, wg_udp_port, staging_dir);
        return Err(SystemToolError::UserFacing(
            "Automatic system firewall rules are available on Linux. On-device Tracker Shield & Encrypted DNS remain active.".into(),
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let nft = find_binary("nft").ok_or_else(|| {
            SystemToolError::UserFacing(
                "Firewall tool (nftables) isn't installed yet. Run 'sudo apt install nftables' to enable OS-level DNS leak blocking.".into(),
            )
        })?;
        let pkexec = find_binary("pkexec").ok_or_else(|| {
            SystemToolError::UserFacing("System permission helper (pkexec) was not found.".into())
        })?;

        if !enable {
            let script = r#"
NFT="$1"
TABLE="$2"
"$NFT" delete table inet "$TABLE" >/dev/null 2>&1 || true
"#;
            let output = silent_command(pkexec)
                .arg("/bin/sh")
                .arg("-c")
                .arg(script)
                .arg("ghostshield-nft-down")
                .arg(&nft)
                .arg(NFT_TABLE_NAME)
                .output()
                .map_err(|e| SystemToolError::UserFacing(format!("Could not launch permission prompt: {e}")))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(SystemToolError::UserFacing(format_pkexec_error(
                    output.status.code(),
                    &stderr,
                    "removing the system firewall rules",
                )));
            }

            return Ok(SystemActionResult {
                ok: true,
                active: false,
                title: "System firewall rules removed".into(),
                message: "GhostShield nftables DNS-leak rules have been cleanly removed.".into(),
                staged_path: None,
            });
        }

        let dir = staging_dir.map(Path::to_path_buf).unwrap_or_else(user_config_dir);
        let ruleset = render_nftables_shield_ruleset(wg_udp_port, true);
        let rules_path = stage_private_file(&dir, "shield.nft", &ruleset)?;

        let script = r#"
set -e
NFT="$1"
RULES="$2"
TABLE="$3"
"$NFT" delete table inet "$TABLE" >/dev/null 2>&1 || true
"$NFT" -f "$RULES"
"#;
        let output = silent_command(pkexec)
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg("ghostshield-nft-up")
            .arg(&nft)
            .arg(&rules_path)
            .arg(NFT_TABLE_NAME)
            .output()
            .map_err(|e| SystemToolError::UserFacing(format!("Could not launch permission prompt: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(SystemToolError::UserFacing(format_pkexec_error(
                output.status.code(),
                &stderr,
                "applying the system firewall shield",
            )));
        }

        Ok(SystemActionResult {
            ok: true,
            active: true,
            title: "System DNS-leak shield active".into(),
            message: "Unencrypted DNS leaks are now blocked at the system firewall level (nftables).".into(),
            staged_path: Some(rules_path.display().to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_open_source_tools_and_builds_plain_summary() {
        let status = detect_system_tools();
        assert!(!status.plain_summary.is_empty());
        assert!(!status.platform.is_empty());
        assert!(!status.platform_label.is_empty());
        assert!(!status.tunnel_action_label.is_empty());
        assert!(!status.firewall_summary.is_empty());
        assert_eq!(status.wg.name, "wg");
        assert_eq!(status.wg_quick.name, "wg-quick");
        assert_eq!(status.nft.name, "nft");
        assert_eq!(status.pkexec.name, "pkexec");
    }

    #[test]
    fn builds_clear_platform_specific_summaries_for_linux_windows_and_macos() {
        let (lbl_l, btn_l, fw_l, sum_l) = build_plain_tools_summary("linux", false, true, true);
        assert_eq!(lbl_l, "Linux");
        assert_eq!(btn_l, "Turn On System Tunnel");
        assert!(fw_l.contains("nftables"));
        assert!(sum_l.contains("Linux privacy tools"));

        let (lbl_w, btn_w, fw_w, sum_w) = build_plain_tools_summary("windows", false, false, false);
        assert_eq!(lbl_w, "Windows");
        assert_eq!(btn_w, "Save Config for WireGuard");
        assert!(fw_w.contains("Windows"));
        assert!(sum_w.contains("WireGuard for Windows"));

        let (lbl_m, btn_m, fw_m, sum_m) = build_plain_tools_summary("macos", false, true, false);
        assert_eq!(lbl_m, "macOS");
        assert_eq!(btn_m, "Save Config for WireGuard");
        assert!(fw_m.contains("macOS"));
        assert!(sum_m.contains("WireGuard for macOS"));
    }

    #[test]
    fn stages_wg_and_nft_configs_with_0600_permissions_and_safe_overwrites() {
        let tmp = env::temp_dir().join(format!("ghostshield-stage-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);

        let staged_wg = stage_wg_config_file(&tmp, "[Interface]\nPrivateKey = first\n").unwrap();
        let staged_wg2 = stage_wg_config_file(&tmp, "[Interface]\nPrivateKey = second\n").unwrap();
        assert_eq!(staged_wg, staged_wg2);
        assert!(fs::read_to_string(&staged_wg).unwrap().contains("second"));

        let staged_nft =
            stage_private_file(&tmp, "shield.nft", &render_nftables_shield_ruleset(51820, true))
                .unwrap();
        assert!(staged_wg.is_file());
        assert!(staged_nft.is_file());

        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&staged_wg).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&staged_nft).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_linux_windows_and_macos_dns_outputs() {
        let rules = render_nftables_shield_ruleset(51820, true);
        assert!(rules.contains("table inet ghostshield_pqc"));
        assert!(rules.contains("udp dport 51820 accept"));
        assert!(rules.contains("udp dport 53 reject"));
        assert!(rules.contains("192.168.0.0/16"));

        let linux_dns = parse_resolv_conf_nameservers(
            "# comment\nnameserver 1.1.1.1\nnameserver 9.9.9.9\nnameserver 1.1.1.1\n",
        );
        assert_eq!(linux_dns, vec!["1.1.1.1", "9.9.9.9"]);

        let win_dns = parse_windows_netsh_dns(
            "Configuration for interface \"Wi-Fi\"\n\
             DNS servers configured through DHCP:  1.1.1.1\n\
                                                   9.9.9.9\n\
             Register with which suffix:           Primary only\n",
        );
        assert_eq!(win_dns, vec!["1.1.1.1", "9.9.9.9"]);

        let mac_dns = parse_macos_scutil_dns(
            "resolver #1\n\
               nameserver[0] : 1.1.1.1\n\
               nameserver[1] : 2606:4700:4700::1111\n\
               nameserver[2] : 1.1.1.1\n",
        );
        assert_eq!(mac_dns, vec!["1.1.1.1", "2606:4700:4700::1111"]);
    }

    #[test]
    fn blocks_unpaired_system_tunnel_with_plain_english_guidance() {
        let err = apply_system_tunnel("[Interface]", false, false, None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("No exit server is paired yet"));
        assert!(msg.contains("pairing code"));
    }

    #[test]
    fn formats_pkexec_cancellation_in_plain_english() {
        let msg = format_pkexec_error(
            Some(126),
            "Request dismissed",
            "turning on the Quantum Tunnel",
        );
        assert!(msg.contains("Administrator permission was cancelled"));
        assert!(!msg.contains("126"));
    }
}
