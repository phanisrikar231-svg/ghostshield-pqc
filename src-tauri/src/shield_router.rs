//! Shield Mode & Split Router core engine for GhostShield PQC.
//!
//! Implements the two-stage local traffic pipeline from QuantumShieldPQCDPR.pdf:
//!   1. Shield Filter: On-device tracker, ad-network, spyware, and app-telemetry
//!      blocker plus encrypted DNS-over-HTTPS (DoH) resolver configuration & live probe.
//!   2. Split Router: Per-app and per-domain policy engine that routes VPN-sensitive
//!      services (banking, streaming, local LAN) over Direct HTTPS while protecting
//!      all remaining traffic through the hybrid post-quantum WireGuard exit tunnel.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum ShieldRouterError {
    #[error("Please enter a valid website domain (for example bank.example.com).")]
    InvalidDomain(String),
    #[error("Please enter a valid app name (for example steam or upi-pay).")]
    InvalidApp(String),
    #[error("Unknown rule list: {0}")]
    UnknownRuleList(String),
    #[error("'{0}' is already in your list.")]
    RuleAlreadyExists(String),
    #[error("'{1}' was not found in {0}.")]
    RuleNotFound(String, String),
    #[error("Invalid encrypted DNS setting: {0}")]
    InvalidDohConfig(String),
    #[error("Could not save settings: {0}")]
    Persistence(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteAction {
    #[serde(rename = "SHIELD_BLOCK")]
    ShieldBlock,
    #[serde(rename = "DIRECT_HTTPS")]
    DirectHttps,
    #[serde(rename = "ORACLE_EXIT_WIREGUARD")]
    OracleExitWireGuard,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
    pub domain: String,
    pub app: Option<String>,
    pub action: RouteAction,
    pub stage: String,
    pub reason: String,
    pub matched_rule: Option<String>,
    pub category: Option<String>,
    pub encrypted_dns: bool,
    pub pqc_protected: bool,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DohProvider {
    pub id: String,
    pub name: String,
    pub url: String,
    pub bootstrap_ip: Option<String>,
    pub pqc_tls: bool,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DohProbeResult {
    pub ok: bool,
    pub status_code: Option<u16>,
    pub provider: String,
    pub url: String,
    pub test_domain: String,
    pub answers: Vec<String>,
    pub latency_ms: f64,
    pub checked_at: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DohConfigView {
    pub active: DohProvider,
    pub providers: Vec<DohProvider>,
    pub last_probe: Option<DohProbeResult>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouterStats {
    pub total_evaluated: u64,
    pub shield_blocked: u64,
    pub tunnel_routed: u64,
    pub direct_bypassed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCounts {
    pub default_trackers: usize,
    pub custom_blocked: usize,
    pub allowed_overrides: usize,
    pub bypass_domains: usize,
    pub bypass_apps: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldRulesView {
    pub tracker_categories: BTreeMap<String, Vec<String>>,
    pub default_tracker_count: usize,
    pub custom_block_domains: Vec<String>,
    pub allow_domains: Vec<String>,
    pub bypass_domains: Vec<String>,
    pub bypass_apps: Vec<String>,
    pub force_tunnel_domains: Vec<String>,
    pub force_tunnel_apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldStatusView {
    pub shield_enabled: bool,
    pub tunnel_enabled: bool,
    pub exit_node_online: bool,
    pub effective_mode: String,
    pub doh: DohProvider,
    pub rule_counts: RuleCounts,
    pub stats: RouterStats,
    pub recent_decisions: Vec<RouteDecision>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    shield_enabled: bool,
    tunnel_enabled: bool,
    exit_node_online: bool,
    doh_provider_id: String,
    custom_doh_url: Option<String>,
    custom_block_domains: Vec<String>,
    allow_domains: Vec<String>,
    bypass_domains: Vec<String>,
    bypass_apps: Vec<String>,
    force_tunnel_domains: Vec<String>,
    force_tunnel_apps: Vec<String>,
    stats: RouterStats,
}

pub fn default_doh_providers() -> Vec<DohProvider> {
    vec![
        DohProvider {
            id: "cloudflare-pqc".into(),
            name: "Cloudflare Security + PQC DoH".into(),
            url: "https://cloudflare-dns.com/dns-query".into(),
            bootstrap_ip: Some("1.1.1.1".into()),
            pqc_tls: true,
            notes: "Supports TLS 1.3 hybrid X25519MLKEM768 encrypted DNS.".into(),
        },
        DohProvider {
            id: "quad9-secured".into(),
            name: "Quad9 Malware-Blocking DoH".into(),
            url: "https://dns.quad9.net/dns-query".into(),
            bootstrap_ip: Some("9.9.9.9".into()),
            pqc_tls: true,
            notes: "Blocks malicious domains with zero PII logging.".into(),
        },
        DohProvider {
            id: "mullvad-adblock".into(),
            name: "Mullvad Adblock DoH".into(),
            url: "https://adblock.dns.mullvad.net/dns-query".into(),
            bootstrap_ip: Some("194.242.2.3".into()),
            pqc_tls: true,
            notes: "No-logs encrypted DNS with ad & tracker filtering.".into(),
        },
        DohProvider {
            id: "rethink-max".into(),
            name: "RethinkDNS Max (Encrypted DoH)".into(),
            url: "https://max.rethinkdns.com/dns-query".into(),
            bootstrap_ip: Some("104.21.83.62".into()),
            pqc_tls: true,
            notes: "Compatible with celzero/rethink-app on-device blocklists.".into(),
        },
    ]
}

fn default_tracker_categories() -> BTreeMap<String, BTreeSet<String>> {
    let mut map = BTreeMap::new();
    map.insert(
        "ads".into(),
        [
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adnxs.com",
            "ads.twitter.com",
            "ads.tiktok.com",
            "adsrvr.org",
            "taboola.com",
            "outbrain.com",
            "criteo.com",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    map.insert(
        "telemetry".into(),
        [
            "telemetry.mozilla.org",
            "vortex.data.microsoft.com",
            "events.data.microsoft.com",
            "metrics.icloud.com",
            "app-measurement.com",
            "analytics.google.com",
            "google-analytics.com",
            "mixpanel.com",
            "segment.io",
            "amplitude.com",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    map.insert(
        "trackers_spyware".into(),
        [
            "connect.facebook.net",
            "pixel.facebook.com",
            "graph.instagram.com",
            "scorecardresearch.com",
            "quantserve.com",
            "hotjar.com",
            "fullstory.com",
            "branch.io",
            "adjust.com",
            "appsflyer.com",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    map
}

fn default_bypass_domains() -> BTreeSet<String> {
    [
        "chase.com",
        "bankofamerica.com",
        "hdfcbank.com",
        "sbi.co.in",
        "netflix.com",
        "primevideo.com",
        "hotstar.com",
        "localhost",
        "local",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_bypass_apps() -> BTreeSet<String> {
    ["com.android.bank", "upi-pay", "lan-cast", "local-ssh"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return String::new();
    }
    let host = if trimmed.contains("://") {
        Url::parse(&trimmed)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default()
    } else if trimmed.starts_with('[') {
        // Bracketed IPv6 literal, e.g. [::1]:443
        trimmed
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or_default()
            .to_string()
    } else if trimmed.parse::<IpAddr>().is_ok() {
        trimmed
    } else {
        trimmed
            .split('/')
            .next()
            .unwrap_or_default()
            .split('?')
            .next()
            .unwrap_or_default()
            .split('#')
            .next()
            .unwrap_or_default()
            .split(':')
            .next()
            .unwrap_or_default()
            .to_string()
    };
    let clean = host.trim_matches('.').to_string();
    if clean.is_empty() || clean.contains("..") {
        return String::new();
    }
    if clean.parse::<IpAddr>().is_ok() {
        return clean;
    }
    // Validate DNS hostname characters (alphanumeric, hyphen, dot; no leading/trailing hyphen per label)
    let valid_labels = clean.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    if valid_labels {
        clean
    } else {
        String::new()
    }
}

pub fn normalize_app(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control()))
}

pub fn domain_matches(host: &str, rule_domain: &str) -> bool {
    let rule = normalize_domain(rule_domain);
    if host.is_empty() || rule.is_empty() {
        return false;
    }
    host == rule || host.ends_with(&format!(".{rule}"))
}

pub fn is_private_or_local_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if matches!(host, "localhost" | "ip6-localhost")
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".home.arpa")
    {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
        Err(_) => false,
    }
}

pub struct ShieldRouterEngine {
    state_path: Option<PathBuf>,
    pub shield_enabled: bool,
    pub tunnel_enabled: bool,
    pub exit_node_online: bool,
    pub doh_provider_id: String,
    pub custom_doh_url: Option<String>,
    pub tracker_categories: BTreeMap<String, BTreeSet<String>>,
    pub custom_block_domains: BTreeSet<String>,
    pub allow_domains: BTreeSet<String>,
    pub bypass_domains: BTreeSet<String>,
    pub bypass_apps: BTreeSet<String>,
    pub force_tunnel_domains: BTreeSet<String>,
    pub force_tunnel_apps: BTreeSet<String>,
    pub stats: RouterStats,
    pub recent_decisions: Vec<RouteDecision>,
    pub last_doh_probe: Option<DohProbeResult>,
}

impl ShieldRouterEngine {
    pub fn new(state_path: Option<PathBuf>) -> Self {
        let mut engine = Self {
            state_path: state_path.clone(),
            shield_enabled: true,
            tunnel_enabled: true,
            exit_node_online: true,
            doh_provider_id: "cloudflare-pqc".into(),
            custom_doh_url: None,
            tracker_categories: default_tracker_categories(),
            custom_block_domains: BTreeSet::new(),
            allow_domains: BTreeSet::new(),
            bypass_domains: default_bypass_domains(),
            bypass_apps: default_bypass_apps(),
            force_tunnel_domains: BTreeSet::new(),
            force_tunnel_apps: BTreeSet::new(),
            stats: RouterStats::default(),
            recent_decisions: Vec::new(),
            last_doh_probe: None,
        };
        if let Some(ref p) = state_path {
            if p.is_file() {
                let _ = engine.load_from(p);
            }
        }
        engine
    }

    pub fn save_state(&self) -> Result<(), ShieldRouterError> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ShieldRouterError::Persistence(e.to_string()))?;
        }
        let persisted = PersistedState {
            shield_enabled: self.shield_enabled,
            tunnel_enabled: self.tunnel_enabled,
            exit_node_online: self.exit_node_online,
            doh_provider_id: self.doh_provider_id.clone(),
            custom_doh_url: self.custom_doh_url.clone(),
            custom_block_domains: self.custom_block_domains.iter().cloned().collect(),
            allow_domains: self.allow_domains.iter().cloned().collect(),
            bypass_domains: self.bypass_domains.iter().cloned().collect(),
            bypass_apps: self.bypass_apps.iter().cloned().collect(),
            force_tunnel_domains: self.force_tunnel_domains.iter().cloned().collect(),
            force_tunnel_apps: self.force_tunnel_apps.iter().cloned().collect(),
            stats: self.stats.clone(),
        };
        let raw = serde_json::to_string_pretty(&persisted)
            .map_err(|e| ShieldRouterError::Persistence(e.to_string()))?;
        crate::system_tools::atomic_write_private(path, &format!("{raw}\n"))
            .map_err(ShieldRouterError::Persistence)
    }

    fn load_from(&mut self, path: &Path) -> Result<(), ShieldRouterError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| ShieldRouterError::Persistence(e.to_string()))?;
        let data: PersistedState = serde_json::from_str(&raw)
            .map_err(|e| ShieldRouterError::Persistence(e.to_string()))?;
        self.shield_enabled = data.shield_enabled;
        self.tunnel_enabled = data.tunnel_enabled;
        self.exit_node_online = data.exit_node_online;
        self.doh_provider_id = data.doh_provider_id;
        self.custom_doh_url = data.custom_doh_url;
        self.custom_block_domains = data.custom_block_domains.into_iter().collect();
        self.allow_domains = data.allow_domains.into_iter().collect();
        self.bypass_domains = data.bypass_domains.into_iter().collect();
        self.bypass_apps = data.bypass_apps.into_iter().collect();
        self.force_tunnel_domains = data.force_tunnel_domains.into_iter().collect();
        self.force_tunnel_apps = data.force_tunnel_apps.into_iter().collect();
        self.stats = data.stats;
        Ok(())
    }

    pub fn set_modes(
        &mut self,
        shield_enabled: Option<bool>,
        tunnel_enabled: Option<bool>,
        exit_node_online: Option<bool>,
    ) -> ShieldStatusView {
        if let Some(v) = shield_enabled {
            self.shield_enabled = v;
        }
        if let Some(v) = tunnel_enabled {
            self.tunnel_enabled = v;
        }
        if let Some(v) = exit_node_online {
            self.exit_node_online = v;
            // Oracle Always Free idle-reclamation guardrail: never leave device unprotected
            // when exit node drops — automatically keep on-device Shield Mode active.
            if !self.exit_node_online {
                self.shield_enabled = true;
            }
        }
        let _ = self.save_state();
        self.status_view()
    }

    pub fn add_rule(&mut self, list_name: &str, value: &str) -> Result<String, ShieldRouterError> {
        let normalized = match list_name {
            "custom_block_domains" | "allow_domains" | "bypass_domains" | "force_tunnel_domains" => {
                let d = normalize_domain(value);
                if d.is_empty() {
                    return Err(ShieldRouterError::InvalidDomain(value.to_string()));
                }
                d
            }
            "bypass_apps" | "force_tunnel_apps" => {
                normalize_app(Some(value)).ok_or_else(|| ShieldRouterError::InvalidApp(value.to_string()))?
            }
            _ => return Err(ShieldRouterError::UnknownRuleList(list_name.to_string())),
        };

        let target = match list_name {
            "custom_block_domains" => &mut self.custom_block_domains,
            "allow_domains" => &mut self.allow_domains,
            "bypass_domains" => &mut self.bypass_domains,
            "force_tunnel_domains" => &mut self.force_tunnel_domains,
            "bypass_apps" => &mut self.bypass_apps,
            "force_tunnel_apps" => &mut self.force_tunnel_apps,
            _ => unreachable!(),
        };
        if !target.insert(normalized.clone()) {
            return Err(ShieldRouterError::RuleAlreadyExists(normalized));
        }
        let _ = self.save_state();
        Ok(normalized)
    }

    pub fn remove_rule(&mut self, list_name: &str, value: &str) -> Result<String, ShieldRouterError> {
        let normalized = match list_name {
            "custom_block_domains" | "allow_domains" | "bypass_domains" | "force_tunnel_domains" => {
                normalize_domain(value)
            }
            "bypass_apps" | "force_tunnel_apps" => normalize_app(Some(value)).unwrap_or_default(),
            _ => return Err(ShieldRouterError::UnknownRuleList(list_name.to_string())),
        };

        let target = match list_name {
            "custom_block_domains" => &mut self.custom_block_domains,
            "allow_domains" => &mut self.allow_domains,
            "bypass_domains" => &mut self.bypass_domains,
            "force_tunnel_domains" => &mut self.force_tunnel_domains,
            "bypass_apps" => &mut self.bypass_apps,
            "force_tunnel_apps" => &mut self.force_tunnel_apps,
            _ => unreachable!(),
        };
        if !target.remove(&normalized) {
            return Err(ShieldRouterError::RuleNotFound(
                list_name.to_string(),
                normalized,
            ));
        }
        let _ = self.save_state();
        Ok(normalized)
    }

    pub fn active_doh(&self) -> DohProvider {
        if self.doh_provider_id == "custom" {
            if let Some(ref url) = self.custom_doh_url {
                return DohProvider {
                    id: "custom".into(),
                    name: "Custom Encrypted DoH".into(),
                    url: url.clone(),
                    bootstrap_ip: None,
                    pqc_tls: true,
                    notes: "User-configured encrypted DNS-over-HTTPS endpoint.".into(),
                };
            }
        }
        let providers = default_doh_providers();
        providers
            .iter()
            .find(|p| p.id == self.doh_provider_id)
            .cloned()
            .unwrap_or_else(|| providers[0].clone())
    }

    pub fn doh_view(&self) -> DohConfigView {
        DohConfigView {
            active: self.active_doh(),
            providers: default_doh_providers(),
            last_probe: self.last_doh_probe.clone(),
        }
    }

    pub fn set_doh_provider(
        &mut self,
        provider_id: &str,
        custom_url: Option<&str>,
    ) -> Result<DohConfigView, ShieldRouterError> {
        if provider_id == "custom" {
            let url_str = custom_url.unwrap_or("").trim();
            let parsed = Url::parse(url_str)
                .map_err(|_| ShieldRouterError::InvalidDohConfig("Invalid URL syntax".into()))?;
            if parsed.scheme() != "https" || parsed.host_str().is_none() {
                return Err(ShieldRouterError::InvalidDohConfig(
                    "Custom DoH resolver must use https:// with a valid hostname".into(),
                ));
            }
            self.doh_provider_id = "custom".into();
            self.custom_doh_url = Some(url_str.to_string());
        } else if default_doh_providers().iter().any(|p| p.id == provider_id) {
            self.doh_provider_id = provider_id.to_string();
            self.custom_doh_url = None;
        } else {
            return Err(ShieldRouterError::InvalidDohConfig(format!(
                "Unsupported DoH provider: {provider_id}"
            )));
        }
        let _ = self.save_state();
        Ok(self.doh_view())
    }

    pub fn record_doh_probe(&mut self, probe: DohProbeResult) {
        self.last_doh_probe = Some(probe);
    }

    fn match_tracker(&self, host: &str) -> Option<(String, String)> {
        for rule in &self.custom_block_domains {
            if domain_matches(host, rule) {
                return Some((rule.clone(), "custom_block".into()));
            }
        }
        for (cat, domains) in &self.tracker_categories {
            for rule in domains {
                if domain_matches(host, rule) {
                    return Some((rule.clone(), cat.clone()));
                }
            }
        }
        None
    }

    pub fn evaluate_route(
        &mut self,
        domain: &str,
        app: Option<&str>,
        record: bool,
    ) -> Result<RouteDecision, ShieldRouterError> {
        let host = normalize_domain(domain);
        if host.is_empty() {
            return Err(ShieldRouterError::InvalidDomain(domain.to_string()));
        }
        let norm_app = normalize_app(app);

        // Stage 1: Shield Filter (runs on-device even when exit node is offline)
        if self.shield_enabled {
            let allowed = self.allow_domains.iter().any(|a| domain_matches(&host, a));
            if !allowed {
                if let Some((matched, category)) = self.match_tracker(&host) {
                    let decision = RouteDecision {
                        domain: host,
                        app: norm_app,
                        action: RouteAction::ShieldBlock,
                        stage: "shield_filter".into(),
                        reason: format!(
                            "Blocked locally by Shield Mode ({category} filter matched '{matched}')."
                        ),
                        matched_rule: Some(matched),
                        category: Some(category),
                        encrypted_dns: true,
                        pqc_protected: false,
                        timestamp: now_unix(),
                    };
                    return Ok(self.finalize(decision, record));
                }
            }
        }

        // Stage 2: Split Router Policy Engine
        if is_private_or_local_host(&host) {
            let decision = RouteDecision {
                domain: host,
                app: norm_app,
                action: RouteAction::DirectHttps,
                stage: "split_router".into(),
                reason: "Private/LAN address bypassed automatically to preserve local network access.".into(),
                matched_rule: Some("rfc1918/local".into()),
                category: Some("local_bypass".into()),
                encrypted_dns: self.shield_enabled,
                pqc_protected: false,
                timestamp: now_unix(),
            };
            return Ok(self.finalize(decision, record));
        }

        if !self.tunnel_enabled || !self.exit_node_online {
            let (matched, reason) = if !self.exit_node_online {
                (
                    "shield-only-fallback",
                    "Exit node offline (Oracle idle-reclamation guardrail active): Shield Mode remains enabled while traffic routes via Direct HTTPS until re-linked.",
                )
            } else {
                (
                    "tunnel-disabled",
                    "Tunnel Mode disabled: traffic routed over Direct HTTPS with local Shield Mode protection.",
                )
            };
            let decision = RouteDecision {
                domain: host,
                app: norm_app,
                action: RouteAction::DirectHttps,
                stage: "split_router".into(),
                reason: reason.into(),
                matched_rule: Some(matched.into()),
                category: Some("fallback".into()),
                encrypted_dns: self.shield_enabled,
                pqc_protected: false,
                timestamp: now_unix(),
            };
            return Ok(self.finalize(decision, record));
        }

        let force_app = norm_app
            .as_ref()
            .map(|a| self.force_tunnel_apps.contains(a))
            .unwrap_or(false);
        let force_dom = self
            .force_tunnel_domains
            .iter()
            .find(|d| domain_matches(&host, d))
            .cloned();

        if !force_app && force_dom.is_none() {
            if let Some(ref app_id) = norm_app {
                if self.bypass_apps.contains(app_id) {
                    let decision = RouteDecision {
                        domain: host,
                        app: norm_app.clone(),
                        action: RouteAction::DirectHttps,
                        stage: "split_router".into(),
                        reason: format!(
                            "App '{app_id}' is excluded via Split-Tunnel policy (Direct HTTPS)."
                        ),
                        matched_rule: Some(app_id.clone()),
                        category: Some("app_bypass".into()),
                        encrypted_dns: self.shield_enabled,
                        pqc_protected: false,
                        timestamp: now_unix(),
                    };
                    return Ok(self.finalize(decision, record));
                }
            }

            if let Some(matched_bypass) = self
                .bypass_domains
                .iter()
                .find(|d| domain_matches(&host, d))
                .cloned()
            {
                let decision = RouteDecision {
                    domain: host,
                    app: norm_app,
                    action: RouteAction::DirectHttps,
                    stage: "split_router".into(),
                    reason: format!(
                        "Domain matched split-tunnel bypass '{matched_bypass}' (safe VPN-blocked site)."
                    ),
                    matched_rule: Some(matched_bypass),
                    category: Some("domain_bypass".into()),
                    encrypted_dns: self.shield_enabled,
                    pqc_protected: false,
                    timestamp: now_unix(),
                };
                return Ok(self.finalize(decision, record));
            }
        }

        let matched = force_dom
            .or_else(|| if force_app { norm_app.clone() } else { None })
            .unwrap_or_else(|| "default-pqc-tunnel".into());
        let reason = if force_app || matched != "default-pqc-tunnel" {
            format!("Forced into hybrid ML-KEM-768 + X25519 WireGuard tunnel by policy '{matched}'.")
        } else {
            "Routed through hybrid ML-KEM-768 + X25519 WireGuard exit tunnel (ChaCha20-Poly1305).".into()
        };

        let decision = RouteDecision {
            domain: host,
            app: norm_app,
            action: RouteAction::OracleExitWireGuard,
            stage: "split_router".into(),
            reason,
            matched_rule: Some(matched),
            category: Some("pqc_tunnel".into()),
            encrypted_dns: self.shield_enabled,
            pqc_protected: true,
            timestamp: now_unix(),
        };
        Ok(self.finalize(decision, record))
    }

    fn finalize(&mut self, decision: RouteDecision, record: bool) -> RouteDecision {
        if record {
            self.stats.total_evaluated += 1;
            match decision.action {
                RouteAction::ShieldBlock => self.stats.shield_blocked += 1,
                RouteAction::OracleExitWireGuard => self.stats.tunnel_routed += 1,
                RouteAction::DirectHttps => self.stats.direct_bypassed += 1,
            }
            self.recent_decisions.insert(0, decision.clone());
            self.recent_decisions.truncate(25);
            let _ = self.save_state();
        }
        decision
    }

    pub fn rules_view(&self) -> ShieldRulesView {
        let tracker_categories: BTreeMap<String, Vec<String>> = self
            .tracker_categories
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect();
        let default_tracker_count = tracker_categories.values().map(Vec::len).sum();
        ShieldRulesView {
            tracker_categories,
            default_tracker_count,
            custom_block_domains: self.custom_block_domains.iter().cloned().collect(),
            allow_domains: self.allow_domains.iter().cloned().collect(),
            bypass_domains: self.bypass_domains.iter().cloned().collect(),
            bypass_apps: self.bypass_apps.iter().cloned().collect(),
            force_tunnel_domains: self.force_tunnel_domains.iter().cloned().collect(),
            force_tunnel_apps: self.force_tunnel_apps.iter().cloned().collect(),
        }
    }

    pub fn status_view(&self) -> ShieldStatusView {
        let effective_mode = match (self.shield_enabled, self.tunnel_enabled, self.exit_node_online) {
            (true, true, true) => "SHIELD_AND_PQC_TUNNEL",
            (true, _, false) => "SHIELD_FALLBACK_EXIT_OFFLINE",
            (true, false, true) => "SHIELD_ONLY",
            (false, true, true) => "TUNNEL_ONLY",
            _ => "PASSIVE",
        };
        ShieldStatusView {
            shield_enabled: self.shield_enabled,
            tunnel_enabled: self.tunnel_enabled,
            exit_node_online: self.exit_node_online,
            effective_mode: effective_mode.into(),
            doh: self.active_doh(),
            rule_counts: RuleCounts {
                default_trackers: self.tracker_categories.values().map(BTreeSet::len).sum(),
                custom_blocked: self.custom_block_domains.len(),
                allowed_overrides: self.allow_domains.len(),
                bypass_domains: self.bypass_domains.len(),
                bypass_apps: self.bypass_apps.len(),
            },
            stats: self.stats.clone(),
            recent_decisions: self.recent_decisions.iter().take(10).cloned().collect(),
        }
    }
}

/// Perform an encrypted DNS-over-HTTPS (JSON) health probe against the configured resolver.
pub async fn probe_doh_endpoint(provider: &DohProvider, test_domain: &str) -> DohProbeResult {
    let domain = normalize_domain(test_domain);
    let query_domain = if domain.is_empty() {
        "example.com".to_string()
    } else {
        domain
    };
    let start = Instant::now();

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent("GhostShield-PQC/0.1.0")
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            return DohProbeResult {
                ok: false,
                status_code: None,
                provider: provider.name.clone(),
                url: provider.url.clone(),
                test_domain: query_domain,
                answers: Vec::new(),
                latency_ms: 0.0,
                checked_at: now_unix(),
                error: Some(err.to_string()),
            };
        }
    };

    let response = client
        .get(&provider.url)
        .header("Accept", "application/dns-json")
        .query(&[("name", query_domain.as_str()), ("type", "A")])
        .send()
        .await;

    let latency_ms = (start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;

    match response {
        Ok(resp) => {
            let status_code = resp.status().as_u16();
            let ok = resp.status().is_success();
            let mut answers = Vec::new();
            if let Ok(json_val) = resp.json::<serde_json::Value>().await {
                if let Some(arr) = json_val.get("Answer").and_then(|v| v.as_array()) {
                    for entry in arr.iter().take(4) {
                        if let Some(data) = entry.get("data").and_then(|v| v.as_str()) {
                            answers.push(data.to_string());
                        }
                    }
                }
            }
            DohProbeResult {
                ok,
                status_code: Some(status_code),
                provider: provider.name.clone(),
                url: provider.url.clone(),
                test_domain: query_domain,
                answers,
                latency_ms,
                checked_at: now_unix(),
                error: if ok {
                    None
                } else {
                    Some(format!("HTTP {status_code}"))
                },
            }
        }
        Err(err) => DohProbeResult {
            ok: false,
            status_code: None,
            provider: provider.name.clone(),
            url: provider.url.clone(),
            test_domain: query_domain,
            answers: Vec::new(),
            latency_ms,
            checked_at: now_unix(),
            error: Some(err.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shield_blocks_default_and_subdomain_trackers() {
        let mut engine = ShieldRouterEngine::new(None);
        let d1 = engine.evaluate_route("doubleclick.net", None, true).unwrap();
        assert_eq!(d1.action, RouteAction::ShieldBlock);
        assert_eq!(d1.stage, "shield_filter");
        assert_eq!(d1.matched_rule.as_deref(), Some("doubleclick.net"));

        let d2 = engine
            .evaluate_route("https://stats.g.doubleclick.net/pixel?id=42", None, true)
            .unwrap();
        assert_eq!(d2.action, RouteAction::ShieldBlock);
        assert_eq!(d2.domain, "stats.g.doubleclick.net");
        assert_eq!(engine.stats.shield_blocked, 2);
    }

    #[test]
    fn custom_block_and_allow_override_work() {
        let mut engine = ShieldRouterEngine::new(None);
        engine
            .add_rule("custom_block_domains", "spy.telemetry.example")
            .unwrap();
        assert_eq!(
            engine
                .evaluate_route("sub.spy.telemetry.example", None, false)
                .unwrap()
                .action,
            RouteAction::ShieldBlock
        );

        engine
            .add_rule("allow_domains", "spy.telemetry.example")
            .unwrap();
        assert_eq!(
            engine
                .evaluate_route("sub.spy.telemetry.example", None, false)
                .unwrap()
                .action,
            RouteAction::OracleExitWireGuard
        );
    }

    #[test]
    fn split_router_handles_domain_app_lan_and_force_tunnel() {
        let mut engine = ShieldRouterEngine::new(None);

        // Banking domain bypasses VPN over Direct HTTPS
        let bank = engine.evaluate_route("secure.chase.com", None, true).unwrap();
        assert_eq!(bank.action, RouteAction::DirectHttps);
        assert_eq!(bank.category.as_deref(), Some("domain_bypass"));
        assert!(!bank.pqc_protected);

        // App exclusion routes Direct HTTPS
        let upi = engine
            .evaluate_route("api.merchant.example", Some("upi-pay"), true)
            .unwrap();
        assert_eq!(upi.action, RouteAction::DirectHttps);
        assert_eq!(upi.category.as_deref(), Some("app_bypass"));

        // Private RFC1918 & IPv6 loopback always bypass
        assert_eq!(
            engine.evaluate_route("192.168.1.1", None, false).unwrap().action,
            RouteAction::DirectHttps
        );
        assert_eq!(
            engine.evaluate_route("::1", None, false).unwrap().action,
            RouteAction::DirectHttps
        );

        // Normal external domain uses PQC WireGuard exit
        let gh = engine.evaluate_route("github.com", None, true).unwrap();
        assert_eq!(gh.action, RouteAction::OracleExitWireGuard);
        assert!(gh.pqc_protected);

        // Force-tunnel overrides app bypass
        engine.add_rule("force_tunnel_apps", "upi-pay").unwrap();
        let forced = engine
            .evaluate_route("api.merchant.example", Some("upi-pay"), false)
            .unwrap();
        assert_eq!(forced.action, RouteAction::OracleExitWireGuard);
        assert!(forced.pqc_protected);
    }

    #[test]
    fn oracle_exit_offline_guardrail_keeps_shield_active() {
        let mut engine = ShieldRouterEngine::new(None);
        let status = engine.set_modes(Some(false), Some(true), Some(false));
        assert!(status.shield_enabled);
        assert_eq!(status.effective_mode, "SHIELD_FALLBACK_EXIT_OFFLINE");

        assert_eq!(
            engine
                .evaluate_route("doubleclick.net", None, false)
                .unwrap()
                .action,
            RouteAction::ShieldBlock
        );
        let fallback = engine.evaluate_route("github.com", None, false).unwrap();
        assert_eq!(fallback.action, RouteAction::DirectHttps);
        assert_eq!(fallback.matched_rule.as_deref(), Some("shield-only-fallback"));
    }

    #[test]
    fn doh_config_validation_and_persistence_round_trip() {
        let tmp = std::env::temp_dir().join(format!(
            "ghostshield-router-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let mut engine = ShieldRouterEngine::new(Some(tmp.clone()));
        assert!(engine
            .set_doh_provider("custom", Some("http://insecure.example/dns-query"))
            .is_err());

        let view = engine
            .set_doh_provider("custom", Some("https://dns.example.org/dns-query"))
            .unwrap();
        assert_eq!(view.active.id, "custom");
        engine.add_rule("bypass_domains", "custom-bank.test").unwrap();

        let reloaded = ShieldRouterEngine::new(Some(tmp.clone()));
        assert_eq!(reloaded.doh_provider_id, "custom");
        assert!(reloaded.bypass_domains.contains("custom-bank.test"));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn rejects_invalid_domains_duplicates_and_recovers_from_corrupt_state() {
        let tmp = std::env::temp_dir().join(format!(
            "ghostshield-corrupt-test-{}.json",
            std::process::id()
        ));
        std::fs::write(&tmp, "{not-valid-json").unwrap();

        let mut engine = ShieldRouterEngine::new(Some(tmp.clone()));
        assert!(engine.shield_enabled);

        assert!(engine.add_rule("bypass_domains", "bad domain.com").is_err());
        assert!(engine.add_rule("bypass_domains", "http://").is_err());
        assert!(engine.add_rule("bypass_domains", "...").is_err());
        assert!(engine.add_rule("bypass_domains", "a..b.com").is_err());

        engine.add_rule("bypass_domains", "mybank.example.com").unwrap();
        let dup = engine.add_rule("bypass_domains", "mybank.example.com");
        assert!(matches!(dup, Err(ShieldRouterError::RuleAlreadyExists(_))));

        let reloaded = ShieldRouterEngine::new(Some(tmp.clone()));
        assert!(reloaded.bypass_domains.contains("mybank.example.com"));
        let _ = std::fs::remove_file(&tmp);
    }
}
