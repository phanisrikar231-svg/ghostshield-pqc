pub mod oracle_connect;
pub mod pqc_tunnel;
pub mod shield_router;
pub mod system_tools;

use oracle_connect::{
    generate_oracle_cloud_init, oracle_metadata_view, CloudInitRequest, CloudInitResult,
    OracleMetadataView,
};
use pqc_tunnel::{HandshakeView, PairResultView, PairingBundle, PqcStatusView, PqcTunnelManager};
use serde::Serialize;
use shield_router::{
    probe_doh_endpoint, DohConfigView, DohProbeResult, RouteDecision, ShieldRouterEngine,
    ShieldRulesView, ShieldStatusView,
};
use std::sync::Mutex;
use system_tools::{
    apply_system_tunnel, detect_system_tools, disconnect_system_tunnel, set_system_shield_firewall,
    user_config_dir, SystemActionResult, SystemToolsStatus,
};
use tauri::State;

pub struct AppState {
    pub router: Mutex<ShieldRouterEngine>,
    pub tunnel: Mutex<PqcTunnelManager>,
}

impl Default for AppState {
    fn default() -> Self {
        let cfg_dir = user_config_dir();
        let state_file = cfg_dir.join("state.json");
        let tunnel_file = cfg_dir.join("tunnel_identity.json");
        Self {
            router: Mutex::new(ShieldRouterEngine::new(Some(state_file))),
            tunnel: Mutex::new(PqcTunnelManager::new_with_state(Some(tunnel_file))),
        }
    }
}

fn active_dns_override(state: &AppState) -> Option<String> {
    let router = state.router.lock().ok()?;
    router.active_doh().bootstrap_ip
}

#[derive(Debug, Clone, Serialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub platform: &'static str,
    pub tagline: &'static str,
    pub phase: &'static str,
    pub sections: Vec<&'static str>,
}

#[tauri::command]
fn get_app_info() -> AppInfo {
    AppInfo {
        name: "GhostShield PQC",
        version: env!("CARGO_PKG_VERSION"),
        platform: std::env::consts::OS,
        tagline: "Quantum-Ready Privacy",
        phase: "Consumer Privacy UI · Pure-Rust PQC · Cross-Platform WireGuard & Shield",
        sections: vec![
            "Shield",
            "Split Tunnel",
            "PQC Tunnel",
            "Oracle Cloud Easy Connect",
        ],
    }
}

#[tauri::command]
fn get_shield_status(state: State<'_, AppState>) -> Result<ShieldStatusView, String> {
    let router = state.router.lock().map_err(|e| e.to_string())?;
    Ok(router.status_view())
}

#[tauri::command]
fn set_protection_modes(
    state: State<'_, AppState>,
    shield_enabled: Option<bool>,
    tunnel_enabled: Option<bool>,
    exit_node_online: Option<bool>,
) -> Result<ShieldStatusView, String> {
    let mut router = state.router.lock().map_err(|e| e.to_string())?;
    Ok(router.set_modes(shield_enabled, tunnel_enabled, exit_node_online))
}

#[tauri::command]
fn evaluate_route(
    state: State<'_, AppState>,
    domain: String,
    app: Option<String>,
) -> Result<RouteDecision, String> {
    let mut router = state.router.lock().map_err(|e| e.to_string())?;
    router
        .evaluate_route(&domain, app.as_deref(), true)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_shield_rules(state: State<'_, AppState>) -> Result<ShieldRulesView, String> {
    let router = state.router.lock().map_err(|e| e.to_string())?;
    Ok(router.rules_view())
}

#[tauri::command]
fn add_shield_rule(
    state: State<'_, AppState>,
    list_name: String,
    value: String,
) -> Result<ShieldRulesView, String> {
    let mut router = state.router.lock().map_err(|e| e.to_string())?;
    router
        .add_rule(&list_name, &value)
        .map_err(|e| e.to_string())?;
    Ok(router.rules_view())
}

#[tauri::command]
fn remove_shield_rule(
    state: State<'_, AppState>,
    list_name: String,
    value: String,
) -> Result<ShieldRulesView, String> {
    let mut router = state.router.lock().map_err(|e| e.to_string())?;
    router
        .remove_rule(&list_name, &value)
        .map_err(|e| e.to_string())?;
    Ok(router.rules_view())
}

#[tauri::command]
fn get_doh_config(state: State<'_, AppState>) -> Result<DohConfigView, String> {
    let router = state.router.lock().map_err(|e| e.to_string())?;
    Ok(router.doh_view())
}

#[tauri::command]
fn set_doh_provider(
    state: State<'_, AppState>,
    provider_id: String,
    custom_url: Option<String>,
) -> Result<DohConfigView, String> {
    let mut router = state.router.lock().map_err(|e| e.to_string())?;
    router
        .set_doh_provider(&provider_id, custom_url.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn probe_doh(
    state: State<'_, AppState>,
    test_domain: Option<String>,
) -> Result<DohProbeResult, String> {
    let active = {
        let router = state.router.lock().map_err(|e| e.to_string())?;
        router.active_doh()
    };
    let probe = probe_doh_endpoint(&active, test_domain.as_deref().unwrap_or("example.com")).await;
    if let Ok(mut router) = state.router.lock() {
        router.record_doh_probe(probe.clone());
    }
    Ok(probe)
}

#[tauri::command]
fn get_pqc_status(state: State<'_, AppState>) -> Result<PqcStatusView, String> {
    let tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
    Ok(tunnel.status_view())
}

#[tauri::command]
fn rotate_hybrid_psk(state: State<'_, AppState>) -> Result<HandshakeView, String> {
    let mut tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
    tunnel.rotate_psk().map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_pairing_uri_cmd(
    state: State<'_, AppState>,
    host: Option<String>,
    port: Option<u16>,
    region: Option<String>,
) -> Result<PairingBundle, String> {
    let tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
    tunnel
        .generate_server_pairing_uri(host.as_deref(), port, region.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn pair_from_uri_cmd(state: State<'_, AppState>, uri: String) -> Result<PairResultView, String> {
    let dns = active_dns_override(&state);
    let res = {
        let mut tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
        tunnel
            .pair_from_uri(&uri, dns.as_deref())
            .map_err(|e| e.to_string())?
    };
    if let Ok(mut router) = state.router.lock() {
        router.set_modes(None, Some(true), Some(true));
    }
    Ok(res)
}

#[tauri::command]
fn get_wg_config(
    state: State<'_, AppState>,
    allowed_ips: Option<String>,
    endpoint_override: Option<String>,
) -> Result<String, String> {
    let dns = active_dns_override(&state);
    let tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
    Ok(tunnel.render_wg_config(
        allowed_ips.as_deref(),
        endpoint_override.as_deref(),
        dns.as_deref(),
    ))
}

#[tauri::command]
fn get_oracle_metadata() -> OracleMetadataView {
    oracle_metadata_view()
}

#[tauri::command]
fn generate_oracle_cloud_init_cmd(
    state: State<'_, AppState>,
    region: Option<String>,
    shape_id: Option<String>,
    udp_port: Option<u16>,
    server_label: Option<String>,
) -> Result<CloudInitResult, String> {
    let tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
    generate_oracle_cloud_init(
        &tunnel,
        &CloudInitRequest {
            region,
            shape_id,
            udp_port,
            server_label,
            preview_host: None,
        },
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_system_tools_status() -> SystemToolsStatus {
    detect_system_tools()
}

#[tauri::command]
fn apply_system_tunnel_cmd(
    state: State<'_, AppState>,
    allow_unpaired: Option<bool>,
) -> Result<SystemActionResult, String> {
    let dns = active_dns_override(&state);
    let (wg_conf, is_paired) = {
        let tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
        (
            tunnel.render_wg_config(None, None, dns.as_deref()),
            tunnel.is_paired(),
        )
    };
    let result = apply_system_tunnel(&wg_conf, is_paired, allow_unpaired.unwrap_or(false), None)
        .map_err(|e| e.to_string())?;
    if result.active {
        if let Ok(mut router) = state.router.lock() {
            router.set_modes(None, Some(true), Some(true));
        }
    }
    Ok(result)
}

#[tauri::command]
fn disconnect_system_tunnel_cmd(state: State<'_, AppState>) -> Result<SystemActionResult, String> {
    let result = disconnect_system_tunnel().map_err(|e| e.to_string())?;
    if let Ok(mut router) = state.router.lock() {
        router.set_modes(None, Some(false), None);
    }
    Ok(result)
}

#[tauri::command]
fn set_system_shield_firewall_cmd(
    state: State<'_, AppState>,
    enable: bool,
) -> Result<SystemActionResult, String> {
    let udp_port = {
        let tunnel = state.tunnel.lock().map_err(|e| e.to_string())?;
        tunnel.peer_port
    };
    set_system_shield_firewall(enable, udp_port, None).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            get_shield_status,
            set_protection_modes,
            evaluate_route,
            get_shield_rules,
            add_shield_rule,
            remove_shield_rule,
            get_doh_config,
            set_doh_provider,
            probe_doh,
            get_pqc_status,
            rotate_hybrid_psk,
            generate_pairing_uri_cmd,
            pair_from_uri_cmd,
            get_wg_config,
            get_oracle_metadata,
            generate_oracle_cloud_init_cmd,
            get_system_tools_status,
            apply_system_tunnel_cmd,
            disconnect_system_tunnel_cmd,
            set_system_shield_firewall_cmd
        ])
        .run(tauri::generate_context!())
        .expect("error while running GhostShield PQC Tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_info_exposes_platform_and_navigation_sections() {
        let info = get_app_info();
        assert_eq!(info.name, "GhostShield PQC");
        assert_eq!(info.version, "0.1.0");
        assert_eq!(info.platform, std::env::consts::OS);
        assert_eq!(
            info.sections,
            vec!["Shield", "Split Tunnel", "PQC Tunnel", "Oracle Cloud Easy Connect"]
        );
    }

    #[test]
    fn active_dns_override_matches_selected_doh_provider() {
        let state = AppState {
            router: Mutex::new(ShieldRouterEngine::new(None)),
            tunnel: Mutex::new(PqcTunnelManager::new()),
        };
        assert_eq!(active_dns_override(&state).as_deref(), Some("1.1.1.1"));
        state
            .router
            .lock()
            .unwrap()
            .set_doh_provider("quad9-secured", None)
            .unwrap();
        assert_eq!(active_dns_override(&state).as_deref(), Some("9.9.9.9"));
    }
}
