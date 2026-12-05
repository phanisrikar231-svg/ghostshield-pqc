//! Oracle Cloud Always Free "Easy Connect" Ubuntu cloud-init generator & guardrails.
//!
//! Provides plain-English, step-by-step Oracle Cloud Console setup instructions
//! alongside a ready-to-paste Ubuntu `#cloud-config` script for Always Free VMs
//! (`VM.Standard.A1.Flex` Arm A1 or `VM.Standard.E2.1.Micro` AMD Micro) on UDP 51820.

use crate::pqc_tunnel::{ClientPublicIdentity, PairingBundle, PqcTunnelManager};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OracleConnectError {
    #[error("Invalid UDP port ({0}). Please choose a port between 1 and 65535 (default is 51820).")]
    InvalidPort(u16),
    #[error("Unknown Oracle VM shape '{0}'. Choose 'arm-a1' (VM.Standard.A1.Flex) or 'amd-micro' (VM.Standard.E2.1.Micro).")]
    UnknownShape(String),
    #[error("Could not generate preview pairing code: {0}")]
    PairingGeneration(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleRegion {
    pub id: String,
    pub label: String,
    pub country: String,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleVmShape {
    pub id: String,
    pub shape: String,
    pub arch: String,
    pub resources: String,
    pub reclamation_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdleReclamationGuardrails {
    pub provider: String,
    pub cost: String,
    pub outbound_allowance: String,
    pub idle_window_days: u8,
    pub utilization_threshold_percent: u8,
    pub account_inactivity_days: u8,
    pub capacity_tip: String,
    pub warning: String,
    pub shield_mode_fallback: String,
    pub paid_vps_alternative: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EasyConnectStep {
    pub step: u8,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleMetadataView {
    pub regions: Vec<OracleRegion>,
    pub shapes: Vec<OracleVmShape>,
    pub guardrails: IdleReclamationGuardrails,
    pub steps: Vec<EasyConnectStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudInitRequest {
    pub region: Option<String>,
    pub shape_id: Option<String>,
    pub udp_port: Option<u16>,
    pub server_label: Option<String>,
    pub preview_host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudInitResult {
    pub region: String,
    pub region_label: String,
    pub shape_id: String,
    pub shape_name: String,
    pub shape_arch: String,
    pub udp_port: u16,
    pub server_label: String,
    pub client_identity: ClientPublicIdentity,
    pub preview_pairing_uri: String,
    pub preview_pairing: PairingBundle,
    pub guardrails: IdleReclamationGuardrails,
    pub steps: Vec<EasyConnectStep>,
    pub cloud_init_yaml: String,
}

pub fn oracle_regions() -> Vec<OracleRegion> {
    vec![
        OracleRegion {
            id: "ap-singapore-1".into(),
            label: "Singapore".into(),
            country: "SG".into(),
            tier: "Always Free (10 TB/mo outbound)".into(),
        },
        OracleRegion {
            id: "eu-frankfurt-1".into(),
            label: "Germany (Frankfurt)".into(),
            country: "DE".into(),
            tier: "Always Free (10 TB/mo outbound)".into(),
        },
        OracleRegion {
            id: "us-ashburn-1".into(),
            label: "US East (Ashburn)".into(),
            country: "US".into(),
            tier: "Always Free (10 TB/mo outbound)".into(),
        },
        OracleRegion {
            id: "us-phoenix-1".into(),
            label: "US West (Phoenix)".into(),
            country: "US".into(),
            tier: "Always Free (10 TB/mo outbound)".into(),
        },
        OracleRegion {
            id: "ap-mumbai-1".into(),
            label: "India West (Mumbai)".into(),
            country: "IN".into(),
            tier: "Always Free (10 TB/mo outbound)".into(),
        },
        OracleRegion {
            id: "ap-hyderabad-1".into(),
            label: "India South (Hyderabad)".into(),
            country: "IN".into(),
            tier: "Always Free (10 TB/mo outbound)".into(),
        },
        OracleRegion {
            id: "uk-london-1".into(),
            label: "UK South (London)".into(),
            country: "GB".into(),
            tier: "Always Free (10 TB/mo outbound)".into(),
        },
        OracleRegion {
            id: "ap-tokyo-1".into(),
            label: "Japan East (Tokyo)".into(),
            country: "JP".into(),
            tier: "Always Free (10 TB/mo outbound)".into(),
        },
    ]
}

pub fn oracle_vm_shapes() -> Vec<OracleVmShape> {
    vec![
        OracleVmShape {
            id: "arm-a1".into(),
            shape: "VM.Standard.A1.Flex".into(),
            arch: "arm64 (Ampere Altra)".into(),
            resources: "1-4 OCPU, 6-24 GB RAM (Always Free)".into(),
            reclamation_note: "Reclaimable if below 20% CPU, network, AND memory utilization for 7 consecutive days.".into(),
        },
        OracleVmShape {
            id: "amd-micro".into(),
            shape: "VM.Standard.E2.1.Micro".into(),
            arch: "x86_64 (AMD EPYC)".into(),
            resources: "1/8 OCPU, 1 GB RAM (Always Free)".into(),
            reclamation_note: "Reclaimable if below 20% CPU and network utilization for 7 consecutive days.".into(),
        },
    ]
}

pub fn idle_reclamation_guardrails() -> IdleReclamationGuardrails {
    IdleReclamationGuardrails {
        provider: "Oracle Cloud Always Free".into(),
        cost: "₹0/month (Always Free Tier)".into(),
        outbound_allowance: "10 TB/month outbound traffic in your Home Region".into(),
        idle_window_days: 7,
        utilization_threshold_percent: 20,
        account_inactivity_days: 30,
        capacity_tip: "If Oracle shows \"Out of host capacity\" when creating a VM (common on Arm A1 in busy regions), try switching Availability Domain (AD-1/AD-2/AD-3), lowering Arm A1 to 1 OCPU / 6 GB RAM, retrying later, or choosing VM.Standard.E2.1.Micro (AMD Micro), which is usually available immediately.".into(),
        warning: "Oracle may stop or reclaim Always Free VMs if usage stays below 20% (CPU, network, and Arm A1 memory) for 7 consecutive days, or if your Oracle account is inactive for 30 days.".into(),
        shield_mode_fallback: "Even if your Oracle server is stopped or reclaimed, GhostShield PQC automatically keeps Tracker & Ad Shield and Encrypted DNS running locally on your device until you re-link a server.".into(),
        paid_vps_alternative: "Want a server that is never reclaimed when idle? You can run the exact same setup script on any Ubuntu VPS (for example Hetzner Cloud ~€5.99/mo with 20 TB traffic).".into(),
    }
}

pub fn easy_connect_steps_for_port(udp_port: u16) -> Vec<EasyConnectStep> {
    vec![
        EasyConnectStep {
            step: 1,
            title: "Create an Oracle Cloud Always Free account & pick your Home Region".into(),
            detail: "Sign up for an Oracle Cloud Always Free account and choose your Home Region carefully (this is the country your VPN traffic will exit from, and Oracle does not let you change your Home Region later).".into(),
        },
        EasyConnectStep {
            step: 2,
            title: "Create an Ubuntu VM and paste the setup script".into(),
            detail: "In Oracle Cloud Console, go to Compute -> Instances -> Create instance. Pick Ubuntu (24.04 LTS) and an Always Free shape (VM.Standard.A1.Flex or VM.Standard.E2.1.Micro), expand Advanced options -> Initialization, paste the cloud-init script below into \"Paste cloud-init script\", and click Create.".into(),
        },
        EasyConnectStep {
            step: 3,
            title: format!("Open UDP port {udp_port} in your VCN Security List"),
            detail: format!("Go to Networking -> Virtual Cloud Networks -> [Your VCN] -> [Public Subnet] -> Security List, and click Add Ingress Rules. Set Source CIDR to 0.0.0.0/0, IP Protocol to UDP, and Destination Port Range to {udp_port} (the Ubuntu VM firewall also allows UDP {udp_port} automatically via the setup script)."),
        },
        EasyConnectStep {
            step: 4,
            title: "Copy your Public IP & pairing code into GhostShield PQC".into(),
            detail: "Wait ~2 minutes for the VM to finish booting, copy the instance's Public IP address from the Instance details page, check the generated pqvpn:// pairing code on the VM (run: sudo cat /etc/ghostshield-pqc/pairing.uri), and paste it into \"Paste pairing code\" on the GhostShield PQC main screen.".into(),
        },
    ]
}

pub fn easy_connect_steps() -> Vec<EasyConnectStep> {
    easy_connect_steps_for_port(51820)
}

pub fn oracle_metadata_view() -> OracleMetadataView {
    OracleMetadataView {
        regions: oracle_regions(),
        shapes: oracle_vm_shapes(),
        guardrails: idle_reclamation_guardrails(),
        steps: easy_connect_steps(),
    }
}

fn sanitize_label(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "ghostshield-exit-01".into()
    } else {
        cleaned
    }
}

pub fn generate_oracle_cloud_init(
    tunnel: &PqcTunnelManager,
    req: &CloudInitRequest,
) -> Result<CloudInitResult, OracleConnectError> {
    let udp_port = req.udp_port.unwrap_or(51820);
    if udp_port == 0 {
        return Err(OracleConnectError::InvalidPort(udp_port));
    }

    let region = req
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ap-singapore-1")
        .to_string();

    let regions = oracle_regions();
    let region_label = regions
        .iter()
        .find(|r| r.id == region)
        .map(|r| r.label.clone())
        .unwrap_or_else(|| region.clone());

    let shape_id = req
        .shape_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("arm-a1")
        .to_string();

    let shapes = oracle_vm_shapes();
    let shape_meta = shapes
        .iter()
        .find(|s| s.id == shape_id)
        .ok_or_else(|| OracleConnectError::UnknownShape(shape_id.clone()))?;

    let server_label = sanitize_label(req.server_label.as_deref().unwrap_or("ghostshield-exit-01"));

    let preview_host = req
        .preview_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("203.0.113.42");

    let client_id = tunnel.client_public_identity();
    let preview_pairing = tunnel
        .generate_server_pairing_uri(Some(preview_host), Some(udp_port), Some(&region))
        .map_err(|e| OracleConnectError::PairingGeneration(e.to_string()))?;
    let guardrails = idle_reclamation_guardrails();
    let steps = easy_connect_steps_for_port(udp_port);

    let cloud_init_yaml = format!(
        r#"#cloud-config
# ==============================================================================
# GhostShield PQC — Oracle Cloud Always Free Setup Script (Ubuntu 24.04 LTS)
# Home Region      : {region} ({region_label})
# VM Shape         : {shape_name} ({shape_arch})
# WireGuard Port   : UDP {udp_port}
# Client ML-DSA FP : {client_fp}
#
# SETUP NOTES:
#   1. Also allow UDP {udp_port} (Source CIDR 0.0.0.0/0) in Oracle Cloud Console:
#      Networking -> Virtual Cloud Networks -> [Your VCN] -> [Public Subnet] -> Security List.
#   2. If Oracle reports "Out of host capacity" on Arm A1, retry another
#      Availability Domain or choose VM.Standard.E2.1.Micro (AMD Micro).
#   3. Oracle Always Free may stop/reclaim VMs with <20% usage for 7 consecutive
#      days or accounts inactive for 30 days. GhostShield PQC keeps Tracker & Ad
#      Shield + Encrypted DNS active locally even if this server goes offline.
#      (Alternative: Hetzner Cloud VPS ~€5.99/mo, 20 TB never reclaims idle VMs.)
# ==============================================================================

package_update: true
package_upgrade: false

packages:
  - wireguard
  - wireguard-tools
  - nftables
  - iptables-persistent
  - qrencode
  - curl

write_files:
  - path: /etc/sysctl.d/99-ghostshield-pqc.conf
    permissions: "0644"
    content: |
      net.ipv4.ip_forward = 1
      net.ipv6.conf.all.forwarding = 1
      net.core.default_qdisc = fq
      net.ipv4.tcp_congestion_control = bbr

  - path: /etc/ghostshield-pqc/client-identity.json
    permissions: "0600"
    content: |
      {{
        "server_label": "{server_label}",
        "region": "{region}",
        "shape": "{shape_name}",
        "udp_port": {udp_port},
        "client_wg_public_key": "{client_wg_pub}",
        "client_mlkem_768_ek_sha256": "{client_kem_sha}",
        "client_mldsa_65_fingerprint": "{client_fp}",
        "client_mldsa_65_pk_b64u": "{client_dsa_pk}"
      }}

  - path: /usr/local/bin/ghostshield-pqc-bootstrap.sh
    permissions: "0755"
    content: |
      #!/usr/bin/env bash
      set -euo pipefail

      WG_PORT="{udp_port}"
      REGION="{region}"
      CLIENT_WG_PUB="{client_wg_pub}"
      STATE_DIR="/etc/ghostshield-pqc"
      mkdir -p "$STATE_DIR" /etc/wireguard
      chmod 700 "$STATE_DIR" /etc/wireguard

      # 1. Generate WireGuard server X25519 keypair + initial 32-byte PSK
      if [ ! -f "$STATE_DIR/server.key" ]; then
        wg genkey | tee "$STATE_DIR/server.key" | wg pubkey > "$STATE_DIR/server.pub"
        wg genpsk > "$STATE_DIR/pqc.psk"
        chmod 600 "$STATE_DIR/server.key" "$STATE_DIR/pqc.psk"
      fi

      SERVER_PRIV="$(cat "$STATE_DIR/server.key")"
      SERVER_PUB="$(cat "$STATE_DIR/server.pub")"
      INITIAL_PSK="$(cat "$STATE_DIR/pqc.psk")"
      SERVER_PUB_URL="$(printf '%s' "$SERVER_PUB" | tr '+/' '-_' | tr -d '=')"
      INITIAL_PSK_URL="$(printf '%s' "$INITIAL_PSK" | tr '+/' '-_' | tr -d '=')"
      EXT_IF="$(ip -o -4 route show to default | awk '{{print $5}}' | head -n1)"
      PUBLIC_IP="$(curl -4 -fsS --max-time 8 https://api.ipify.org || hostname -I | awk '{{print $1}}')"

      # 2. Configure WireGuard wg0 with PresharedKey slot
      cat > /etc/wireguard/wg0.conf <<WGCONF
      [Interface]
      Address = 10.66.0.1/24, fd42:42:42::1/64
      ListenPort = ${{WG_PORT}}
      PrivateKey = ${{SERVER_PRIV}}
      SaveConfig = false
      PostUp = iptables -I FORWARD 1 -i wg0 -j ACCEPT; iptables -I FORWARD 1 -o wg0 -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -t nat -A POSTROUTING -o ${{EXT_IF}} -j MASQUERADE
      PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -D FORWARD -o wg0 -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -t nat -D POSTROUTING -o ${{EXT_IF}} -j MASQUERADE

      [Peer]
      # GhostShield PQC Client (ML-DSA-65 FP: {client_fp})
      PublicKey = ${{CLIENT_WG_PUB}}
      PresharedKey = ${{INITIAL_PSK}}
      AllowedIPs = 10.66.0.2/32, fd42:42:42::2/128
      WGCONF
      chmod 600 /etc/wireguard/wg0.conf

      # 3. Allow UDP ${{WG_PORT}} in the Ubuntu VM firewall (remember to also allow UDP ${{WG_PORT}} in Oracle VCN Security List)
      iptables -C INPUT -p udp --dport "${{WG_PORT}}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport "${{WG_PORT}}" -j ACCEPT || true
      if command -v ufw >/dev/null 2>&1; then
        ufw allow "${{WG_PORT}}/udp" >/dev/null 2>&1 || true
      fi
      netfilter-persistent save >/dev/null 2>&1 || true
      sysctl --system >/dev/null 2>&1 || true
      systemctl enable --now wg-quick@wg0

      # 4. Save & print a valid URL-safe pqvpn:// pairing code for GhostShield PQC
      PAIR_URI="pqvpn://${{PUBLIC_IP}}:${{WG_PORT}}/pair?mode=bootstrap&v=1&region=${{REGION}}&wg=${{SERVER_PUB_URL}}&psk=${{INITIAL_PSK_URL}}"
      printf '%s\n' "$PAIR_URI" > "$STATE_DIR/pairing.uri"
      chmod 600 "$STATE_DIR/pairing.uri"

      cat > "$STATE_DIR/pairing-info.txt" <<INFO
      ======================================================================
      GhostShield PQC Exit Server Ready!
      Public IP : ${{PUBLIC_IP}}
      UDP Port  : ${{WG_PORT}} (also open UDP ${{WG_PORT}} in Oracle VCN Security List)
      Region    : ${{REGION}} ({region_label})

      Paste this pairing code into GhostShield PQC:
      ${{PAIR_URI}}
      ======================================================================
      INFO
      chmod 600 "$STATE_DIR/pairing-info.txt"
      cat "$STATE_DIR/pairing-info.txt"
      qrencode -t ansiutf8 < "$STATE_DIR/pairing.uri" || true

runcmd:
  - [ /usr/local/bin/ghostshield-pqc-bootstrap.sh ]

final_message: "GhostShield PQC Oracle exit server ready on UDP {udp_port}. Run 'sudo cat /etc/ghostshield-pqc/pairing.uri' to view your pqvpn:// pairing code."
"#,
        region = region,
        region_label = region_label,
        shape_name = shape_meta.shape,
        shape_arch = shape_meta.arch,
        udp_port = udp_port,
        client_fp = client_id.mldsa_fingerprint,
        server_label = server_label,
        client_wg_pub = client_id.wg_public_key,
        client_kem_sha = client_id.mlkem_ek_sha256,
        client_dsa_pk = client_id.mldsa_pk_b64u,
    );

    Ok(CloudInitResult {
        region,
        region_label,
        shape_id: shape_meta.id.clone(),
        shape_name: shape_meta.shape.clone(),
        shape_arch: shape_meta.arch.clone(),
        udp_port,
        server_label,
        client_identity: client_id,
        preview_pairing_uri: preview_pairing.uri.clone(),
        preview_pairing,
        guardrails,
        steps,
        cloud_init_yaml,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc_tunnel::parse_and_verify_pairing_uri;
    use crate::shield_router::{RouteAction, ShieldRouterEngine};

    #[test]
    fn generates_valid_arm_a1_cloud_init_with_clear_4_step_instructions_and_guardrails() {
        let tunnel = PqcTunnelManager::new();
        let req = CloudInitRequest {
            region: Some("ap-singapore-1".into()),
            shape_id: Some("arm-a1".into()),
            udp_port: Some(51820),
            server_label: None,
            preview_host: None,
        };
        let res = generate_oracle_cloud_init(&tunnel, &req).unwrap();
        assert_eq!(res.steps.len(), 4);
        assert!(res.steps[0].detail.contains("cannot") || res.steps[0].detail.contains("does not let you change"));
        assert!(res.steps[1].detail.contains("Compute -> Instances -> Create instance"));
        assert!(res.steps[1].detail.contains("Advanced options -> Initialization"));
        assert!(res.steps[2].detail.contains("Networking -> Virtual Cloud Networks"));
        assert!(res.steps[2].detail.contains("0.0.0.0/0"));
        assert!(res.steps[2].detail.contains("51820"));
        assert!(res.steps[3].detail.contains("Public IP address"));
        assert!(res.steps[3].detail.contains("pqvpn://"));

        assert!(res.guardrails.capacity_tip.contains("Out of host capacity"));
        assert!(res.guardrails.warning.contains("7 consecutive days"));
        assert!(res.guardrails.warning.contains("30 days"));
        assert!(res.guardrails.shield_mode_fallback.contains("Tracker & Ad Shield"));

        assert!(res.cloud_init_yaml.starts_with("#cloud-config"));
        assert!(res.cloud_init_yaml.contains("VM.Standard.A1.Flex"));
        assert!(res.cloud_init_yaml.contains("51820"));
        assert!(res.cloud_init_yaml.contains(&res.client_identity.wg_public_key));
        assert!(res.cloud_init_yaml.contains(&res.client_identity.mldsa_fingerprint));
        assert!(res.cloud_init_yaml.contains("mode=bootstrap"));
        assert!(res.cloud_init_yaml.contains("tr '+/' '-_'"));
        assert!(res.cloud_init_yaml.contains("Out of host capacity"));
        assert!(res.cloud_init_yaml.contains("Hetzner"));

        // Real FIPS 204 ML-DSA-65 verification on preview_pairing_uri
        let verified = parse_and_verify_pairing_uri(&res.preview_pairing_uri).unwrap();
        assert!(verified.bundle.verified);
        assert_eq!(verified.bundle.region, "ap-singapore-1");
        assert_eq!(verified.bundle.port, 51820);
    }

    #[test]
    fn supports_amd_micro_custom_port_and_updates_step_port_text() {
        let tunnel = PqcTunnelManager::new();
        let amd = generate_oracle_cloud_init(
            &tunnel,
            &CloudInitRequest {
                region: Some("eu-frankfurt-1".into()),
                shape_id: Some("amd-micro".into()),
                udp_port: Some(51822),
                server_label: Some("de-exit".into()),
                preview_host: Some("198.51.100.12".into()),
            },
        )
        .unwrap();
        assert!(amd.cloud_init_yaml.contains("VM.Standard.E2.1.Micro"));
        assert!(amd.cloud_init_yaml.contains("51822"));
        assert!(amd.steps[2].detail.contains("51822"));
        assert!(amd.preview_pairing_uri.starts_with("pqvpn://198.51.100.12:51822/pair?"));

        assert!(generate_oracle_cloud_init(
            &tunnel,
            &CloudInitRequest {
                region: None,
                shape_id: None,
                udp_port: Some(0),
                server_label: None,
                preview_host: None,
            }
        )
        .is_err());

        assert!(generate_oracle_cloud_init(
            &tunnel,
            &CloudInitRequest {
                region: None,
                shape_id: Some("invalid-shape".into()),
                udp_port: Some(51820),
                server_label: None,
                preview_host: None,
            }
        )
        .is_err());
    }

    #[test]
    fn idle_reclamation_triggers_shield_fallback_and_relinks_cleanly() {
        let mut router = ShieldRouterEngine::new(None);
        let mut tunnel = PqcTunnelManager::new();

        let offline = router.set_modes(Some(false), Some(true), Some(false));
        assert!(offline.shield_enabled, "Shield Mode must stay forced ON on exit drop");
        assert_eq!(offline.effective_mode, "SHIELD_FALLBACK_EXIT_OFFLINE");
        assert_eq!(
            router.evaluate_route("doubleclick.net", None, false).unwrap().action,
            RouteAction::ShieldBlock
        );
        assert_eq!(
            router.evaluate_route("github.com", None, false).unwrap().action,
            RouteAction::DirectHttps
        );

        let ci = generate_oracle_cloud_init(
            &tunnel,
            &CloudInitRequest {
                region: Some("ap-mumbai-1".into()),
                shape_id: Some("arm-a1".into()),
                udp_port: Some(51820),
                server_label: None,
                preview_host: Some("203.0.113.90".into()),
            },
        )
        .unwrap();
        let paired = tunnel.pair_from_uri(&ci.preview_pairing_uri, None).unwrap();
        assert!(paired.pairing.verified);
        let restored = router.set_modes(None, None, Some(true));
        assert_eq!(restored.effective_mode, "SHIELD_AND_PQC_TUNNEL");
        assert_eq!(
            router.evaluate_route("github.com", None, false).unwrap().action,
            RouteAction::OracleExitWireGuard
        );
    }
}
