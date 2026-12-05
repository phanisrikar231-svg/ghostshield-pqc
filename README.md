<p align="center">
  <img src="./assets/logo.png" alt="GhostShield PQC — Quantum-Ready Privacy logo" width="240" />
</p>

<h1 align="center">GhostShield PQC</h1>

<p align="center">
  <strong>Quantum-Ready Privacy — Cross-Platform Desktop App Powered by Pure-Rust PQC &amp; Standard Open-Source Tools</strong><br />
  Built for the <a href="https://phanisrikar231-svg.github.io/">Ghost Labs</a> / Ghost Canvas ecosystem (Linux, Windows, macOS).
</p>

---

## Consumer-First Experience
- **One Big Power Button:** Instant plain-English protection status (*"Your connection is shielded"*, *"Quantum Tunnel active"*, *"Trackers blocked today"*).
- **Three Everyday Controls:**
  1. **Tracker & Ad Shield** — Simple ON/OFF toggle blocking trackers, ads, and app telemetry on your device.
  2. **Quantum-Safe Tunnel** — Simple ON/OFF toggle + 1-click **Paste Pairing Code** (`pqvpn://...`) with native Linux WireGuard activation (`wg-quick` via `pkexec`) and 1-click `wg0.conf` export for Windows & macOS WireGuard apps.
  3. **Bypass Apps & Websites** — Search/add banking sites, games, or local apps (e.g., `bank.example.com`, `steam`) to skip the tunnel cleanly.
- **Collapsed *Advanced & Server Setup* Drawer:** Step-by-step **Oracle Cloud Always Free** 4-step setup wizard (`cloud-init` for Arm A1 / AMD Micro on UDP `51820`), encrypted DoH provider testing, Linux `nftables` DNS-leak firewall controls, quantum key rotation, and `wg0.conf` export.

## Real Open-Source Engines Under the Hood
- **Post-Quantum Cryptography (Pure Rust):** RustCrypto `ml-kem` (NIST FIPS 203 `ML-KEM-768`), RustCrypto `ml-dsa` (NIST FIPS 204 `ML-DSA-65`), `x25519-dalek`, and `hkdf` + `sha2` (`HKDF-SHA256`).
- **Cross-Platform System Networking (`#[cfg(target_os = ...)]`):**
  - **Linux:** Direct `wg`, `wg-quick`, `nft` (`nftables`), `resolvectl` / `/etc/resolv.conf`, and `pkexec`.
  - **Windows:** Detects WireGuard for Windows (`wireguard.exe` / `wg.exe`), `sc` tunnel status, `netsh` DNS inspection, and stages ready-to-import `wg0.conf` under `%APPDATA%\GhostShieldPQC`.
  - **macOS:** Detects WireGuard for macOS (`/Applications/WireGuard.app` or Homebrew `wg-quick`), `scutil --dns` / `/etc/resolv.conf`, and stages `0600` `wg0.conf` under `~/Library/Application Support/GhostShieldPQC`.
- **Upstream Attribution:** Apache-2.0 / MPL-2.0 — see [`NOTICE`](./NOTICE).

---

## Downloads (Linux, Windows, macOS)

Release installers are built automatically via GitHub Actions (`.github/workflows/release.yml`) using `tauri-apps/tauri-action` when a release tag (`v*`) is pushed:
- **Linux (`.deb`):** `https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/latest/download/GhostShield-PQC-linux-amd64.deb`
- **Windows (`.exe`):** `https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/latest/download/GhostShield-PQC-windows-x64-setup.exe`
- **macOS Universal (`.dmg`):** `https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/latest/download/GhostShield-PQC-macos-universal.dmg`

## Build, Test & Release

```bash
# Run full Rust unit & integration tests
cd src-tauri && cargo test --all-targets

# Build desktop app & installer for the current OS
cd .. && npm run build

# Publish a 3-OS release (Linux, Windows, macOS) via GitHub Actions
git tag v0.1.0
git push origin v0.1.0
```
