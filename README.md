<p align="center">
  <img src="./assets/logo.png" alt="GhostShield PQC — Quantum-Ready Privacy logo" width="240" />
</p>

<h1 align="center">GhostShield PQC</h1>

<p align="center">
  <strong>Quantum-Ready Privacy — Cross-Platform Desktop App Powered by Pure-Rust PQC &amp; Standard Open-Source Tools</strong><br />
  Built for the <a href="https://phanisrikar231-svg.github.io/">Ghost Labs</a> / <a href="https://phanisrikar231-svg.github.io/ghostshield-pqc.html">Ghost Canvas</a> ecosystem (Linux, Windows, macOS).
</p>

---

## Downloads & Source (`v0.1.0` — Live Release)

- **Source Code (GitHub):** [https://github.com/phanisrikar231-svg/ghostshield-pqc](https://github.com/phanisrikar231-svg/ghostshield-pqc)
- **Latest Release (`v0.1.0`):** [https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/tag/v0.1.0](https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/tag/v0.1.0)
- **Project Overview Page:** [https://phanisrikar231-svg.github.io/ghostshield-pqc.html](https://phanisrikar231-svg.github.io/ghostshield-pqc.html)

| Platform | Package | Size | Direct Download (`v0.1.0`) |
| :--- | :--- | :--- | :--- |
| **Linux (Ubuntu / Debian)** | `.deb` (`amd64`) | 4.35 MiB | [Download `GhostShield-PQC-linux-amd64.deb`](https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/download/v0.1.0/GhostShield-PQC-linux-amd64.deb) |
| **Linux (Portable)** | `.AppImage` (`amd64`) | 79.1 MiB | [Download `GhostShield-PQC-linux-amd64.AppImage`](https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/download/v0.1.0/GhostShield-PQC-linux-amd64.AppImage) |
| **Windows (x64 Installer)** | `.exe` (NSIS) | 3.59 MiB | [Download `GhostShield-PQC-windows-x64-setup.exe`](https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/download/v0.1.0/GhostShield-PQC-windows-x64-setup.exe) |
| **Windows (x64 MSI)** | `.msi` | 4.57 MiB | [Download `GhostShield-PQC-windows-x64.msi`](https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/download/v0.1.0/GhostShield-PQC-windows-x64.msi) |
| **macOS (Apple Silicon & Intel)** | `.dmg` (Universal) | 10.7 MiB | [Download `GhostShield-PQC-macos-universal.dmg`](https://github.com/phanisrikar231-svg/ghostshield-pqc/releases/download/v0.1.0/GhostShield-PQC-macos-universal.dmg) |

---

## Consumer-First Experience
- **One Big Power Button:** Instant plain-English protection status (*"Your connection is shielded"*, *"Quantum Tunnel active"*, *"Trackers blocked today"*).
- **Three Everyday Controls:**
  1. **Tracker & Ad Shield** — Simple ON/OFF toggle blocking trackers, ads, and app telemetry on your device plus encrypted DNS-over-HTTPS (DoH).
  2. **Quantum-Safe Tunnel** — Simple ON/OFF toggle + 1-click **Paste Pairing Code** (`pqvpn://...`) with native Linux WireGuard activation (`wg-quick` via `pkexec`) and 1-click `wg0.conf` export for Windows & macOS WireGuard apps.
  3. **Bypass Apps & Websites (Split Tunnel)** — Search/add banking sites, games, or local apps (e.g., `bank.example.com`, `steam`) to connect directly without breaking VPN-sensitive services.
- **Collapsed *Advanced & Server Setup* Drawer:** Step-by-step **Oracle Cloud Always Free** 4-step setup wizard (`cloud-init` for `VM.Standard.A1.Flex` or `VM.Standard.E2.1.Micro` on UDP `51820`), encrypted DoH provider testing, Linux `nftables` DNS-leak firewall controls, quantum key rotation, and `wg0.conf` export.

## Real Open-Source Engines Under the Hood
- **Post-Quantum Cryptography (Pure Rust):** RustCrypto `ml-kem` (NIST FIPS 203 `ML-KEM-768`), RustCrypto `ml-dsa` (NIST FIPS 204 `ML-DSA-65`), `x25519-dalek`, and `hkdf` + `sha2` (`HKDF-SHA256`).
- **Cross-Platform System Networking (`#[cfg(target_os = ...)]`):**
  - **Linux:** Direct `wg`, `wg-quick`, `nft` (`nftables`), `resolvectl` / `/etc/resolv.conf`, and `pkexec`.
  - **Windows:** Detects WireGuard for Windows (`wireguard.exe` / `wg.exe`), `sc` tunnel status, `netsh` DNS inspection, and stages ready-to-import `wg0.conf` under `%APPDATA%\GhostShieldPQC`.
  - **macOS:** Detects WireGuard for macOS (`/Applications/WireGuard.app` or Homebrew `wg-quick`), `scutil --dns` / `/etc/resolv.conf`, and stages `0600` `wg0.conf` under `~/Library/Application Support/GhostShieldPQC`.
- **Upstream Attribution:** Apache-2.0 / MPL-2.0 — see [`NOTICE`](./NOTICE).

---

## Build, Test & Release From Source

```bash
# Run full Rust unit & integration tests
cd src-tauri && cargo test --all-targets

# Build desktop app & installer for the current OS
cd .. && npm run build

# Publish a new 3-OS release (Linux, Windows, macOS) via GitHub Actions
git tag v0.1.1
git push origin v0.1.1
```
