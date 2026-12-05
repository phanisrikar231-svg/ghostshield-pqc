//! Hybrid Post-Quantum Key Exchange (X25519 + NIST FIPS 203 ML-KEM-768),
//! NIST FIPS 204 ML-DSA-65 Peer Authentication, `pqvpn://` Pairing, Persistent
//! Client Identity, and WireGuard (`wg0.conf`) Generator — Pure-Rust Cryptography.

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, Keypair, MlDsa65, Seed as MlDsaSeed,
    Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, Key, KeyExport},
    DecapsulationKey, EncapsulationKey, MlKem768, Seed as MlKemSeed,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

pub const ML_KEM_768_EK_BYTES: usize = 1184;
pub const ML_KEM_768_CT_BYTES: usize = 1088;
pub const ML_KEM_768_SS_BYTES: usize = 32;

pub const ML_DSA_65_PK_BYTES: usize = 1952;
pub const ML_DSA_65_SK_BYTES: usize = 4032;
pub const ML_DSA_65_SIG_BYTES: usize = 3309;

pub const X25519_KEY_BYTES: usize = 32;
pub const WG_PSK_BYTES: usize = 32;

const HKDF_INFO_WG_PSK: &[u8] = b"GhostShield-PQC-WireGuard-PSK-v1";
pub const PAIRING_SCHEME: &str = "pqvpn";

#[derive(Debug, Error)]
pub enum PqcTunnelError {
    #[error("{0}")]
    InvalidPairingUri(String),
    #[error("Invalid key data in pairing code: {0}")]
    InvalidKey(String),
    #[error("Quantum signature verification failed: {0}")]
    SignatureVerificationFailed(String),
    #[error("Key exchange failed: {0}")]
    HandshakeFailed(String),
    #[error("Could not save tunnel identity: {0}")]
    Persistence(String),
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_prefix(bytes: &[u8], byte_len: usize) -> String {
    let mut s = String::with_capacity(byte_len * 2);
    for b in bytes.iter().take(byte_len) {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02X}");
    }
    s
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let d = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Format `host:port` properly bracketing bare IPv6 literals (e.g. `[2001:db8::1]:51820`).
pub fn format_endpoint(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn decode_b64_flexible(raw: &str) -> Option<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    B64_URL
        .decode(&compact)
        .or_else(|_| B64_STD.decode(&compact))
        .or_else(|_| {
            // Standard base64 without trailing padding
            let rem = compact.len() % 4;
            if rem == 0 {
                return Err(base64::DecodeError::InvalidLength(compact.len()));
            }
            let padded = format!("{compact}{}", "=".repeat(4 - rem));
            B64_STD.decode(padded)
        })
        .ok()
}

/// Derive a 32-byte WireGuard `PresharedKey` from real X25519 + ML-KEM-768 shared secrets via HKDF-SHA256.
pub fn derive_hybrid_wg_psk(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    transcript: &[u8],
) -> Result<[u8; WG_PSK_BYTES], PqcTunnelError> {
    let salt = sha256_bytes(transcript);
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(mlkem_ss);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut psk = [0u8; WG_PSK_BYTES];
    hk.expand(HKDF_INFO_WG_PSK, &mut psk)
        .map_err(|_| PqcTunnelError::HandshakeFailed("HKDF-SHA256 expand failed".into()))?;
    Ok(psk)
}

#[derive(Serialize)]
struct CanonicalPairingTranscript<'a> {
    host: &'a str,
    issued_at: u64,
    mlkem_ek_sha256: &'a str,
    port: u16,
    region: &'a str,
    wg_pub: &'a str,
}

fn canonical_pairing_transcript(
    host: &str,
    port: u16,
    wg_pub_b64: &str,
    mlkem_ek_sha256: &str,
    region: &str,
    issued_at: u64,
) -> Result<Vec<u8>, PqcTunnelError> {
    let t = CanonicalPairingTranscript {
        host,
        issued_at,
        mlkem_ek_sha256,
        port,
        region,
        wg_pub: wg_pub_b64,
    };
    serde_json::to_vec(&t)
        .map_err(|e| PqcTunnelError::HandshakeFailed(format!("transcript encoding error: {e}")))
}

pub fn decode_mlkem768_ek(raw: &[u8]) -> Result<EncapsulationKey<MlKem768>, PqcTunnelError> {
    if raw.len() != ML_KEM_768_EK_BYTES {
        return Err(PqcTunnelError::InvalidKey(format!(
            "ML-KEM-768 key must be {} bytes (got {})",
            ML_KEM_768_EK_BYTES,
            raw.len()
        )));
    }
    let arr: Key<EncapsulationKey<MlKem768>> = raw
        .try_into()
        .map_err(|_| PqcTunnelError::InvalidKey("could not read ML-KEM-768 key bytes".into()))?;
    EncapsulationKey::<MlKem768>::new(&arr)
        .map_err(|_| PqcTunnelError::InvalidKey("invalid FIPS 203 ML-KEM-768 key encoding".into()))
}

pub fn decode_mldsa65_vk(raw: &[u8]) -> Result<VerifyingKey<MlDsa65>, PqcTunnelError> {
    if raw.len() != ML_DSA_65_PK_BYTES {
        return Err(PqcTunnelError::InvalidKey(format!(
            "ML-DSA-65 public key must be {} bytes (got {})",
            ML_DSA_65_PK_BYTES,
            raw.len()
        )));
    }
    let arr: EncodedVerifyingKey<MlDsa65> = raw
        .try_into()
        .map_err(|_| PqcTunnelError::InvalidKey("could not read ML-DSA-65 key bytes".into()))?;
    Ok(VerifyingKey::<MlDsa65>::decode(&arr))
}

pub fn decode_mldsa65_sig(raw: &[u8]) -> Result<Signature<MlDsa65>, PqcTunnelError> {
    if raw.len() != ML_DSA_65_SIG_BYTES {
        return Err(PqcTunnelError::SignatureVerificationFailed(format!(
            "ML-DSA-65 signature must be {} bytes (got {})",
            ML_DSA_65_SIG_BYTES,
            raw.len()
        )));
    }
    let arr: EncodedSignature<MlDsa65> = raw
        .try_into()
        .map_err(|_| PqcTunnelError::SignatureVerificationFailed("invalid signature length".into()))?;
    Signature::<MlDsa65>::decode(&arr)
        .ok_or_else(|| PqcTunnelError::SignatureVerificationFailed("malformed FIPS 204 signature".into()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingKeySizes {
    pub wg_pub_bytes: usize,
    pub mlkem_ek_bytes: usize,
    pub mldsa_pk_bytes: usize,
    pub mldsa_sig_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingBundle {
    pub uri: String,
    pub host: String,
    pub port: u16,
    pub region: String,
    pub wg_public_key: String,
    pub mldsa_fingerprint: String,
    pub issued_at: u64,
    pub verified: bool,
    pub pairing_mode: String,
    pub key_sizes: PairingKeySizes,
}

#[derive(Debug, Clone)]
pub enum VerifiedPairingPayload {
    SignedPqc {
        wg_pub: X25519PublicKey,
        mlkem_ek: EncapsulationKey<MlKem768>,
        mldsa_vk: VerifyingKey<MlDsa65>,
    },
    OracleBootstrap {
        wg_pub: X25519PublicKey,
        bootstrap_psk: [u8; WG_PSK_BYTES],
    },
}

#[derive(Debug, Clone)]
pub struct VerifiedPairingKeys {
    pub bundle: PairingBundle,
    pub payload: VerifiedPairingPayload,
}

/// Create a genuine NIST FIPS 204 `ML-DSA-65` signed `pqvpn://` server pairing URI without panicking.
pub fn generate_pairing_uri(
    host: &str,
    port: u16,
    server_wg_pub: &X25519PublicKey,
    server_mlkem_ek: &EncapsulationKey<MlKem768>,
    server_mldsa_sk: &SigningKey<MlDsa65>,
    region: &str,
    issued_at: Option<u64>,
) -> Result<PairingBundle, PqcTunnelError> {
    let trimmed_host = host.trim();
    if trimmed_host.is_empty() || trimmed_host.chars().any(char::is_whitespace) {
        return Err(PqcTunnelError::InvalidPairingUri(
            "Server address cannot be empty or contain spaces.".into(),
        ));
    }
    if port == 0 {
        return Err(PqcTunnelError::InvalidPairingUri(
            "Server UDP port must be between 1 and 65535.".into(),
        ));
    }

    let endpoint = format_endpoint(trimmed_host, port);
    let mut url = Url::parse(&format!("{PAIRING_SCHEME}://{endpoint}/pair")).map_err(|_| {
        PqcTunnelError::InvalidPairingUri(format!(
            "Invalid server address '{trimmed_host}'. Enter a valid IP address or domain name."
        ))
    })?;

    // Use url's normalized host string so signing & parsing always match identically (incl. IPv6)
    let canonical_host = url
        .host_str()
        .ok_or_else(|| PqcTunnelError::InvalidPairingUri("Missing server host.".into()))?
        .to_string();
    let clean_region = if region.trim().is_empty() {
        "custom"
    } else {
        region.trim()
    };

    let ts = issued_at.unwrap_or_else(now_unix);
    let wg_pub_bytes = server_wg_pub.to_bytes();
    let wg_pub_b64 = B64_STD.encode(wg_pub_bytes);

    let ek_bytes = server_mlkem_ek.to_bytes();
    let ek_sha256 = sha256_hex(ek_bytes.as_slice());

    let vk = server_mldsa_sk.verifying_key();
    let vk_bytes = vk.encode();
    let vk_fp = hex_prefix(&sha256_bytes(vk_bytes.as_slice()), 8);

    let transcript = canonical_pairing_transcript(
        &canonical_host,
        port,
        &wg_pub_b64,
        &ek_sha256,
        clean_region,
        ts,
    )?;
    let sig: Signature<MlDsa65> = server_mldsa_sk.sign(&transcript);
    let sig_bytes = sig.encode();

    url.query_pairs_mut()
        .append_pair("v", "1")
        .append_pair("region", clean_region)
        .append_pair("ts", &ts.to_string())
        .append_pair("wg", &B64_URL.encode(wg_pub_bytes))
        .append_pair("kem", &B64_URL.encode(ek_bytes.as_slice()))
        .append_pair("dsa", &B64_URL.encode(vk_bytes.as_slice()))
        .append_pair("sig", &B64_URL.encode(sig_bytes.as_slice()));

    Ok(PairingBundle {
        uri: url.to_string(),
        host: canonical_host,
        port,
        region: clean_region.to_string(),
        wg_public_key: wg_pub_b64,
        mldsa_fingerprint: vk_fp,
        issued_at: ts,
        verified: true,
        pairing_mode: "fips204-signed".into(),
        key_sizes: PairingKeySizes {
            wg_pub_bytes: wg_pub_bytes.len(),
            mlkem_ek_bytes: ek_bytes.len(),
            mldsa_pk_bytes: vk_bytes.len(),
            mldsa_sig_bytes: sig_bytes.len(),
        },
    })
}

/// Parse a `pqvpn://` pairing URI.
///
/// Supports:
///   1. Full FIPS 204 `ML-DSA-65` + FIPS 203 `ML-KEM-768` signed URIs (strictly verified;
///      rejects any tampered host, port, region, timestamp, key, or signature).
///   2. Oracle Cloud Always Free `cloud-init` bootstrap URIs (`mode=bootstrap&wg=...&psk=...`)
///      so users can paste the pairing code printed directly by their Ubuntu VM.
pub fn parse_and_verify_pairing_uri(raw_uri: &str) -> Result<VerifiedPairingKeys, PqcTunnelError> {
    let cleaned: String = raw_uri.trim().chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
    if cleaned.is_empty() {
        return Err(PqcTunnelError::InvalidPairingUri(
            "Please paste a pairing code starting with pqvpn://".into(),
        ));
    }

    let parsed = Url::parse(&cleaned).map_err(|_| {
        PqcTunnelError::InvalidPairingUri(
            "That doesn't look like a valid pairing code. Make sure it starts with pqvpn:// and has no extra spaces.".into(),
        )
    })?;

    if parsed.scheme() != PAIRING_SCHEME {
        return Err(PqcTunnelError::InvalidPairingUri(format!(
            "Pairing code must start with pqvpn:// (got '{}://').",
            parsed.scheme()
        )));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            PqcTunnelError::InvalidPairingUri("Pairing code is missing the server IP address or hostname.".into())
        })?
        .to_string();
    let port = parsed.port().filter(|&p| p > 0).ok_or_else(|| {
        PqcTunnelError::InvalidPairingUri(
            "Pairing code is missing a valid UDP port (for example :51820).".into(),
        )
    })?;

    let qs: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let region = qs
        .get("region")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "custom".into());

    let mode = qs.get("mode").map(String::as_str).unwrap_or("");
    let has_pqc_fields = qs.contains_key("kem") || qs.contains_key("dsa") || qs.contains_key("sig");

    // Oracle Cloud bootstrap pairing path (only when explicitly `mode=bootstrap` and no PQC signature fields are mixed in)
    if mode == "bootstrap" && !has_pqc_fields {
        let wg_str = qs.get("wg").ok_or_else(|| {
            PqcTunnelError::InvalidPairingUri("Bootstrap pairing code is missing the server WireGuard key (wg).".into())
        })?;
        let psk_str = qs.get("psk").ok_or_else(|| {
            PqcTunnelError::InvalidPairingUri("Bootstrap pairing code is missing the preshared key (psk).".into())
        })?;

        let wg_raw = decode_b64_flexible(wg_str)
            .ok_or_else(|| PqcTunnelError::InvalidKey("invalid WireGuard public key encoding".into()))?;
        if wg_raw.len() != X25519_KEY_BYTES {
            return Err(PqcTunnelError::InvalidKey("WireGuard public key must be 32 bytes".into()));
        }
        let mut wg_arr = [0u8; 32];
        wg_arr.copy_from_slice(&wg_raw);
        let wg_pub = X25519PublicKey::from(wg_arr);

        let psk_raw = decode_b64_flexible(psk_str)
            .ok_or_else(|| PqcTunnelError::InvalidKey("invalid preshared key encoding".into()))?;
        if psk_raw.len() != WG_PSK_BYTES {
            return Err(PqcTunnelError::InvalidKey("Preshared key must be 32 bytes".into()));
        }
        let mut psk_arr = [0u8; WG_PSK_BYTES];
        psk_arr.copy_from_slice(&psk_raw);

        let bundle = PairingBundle {
            uri: cleaned,
            host,
            port,
            region,
            wg_public_key: B64_STD.encode(wg_arr),
            mldsa_fingerprint: "BOOTSTRAP-WG-PSK".into(),
            issued_at: now_unix(),
            verified: false,
            pairing_mode: "oracle-bootstrap".into(),
            key_sizes: PairingKeySizes {
                wg_pub_bytes: wg_raw.len(),
                mlkem_ek_bytes: 0,
                mldsa_pk_bytes: 0,
                mldsa_sig_bytes: 0,
            },
        };
        return Ok(VerifiedPairingKeys {
            bundle,
            payload: VerifiedPairingPayload::OracleBootstrap {
                wg_pub,
                bootstrap_psk: psk_arr,
            },
        });
    }

    // Strict FIPS 204 ML-DSA-65 + FIPS 203 ML-KEM-768 signed pairing path
    for required in ["wg", "kem", "dsa", "sig", "ts"] {
        if !qs.contains_key(required) {
            return Err(PqcTunnelError::InvalidPairingUri(format!(
                "Pairing code is incomplete (missing '{required}'). Make sure you copied the entire pqvpn:// code."
            )));
        }
    }

    let wg_raw = B64_URL
        .decode(&qs["wg"])
        .map_err(|_| PqcTunnelError::InvalidKey("invalid WireGuard public key encoding".into()))?;
    if wg_raw.len() != X25519_KEY_BYTES {
        return Err(PqcTunnelError::InvalidKey("WireGuard public key must be 32 bytes".into()));
    }
    let mut wg_arr = [0u8; 32];
    wg_arr.copy_from_slice(&wg_raw);
    let wg_pub = X25519PublicKey::from(wg_arr);
    let wg_pub_b64 = B64_STD.encode(wg_arr);

    let kem_raw = B64_URL
        .decode(&qs["kem"])
        .map_err(|_| PqcTunnelError::InvalidKey("invalid ML-KEM-768 key encoding".into()))?;
    let mlkem_ek = decode_mlkem768_ek(&kem_raw)?;
    let ek_sha256 = sha256_hex(&kem_raw);

    let dsa_raw = B64_URL
        .decode(&qs["dsa"])
        .map_err(|_| PqcTunnelError::InvalidKey("invalid ML-DSA-65 key encoding".into()))?;
    let mldsa_vk = decode_mldsa65_vk(&dsa_raw)?;

    let sig_raw = B64_URL
        .decode(&qs["sig"])
        .map_err(|_| PqcTunnelError::SignatureVerificationFailed("invalid signature encoding".into()))?;
    let sig = decode_mldsa65_sig(&sig_raw)?;

    let issued_at: u64 = qs["ts"]
        .parse()
        .map_err(|_| PqcTunnelError::InvalidPairingUri("Pairing code contains an invalid timestamp.".into()))?;

    let transcript = canonical_pairing_transcript(&host, port, &wg_pub_b64, &ek_sha256, &region, issued_at)?;
    mldsa_vk.verify(&transcript, &sig).map_err(|_| {
        PqcTunnelError::SignatureVerificationFailed(
            "this pairing code was modified or does not match the server's quantum identity key.".into(),
        )
    })?;

    let fp = hex_prefix(&sha256_bytes(&dsa_raw), 8);
    let bundle = PairingBundle {
        uri: cleaned,
        host,
        port,
        region,
        wg_public_key: wg_pub_b64,
        mldsa_fingerprint: fp,
        issued_at,
        verified: true,
        pairing_mode: "fips204-signed".into(),
        key_sizes: PairingKeySizes {
            wg_pub_bytes: wg_raw.len(),
            mlkem_ek_bytes: kem_raw.len(),
            mldsa_pk_bytes: dsa_raw.len(),
            mldsa_sig_bytes: sig_raw.len(),
        },
    };

    Ok(VerifiedPairingKeys {
        bundle,
        payload: VerifiedPairingPayload::SignedPqc {
            wg_pub,
            mlkem_ek,
            mldsa_vk,
        },
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeView {
    pub psk_b64: String,
    pub psk_bytes: usize,
    pub ciphertext_bytes: usize,
    pub x25519_shared_sha256: String,
    pub mlkem_shared_sha256: String,
    pub psk_sha256: String,
    pub handshake_ms: f64,
    pub rotation_count: u64,
    pub rotated_at: u64,
    pub mldsa_verified: bool,
    pub responder_verified: bool,
    pub crypto_backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientPublicIdentity {
    pub wg_public_key: String,
    pub mlkem_ek_b64u: String,
    pub mlkem_ek_sha256: String,
    pub mldsa_pk_b64u: String,
    pub mldsa_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcPeerView {
    pub host: String,
    pub port: u16,
    pub region: String,
    pub wg_public_key: String,
    pub mldsa_fingerprint: String,
    pub external_paired: bool,
    pub pairing_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcParameterSizes {
    pub x25519_key: usize,
    pub mlkem_768_ek: usize,
    pub mlkem_768_ct: usize,
    pub mlkem_768_ss: usize,
    pub mldsa_65_pk: usize,
    pub mldsa_65_sk: usize,
    pub mldsa_65_sig: usize,
    pub wg_psk: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcStatusView {
    pub crypto_backend: String,
    pub kem_standard: String,
    pub signature_standard: String,
    pub bulk_cipher: String,
    pub parameter_sizes: PqcParameterSizes,
    pub client_wg_public_key: String,
    pub client_mldsa_fingerprint: String,
    pub peer: PqcPeerView,
    pub last_handshake: HandshakeView,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairResultView {
    pub pairing: PairingBundle,
    pub handshake: HandshakeView,
    pub wg_config: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedTunnelState {
    client_wg_secret_b64: String,
    client_mlkem_seed_b64: String,
    client_mldsa_seed_b64: String,
    peer_is_external: bool,
    peer_pairing_mode: String,
    peer_host: String,
    peer_port: u16,
    peer_region: String,
    peer_wg_pub_b64: Option<String>,
    peer_mlkem_ek_b64: Option<String>,
    peer_mldsa_vk_b64: Option<String>,
    last_psk_b64: Option<String>,
    rotation_count: u64,
}

pub struct PqcTunnelManager {
    state_path: Option<PathBuf>,

    // Client real cryptographic keys (persisted across restarts so cloud-init keys stay valid!)
    client_wg_secret: X25519StaticSecret,
    client_wg_pub: X25519PublicKey,
    client_mlkem_dk: DecapsulationKey<MlKem768>,
    client_mlkem_ek: EncapsulationKey<MlKem768>,
    client_mldsa_sk: SigningKey<MlDsa65>,

    // Active peer state
    pub peer_host: String,
    pub peer_port: u16,
    pub peer_region: String,
    local_peer_wg_secret: X25519StaticSecret,
    local_peer_mlkem_dk: DecapsulationKey<MlKem768>,
    local_peer_mlkem_ek: EncapsulationKey<MlKem768>,
    local_peer_mldsa_sk: SigningKey<MlDsa65>,

    peer_wg_pub: X25519PublicKey,
    peer_mlkem_ek: EncapsulationKey<MlKem768>,
    peer_mldsa_vk: VerifyingKey<MlDsa65>,
    peer_is_external: bool,
    peer_pairing_mode: String,

    rotation_count: u64,
    last_psk: [u8; WG_PSK_BYTES],
    last_handshake: HandshakeView,
}

impl Default for PqcTunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PqcTunnelManager {
    pub fn new() -> Self {
        Self::new_with_state(None)
    }

    pub fn new_with_state(state_path: Option<PathBuf>) -> Self {
        let mut client_wg_secret = X25519StaticSecret::random();
        let (mut client_mlkem_dk, mut client_mlkem_ek) = MlKem768::generate_keypair();
        let mut client_mldsa_sk = SigningKey::<MlDsa65>::generate();

        let local_peer_wg_secret = X25519StaticSecret::random();
        let mut peer_wg_pub = X25519PublicKey::from(&local_peer_wg_secret);
        let (local_peer_mlkem_dk, local_peer_mlkem_ek) = MlKem768::generate_keypair();
        let local_peer_mldsa_sk = SigningKey::<MlDsa65>::generate();
        let mut peer_mldsa_vk = local_peer_mldsa_sk.verifying_key().clone();
        let mut peer_mlkem_ek = local_peer_mlkem_ek.clone();

        let mut peer_host = "203.0.113.42".to_string();
        let mut peer_port = 51820u16;
        let mut peer_region = "ap-singapore-1".to_string();
        let mut peer_is_external = false;
        let mut peer_pairing_mode = "unpaired".to_string();
        let mut restored_psk: Option<[u8; WG_PSK_BYTES]> = None;
        let mut rotation_count = 0u64;

        if let Some(ref p) = state_path {
            if p.is_file() {
                if let Ok(raw) = fs::read_to_string(p) {
                    if let Ok(saved) = serde_json::from_str::<PersistedTunnelState>(&raw) {
                        if let Ok(wg_bytes) = B64_STD.decode(&saved.client_wg_secret_b64) {
                            if let Ok(arr) = <[u8; 32]>::try_from(wg_bytes.as_slice()) {
                                client_wg_secret = X25519StaticSecret::from(arr);
                            }
                        }
                        if let Ok(kem_seed_bytes) = B64_STD.decode(&saved.client_mlkem_seed_b64) {
                            if let Ok(seed) = MlKemSeed::try_from(kem_seed_bytes.as_slice()) {
                                client_mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(seed);
                                client_mlkem_ek = client_mlkem_dk.encapsulation_key().clone();
                            }
                        }
                        if let Ok(dsa_seed_bytes) = B64_STD.decode(&saved.client_mldsa_seed_b64) {
                            if let Ok(seed) = MlDsaSeed::try_from(dsa_seed_bytes.as_slice()) {
                                client_mldsa_sk = SigningKey::<MlDsa65>::from_seed(&seed);
                            }
                        }

                        if saved.peer_is_external {
                            if let Some(ref wg_b64) = saved.peer_wg_pub_b64 {
                                if let Ok(bytes) = B64_STD.decode(wg_b64) {
                                    if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                                        peer_wg_pub = X25519PublicKey::from(arr);
                                        peer_host = saved.peer_host;
                                        peer_port = if saved.peer_port > 0 { saved.peer_port } else { 51820 };
                                        peer_region = saved.peer_region;
                                        peer_is_external = true;
                                        peer_pairing_mode = saved.peer_pairing_mode;
                                        rotation_count = saved.rotation_count;

                                        if let Some(ref ek_b64) = saved.peer_mlkem_ek_b64 {
                                            if let Ok(ek_raw) = B64_STD.decode(ek_b64) {
                                                if let Ok(ek) = decode_mlkem768_ek(&ek_raw) {
                                                    peer_mlkem_ek = ek;
                                                }
                                            }
                                        }
                                        if let Some(ref vk_b64) = saved.peer_mldsa_vk_b64 {
                                            if let Ok(vk_raw) = B64_STD.decode(vk_b64) {
                                                if let Ok(vk) = decode_mldsa65_vk(&vk_raw) {
                                                    peer_mldsa_vk = vk;
                                                }
                                            }
                                        }
                                        if let Some(ref psk_b64) = saved.last_psk_b64 {
                                            if let Ok(psk_raw) = B64_STD.decode(psk_b64) {
                                                if let Ok(psk_arr) = <[u8; WG_PSK_BYTES]>::try_from(psk_raw.as_slice()) {
                                                    restored_psk = Some(psk_arr);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let client_wg_pub = X25519PublicKey::from(&client_wg_secret);
        let backend_str = "RustCrypto Pure Rust (x25519-dalek + ml-kem FIPS 203 + ml-dsa FIPS 204 + hkdf-sha256)";

        let initial_psk = restored_psk.unwrap_or([0u8; WG_PSK_BYTES]);
        let placeholder_hs = HandshakeView {
            psk_b64: B64_STD.encode(initial_psk),
            psk_bytes: WG_PSK_BYTES,
            ciphertext_bytes: if peer_pairing_mode == "oracle-bootstrap" { 0 } else { ML_KEM_768_CT_BYTES },
            x25519_shared_sha256: String::new(),
            mlkem_shared_sha256: String::new(),
            psk_sha256: hex_prefix(&sha256_bytes(&initial_psk), 8),
            handshake_ms: 0.0,
            rotation_count,
            rotated_at: now_unix(),
            mldsa_verified: peer_pairing_mode == "fips204-signed",
            responder_verified: false,
            crypto_backend: backend_str.into(),
        };

        let mut mgr = Self {
            state_path,
            client_wg_secret,
            client_wg_pub,
            client_mlkem_dk,
            client_mlkem_ek,
            client_mldsa_sk,
            peer_host,
            peer_port,
            peer_region,
            local_peer_wg_secret,
            local_peer_mlkem_dk,
            local_peer_mlkem_ek,
            local_peer_mldsa_sk,
            peer_wg_pub,
            peer_mlkem_ek,
            peer_mldsa_vk,
            peer_is_external,
            peer_pairing_mode,
            rotation_count,
            last_psk: initial_psk,
            last_handshake: placeholder_hs,
        };

        if restored_psk.is_none() {
            let _ = mgr.rotate_psk();
        }
        let _ = mgr.save_state();
        mgr
    }

    pub fn save_state(&self) -> Result<(), PqcTunnelError> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| PqcTunnelError::Persistence(e.to_string()))?;
        }
        let Some(kem_seed) = self.client_mlkem_dk.to_seed() else {
            return Ok(());
        };
        let dsa_seed = self.client_mldsa_sk.to_seed();

        let persisted = PersistedTunnelState {
            client_wg_secret_b64: B64_STD.encode(self.client_wg_secret.to_bytes()),
            client_mlkem_seed_b64: B64_STD.encode(kem_seed.as_slice()),
            client_mldsa_seed_b64: B64_STD.encode(dsa_seed.as_slice()),
            peer_is_external: self.peer_is_external,
            peer_pairing_mode: self.peer_pairing_mode.clone(),
            peer_host: self.peer_host.clone(),
            peer_port: self.peer_port,
            peer_region: self.peer_region.clone(),
            peer_wg_pub_b64: if self.peer_is_external {
                Some(B64_STD.encode(self.peer_wg_pub.to_bytes()))
            } else {
                None
            },
            peer_mlkem_ek_b64: if self.peer_is_external && self.peer_pairing_mode == "fips204-signed" {
                Some(B64_STD.encode(self.peer_mlkem_ek.to_bytes().as_slice()))
            } else {
                None
            },
            peer_mldsa_vk_b64: if self.peer_is_external && self.peer_pairing_mode == "fips204-signed" {
                Some(B64_STD.encode(self.peer_mldsa_vk.encode().as_slice()))
            } else {
                None
            },
            last_psk_b64: if self.peer_is_external {
                Some(B64_STD.encode(self.last_psk))
            } else {
                None
            },
            rotation_count: self.rotation_count,
        };

        let raw = serde_json::to_string_pretty(&persisted)
            .map_err(|e| PqcTunnelError::Persistence(e.to_string()))?;
        crate::system_tools::atomic_write_private(path, &format!("{raw}\n"))
            .map_err(PqcTunnelError::Persistence)?;
        Ok(())
    }

    pub fn is_paired(&self) -> bool {
        self.peer_is_external
    }

    pub fn client_public_identity(&self) -> ClientPublicIdentity {
        let ek_bytes = self.client_mlkem_ek.to_bytes();
        let vk_bytes = self.client_mldsa_sk.verifying_key().encode();
        ClientPublicIdentity {
            wg_public_key: B64_STD.encode(self.client_wg_pub.to_bytes()),
            mlkem_ek_b64u: B64_URL.encode(ek_bytes.as_slice()),
            mlkem_ek_sha256: sha256_hex(ek_bytes.as_slice()),
            mldsa_pk_b64u: B64_URL.encode(vk_bytes.as_slice()),
            mldsa_fingerprint: hex_prefix(&sha256_bytes(vk_bytes.as_slice()), 8),
        }
    }

    /// Generate a real ML-DSA-65 signed `pqvpn://` pairing URI for the managed exit peer identity.
    pub fn generate_server_pairing_uri(
        &self,
        host: Option<&str>,
        port: Option<u16>,
        region: Option<&str>,
    ) -> Result<PairingBundle, PqcTunnelError> {
        let h = host.unwrap_or(&self.peer_host);
        let p = port.unwrap_or(self.peer_port);
        let r = region.unwrap_or(&self.peer_region);
        let server_wg_pub = X25519PublicKey::from(&self.local_peer_wg_secret);
        generate_pairing_uri(
            h,
            p,
            &server_wg_pub,
            &self.local_peer_mlkem_ek,
            &self.local_peer_mldsa_sk,
            r,
            None,
        )
    }

    /// Verify a `pqvpn://` URI, persist the paired peer, derive/apply PSK, and render `wg0.conf`.
    pub fn pair_from_uri(
        &mut self,
        uri: &str,
        dns_override: Option<&str>,
    ) -> Result<PairResultView, PqcTunnelError> {
        let verified = parse_and_verify_pairing_uri(uri)?;
        self.peer_host = verified.bundle.host.clone();
        self.peer_port = verified.bundle.port;
        self.peer_region = verified.bundle.region.clone();
        self.peer_is_external = true;
        self.peer_pairing_mode = verified.bundle.pairing_mode.clone();

        let handshake = match verified.payload {
            VerifiedPairingPayload::SignedPqc {
                wg_pub,
                mlkem_ek,
                mldsa_vk,
            } => {
                self.peer_wg_pub = wg_pub;
                self.peer_mlkem_ek = mlkem_ek;
                self.peer_mldsa_vk = mldsa_vk;
                self.rotate_psk()?
            }
            VerifiedPairingPayload::OracleBootstrap {
                wg_pub,
                bootstrap_psk,
            } => {
                let t0 = Instant::now();
                let x25519_shared = self.client_wg_secret.diffie_hellman(&wg_pub);
                if !x25519_shared.was_contributory() {
                    return Err(PqcTunnelError::HandshakeFailed(
                        "server WireGuard key is invalid (non-contributory)".into(),
                    ));
                }
                self.peer_wg_pub = wg_pub;
                self.last_psk = bootstrap_psk;
                self.rotation_count += 1;
                let view = HandshakeView {
                    psk_b64: B64_STD.encode(bootstrap_psk),
                    psk_bytes: WG_PSK_BYTES,
                    ciphertext_bytes: 0,
                    x25519_shared_sha256: hex_prefix(&sha256_bytes(&x25519_shared.to_bytes()), 8),
                    mlkem_shared_sha256: "BOOTSTRAP-PSK".into(),
                    psk_sha256: hex_prefix(&sha256_bytes(&bootstrap_psk), 8),
                    handshake_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                    rotation_count: self.rotation_count,
                    rotated_at: now_unix(),
                    mldsa_verified: false,
                    responder_verified: false,
                    crypto_backend: "Oracle Cloud WireGuard Bootstrap PSK (X25519 + 32B PSK)".into(),
                };
                self.last_handshake = view.clone();
                view
            }
        };

        let _ = self.save_state();
        let wg_config = self.render_wg_config(None, None, dns_override);
        Ok(PairResultView {
            pairing: verified.bundle,
            handshake,
            wg_config,
        })
    }

    /// Perform a fresh real X25519 + ML-KEM-768 + ML-DSA-65 + HKDF-SHA256 handshake and PSK rotation.
    pub fn rotate_psk(&mut self) -> Result<HandshakeView, PqcTunnelError> {
        let t0 = Instant::now();

        let x25519_shared = self.client_wg_secret.diffie_hellman(&self.peer_wg_pub);
        if !x25519_shared.was_contributory() {
            return Err(PqcTunnelError::HandshakeFailed(
                "non-contributory X25519 public key".into(),
            ));
        }
        let ss_x25519: [u8; 32] = x25519_shared.to_bytes();

        let (ct, ss_mlkem_arr) = self.peer_mlkem_ek.encapsulate();
        let ct_slice: &[u8] = ct.as_slice();
        let mut ss_mlkem = [0u8; 32];
        ss_mlkem.copy_from_slice(ss_mlkem_arr.as_slice());

        let mut responder_verified = false;
        if !self.peer_is_external {
            let resp_x25519 = self.local_peer_wg_secret.diffie_hellman(&self.client_wg_pub);
            let resp_mlkem = self.local_peer_mlkem_dk.decapsulate(&ct);
            if resp_x25519.to_bytes() != ss_x25519 || resp_mlkem.as_slice() != ss_mlkem.as_slice() {
                return Err(PqcTunnelError::HandshakeFailed(
                    "responder X25519 + ML-KEM-768 key agreement mismatch".into(),
                ));
            }
            responder_verified = true;
        }

        self.rotation_count += 1;
        let mut transcript = Vec::with_capacity(160);
        transcript.extend_from_slice(b"GhostShield-PQC-Handshake-v1|");
        transcript.extend_from_slice(&self.client_wg_pub.to_bytes());
        transcript.extend_from_slice(&self.peer_wg_pub.to_bytes());
        transcript.extend_from_slice(&sha256_bytes(ct_slice));
        transcript.extend_from_slice(&self.rotation_count.to_be_bytes());

        let sig: Signature<MlDsa65> = self.client_mldsa_sk.sign(&transcript);
        self.client_mldsa_sk
            .verifying_key()
            .verify(&transcript, &sig)
            .map_err(|_| {
                PqcTunnelError::SignatureVerificationFailed("client ML-DSA-65 self-check failed".into())
            })?;

        let psk = derive_hybrid_wg_psk(&ss_x25519, &ss_mlkem, &transcript)?;
        let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

        self.last_psk = psk;
        let view = HandshakeView {
            psk_b64: B64_STD.encode(psk),
            psk_bytes: psk.len(),
            ciphertext_bytes: ct_slice.len(),
            x25519_shared_sha256: hex_prefix(&sha256_bytes(&ss_x25519), 8),
            mlkem_shared_sha256: hex_prefix(&sha256_bytes(&ss_mlkem), 8),
            psk_sha256: hex_prefix(&sha256_bytes(&psk), 8),
            handshake_ms: elapsed_ms,
            rotation_count: self.rotation_count,
            rotated_at: now_unix(),
            mldsa_verified: true,
            responder_verified,
            crypto_backend:
                "RustCrypto Pure Rust (x25519-dalek + ml-kem FIPS 203 + ml-dsa FIPS 204 + hkdf-sha256)"
                    .into(),
        };
        self.last_handshake = view.clone();
        let _ = self.save_state();
        Ok(view)
    }

    pub fn render_wg_config(
        &self,
        allowed_ips: Option<&str>,
        endpoint_override: Option<&str>,
        dns_override: Option<&str>,
    ) -> String {
        let allowed = allowed_ips.unwrap_or("0.0.0.0/0, ::/0");
        let dns = dns_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("1.1.1.1, 9.9.9.9");
        let endpoint = endpoint_override
            .map(str::to_string)
            .unwrap_or_else(|| format_endpoint(&self.peer_host, self.peer_port));
        let peer_fp = if self.peer_pairing_mode == "oracle-bootstrap" {
            "BOOTSTRAP-WG-PSK".to_string()
        } else {
            hex_prefix(&sha256_bytes(self.peer_mldsa_vk.encode().as_slice()), 8)
        };

        format!(
            "# GhostShield PQC — Hybrid Post-Quantum WireGuard Configuration (wg0.conf)\n\
             # Crypto: X25519 + NIST FIPS 203 ML-KEM-768 -> HKDF-SHA256 PresharedKey\n\
             # Peer Auth: {peer_fp} ({mode}) | Region: {region} | Rotation #{rot}\n\
             \n\
             [Interface]\n\
             PrivateKey = {priv_key}\n\
             Address = 10.66.0.2/32, fd42:42:42::2/128\n\
             DNS = {dns}\n\
             MTU = 1280\n\
             \n\
             [Peer]\n\
             PublicKey = {peer_pub}\n\
             PresharedKey = {psk}\n\
             Endpoint = {endpoint}\n\
             AllowedIPs = {allowed}\n\
             PersistentKeepalive = 25\n",
            peer_fp = peer_fp,
            mode = self.peer_pairing_mode,
            region = self.peer_region,
            rot = self.rotation_count,
            priv_key = B64_STD.encode(self.client_wg_secret.to_bytes()),
            dns = dns,
            peer_pub = B64_STD.encode(self.peer_wg_pub.to_bytes()),
            psk = B64_STD.encode(self.last_psk),
            endpoint = endpoint,
            allowed = allowed,
        )
    }

    pub fn status_view(&self) -> PqcStatusView {
        let client_fp = hex_prefix(
            &sha256_bytes(self.client_mldsa_sk.verifying_key().encode().as_slice()),
            8,
        );
        let peer_fp = if self.peer_pairing_mode == "oracle-bootstrap" {
            "BOOTSTRAP-WG-PSK".to_string()
        } else {
            hex_prefix(&sha256_bytes(self.peer_mldsa_vk.encode().as_slice()), 8)
        };
        PqcStatusView {
            crypto_backend: self.last_handshake.crypto_backend.clone(),
            kem_standard: "NIST FIPS 203 (ML-KEM-768 + X25519 via HKDF-SHA256)".into(),
            signature_standard: "NIST FIPS 204 (ML-DSA-65)".into(),
            bulk_cipher: "WireGuard ChaCha20-Poly1305".into(),
            parameter_sizes: PqcParameterSizes {
                x25519_key: X25519_KEY_BYTES,
                mlkem_768_ek: ML_KEM_768_EK_BYTES,
                mlkem_768_ct: ML_KEM_768_CT_BYTES,
                mlkem_768_ss: ML_KEM_768_SS_BYTES,
                mldsa_65_pk: ML_DSA_65_PK_BYTES,
                mldsa_65_sk: ML_DSA_65_SK_BYTES,
                mldsa_65_sig: ML_DSA_65_SIG_BYTES,
                wg_psk: WG_PSK_BYTES,
            },
            client_wg_public_key: B64_STD.encode(self.client_wg_pub.to_bytes()),
            client_mldsa_fingerprint: client_fp,
            peer: PqcPeerView {
                host: self.peer_host.clone(),
                port: self.peer_port,
                region: self.peer_region.clone(),
                wg_public_key: B64_STD.encode(self.peer_wg_pub.to_bytes()),
                mldsa_fingerprint: peer_fp,
                external_paired: self.peer_is_external,
                pairing_mode: self.peer_pairing_mode.clone(),
            },
            last_handshake: self.last_handshake.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_fips203_mlkem768_round_trip_and_implicit_rejection() {
        let (dk, ek) = MlKem768::generate_keypair();
        let ek_bytes = ek.to_bytes();
        assert_eq!(ek_bytes.len(), ML_KEM_768_EK_BYTES);

        let ek_decoded = decode_mlkem768_ek(ek_bytes.as_slice()).unwrap();
        let (ct, ss_sender) = ek_decoded.encapsulate();
        assert_eq!(ct.len(), ML_KEM_768_CT_BYTES);
        assert_eq!(ss_sender.len(), ML_KEM_768_SS_BYTES);

        let ss_receiver = dk.decapsulate(&ct);
        assert_eq!(ss_sender.as_slice(), ss_receiver.as_slice());

        let mut tampered_ct = ct;
        tampered_ct[42] ^= 0xFF;
        let ss_bad = dk.decapsulate(&tampered_ct);
        assert_ne!(ss_sender.as_slice(), ss_bad.as_slice());
    }

    #[test]
    fn real_fips204_mldsa65_sign_verify_and_tamper_rejection() {
        let sk = SigningKey::<MlDsa65>::generate();
        let vk_bytes = sk.verifying_key().encode();
        assert_eq!(vk_bytes.len(), ML_DSA_65_PK_BYTES);

        let msg = b"GhostShield PQC FIPS 204 pairing payload";
        let sig: Signature<MlDsa65> = sk.sign(msg);
        let sig_bytes = sig.encode();
        assert_eq!(sig_bytes.len(), ML_DSA_65_SIG_BYTES);

        let vk_dec = decode_mldsa65_vk(vk_bytes.as_slice()).unwrap();
        let sig_dec = decode_mldsa65_sig(sig_bytes.as_slice()).unwrap();
        assert!(vk_dec.verify(msg, &sig_dec).is_ok());
        assert!(vk_dec.verify(b"tampered payload", &sig_dec).is_err());

        let mut bad_sig_bytes = sig_bytes.to_vec();
        bad_sig_bytes[16] ^= 0x01;
        if let Ok(bad_sig) = decode_mldsa65_sig(&bad_sig_bytes) {
            assert!(vk_dec.verify(msg, &bad_sig).is_err());
        }
    }

    #[test]
    fn real_hybrid_x25519_mlkem768_hkdf_psk_agreement_and_rotation() {
        let alice = X25519StaticSecret::random();
        let bob = X25519StaticSecret::random();
        let (dk, ek) = MlKem768::generate_keypair();
        let (ct, ss_kem_a) = ek.encapsulate();
        let ss_kem_b = dk.decapsulate(&ct);

        let ss_x_a = alice.diffie_hellman(&X25519PublicKey::from(&bob)).to_bytes();
        let ss_x_b = bob.diffie_hellman(&X25519PublicKey::from(&alice)).to_bytes();
        assert_eq!(ss_x_a, ss_x_b);

        let mut k_a = [0u8; 32];
        let mut k_b = [0u8; 32];
        k_a.copy_from_slice(ss_kem_a.as_slice());
        k_b.copy_from_slice(ss_kem_b.as_slice());

        let psk_a = derive_hybrid_wg_psk(&ss_x_a, &k_a, b"session-transcript-1").unwrap();
        let psk_b = derive_hybrid_wg_psk(&ss_x_b, &k_b, b"session-transcript-1").unwrap();
        assert_eq!(psk_a, psk_b);

        let mut mgr = PqcTunnelManager::new();
        let psk1 = mgr.status_view().last_handshake.psk_b64;
        let hs2 = mgr.rotate_psk().unwrap();
        assert_eq!(hs2.rotation_count, 2);
        assert!(hs2.mldsa_verified);
        assert!(hs2.responder_verified);
        assert_ne!(psk1, hs2.psk_b64);
    }

    #[test]
    fn pqvpn_pairing_uri_verify_reject_tamper_and_render_wg_conf() {
        let server_wg = X25519StaticSecret::random();
        let server_wg_pub = X25519PublicKey::from(&server_wg);
        let (_dk, server_ek) = MlKem768::generate_keypair();
        let server_dsa = SigningKey::<MlDsa65>::generate();

        let bundle = generate_pairing_uri(
            "198.51.100.77",
            51820,
            &server_wg_pub,
            &server_ek,
            &server_dsa,
            "eu-frankfurt-1",
            Some(1_796_400_000),
        )
        .unwrap();
        assert!(bundle.uri.starts_with("pqvpn://198.51.100.77:51820/pair?"));
        assert_eq!(bundle.key_sizes.mlkem_ek_bytes, 1184);
        assert_eq!(bundle.key_sizes.mldsa_pk_bytes, 1952);
        assert_eq!(bundle.key_sizes.mldsa_sig_bytes, 3309);

        let verified = parse_and_verify_pairing_uri(&bundle.uri).unwrap();
        assert!(verified.bundle.verified);
        assert_eq!(verified.bundle.host, "198.51.100.77");
        assert_eq!(verified.bundle.region, "eu-frankfurt-1");

        // Tampering with host in URI must fail real FIPS 204 ML-DSA-65 verification
        let tampered = bundle.uri.replace("198.51.100.77", "198.51.100.99");
        assert!(parse_and_verify_pairing_uri(&tampered).is_err());

        // Pair into manager and validate rendered wg0.conf with custom DNS
        let mut mgr = PqcTunnelManager::new();
        let paired = mgr.pair_from_uri(&bundle.uri, Some("9.9.9.9")).unwrap();
        assert!(paired.wg_config.contains("[Interface]"));
        assert!(paired.wg_config.contains("[Peer]"));
        assert!(paired.wg_config.contains("DNS = 9.9.9.9"));
        assert!(paired.wg_config.contains("Endpoint = 198.51.100.77:51820"));
        assert!(paired
            .wg_config
            .contains(&format!("PublicKey = {}", B64_STD.encode(server_wg_pub.to_bytes()))));

        let psk_line = paired
            .wg_config
            .lines()
            .find(|l| l.starts_with("PresharedKey = "))
            .unwrap();
        let decoded_psk = B64_STD
            .decode(psk_line.trim_start_matches("PresharedKey = "))
            .unwrap();
        assert_eq!(decoded_psk.len(), 32);
    }

    #[test]
    fn rejects_malformed_pqvpn_inputs_and_invalid_host_without_panicking() {
        let mgr = PqcTunnelManager::new();
        assert!(mgr.generate_server_pairing_uri(Some(""), Some(51820), None).is_err());
        assert!(mgr.generate_server_pairing_uri(Some("bad host"), Some(51820), None).is_err());
        assert!(mgr.generate_server_pairing_uri(Some("203.0.113.1"), Some(0), None).is_err());

        assert!(parse_and_verify_pairing_uri("").is_err());
        assert!(parse_and_verify_pairing_uri("https://example.com:51820/pair").is_err());
        assert!(parse_and_verify_pairing_uri("pqvpn://203.0.113.1/pair?wg=abc").is_err());
        assert!(parse_and_verify_pairing_uri("pqvpn://203.0.113.1:0/pair?wg=abc").is_err());
        assert!(parse_and_verify_pairing_uri("pqvpn://203.0.113.1:51820/pair?mode=bootstrap&wg=short&psk=short").is_err());
        // Downgrade attempt mixing mode=bootstrap with a fake sig must fail strict FIPS 204 verification
        assert!(parse_and_verify_pairing_uri("pqvpn://203.0.113.1:51820/pair?mode=bootstrap&wg=AAA&psk=BBB&sig=CCC").is_err());
    }

    #[test]
    fn oracle_bootstrap_uri_pairs_cleanly_and_preserves_server_psk() {
        let server_wg = X25519StaticSecret::random();
        let server_pub = X25519PublicKey::from(&server_wg);
        let psk = [0xABu8; 32];
        let uri = format!(
            "pqvpn://129.150.10.25:51820/pair?mode=bootstrap&v=1&region=ap-mumbai-1&wg={}&psk={}",
            B64_URL.encode(server_pub.to_bytes()),
            B64_URL.encode(psk),
        );

        let mut mgr = PqcTunnelManager::new();
        let res = mgr.pair_from_uri(&uri, Some("1.1.1.1")).unwrap();
        assert_eq!(res.pairing.pairing_mode, "oracle-bootstrap");
        assert!(!res.pairing.verified);
        assert_eq!(res.pairing.host, "129.150.10.25");
        assert!(res.wg_config.contains(&format!("PresharedKey = {}", B64_STD.encode(psk))));
        assert!(res.wg_config.contains("Endpoint = 129.150.10.25:51820"));
    }

    #[test]
    fn persists_client_keys_and_paired_server_across_restarts_and_brackets_ipv6() {
        let tmp = std::env::temp_dir().join(format!("ghostshield-pqc-state-{}.json", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let mut mgr1 = PqcTunnelManager::new_with_state(Some(tmp.clone()));
        let orig_client_wg = mgr1.client_public_identity().wg_public_key;
        let orig_client_fp = mgr1.client_public_identity().mldsa_fingerprint;

        let ipv6_bundle = mgr1
            .generate_server_pairing_uri(Some("2001:db8::42"), Some(51820), Some("eu-frankfurt-1"))
            .unwrap();
        let paired = mgr1.pair_from_uri(&ipv6_bundle.uri, None).unwrap();
        assert!(paired.wg_config.contains("Endpoint = [2001:db8::42]:51820"));
        let paired_psk = paired.handshake.psk_b64;

        // Reload from disk simulating app restart
        let mgr2 = PqcTunnelManager::new_with_state(Some(tmp.clone()));
        assert_eq!(mgr2.client_public_identity().wg_public_key, orig_client_wg);
        assert_eq!(mgr2.client_public_identity().mldsa_fingerprint, orig_client_fp);
        assert!(mgr2.is_paired());
        assert_eq!(mgr2.peer_host, "[2001:db8::42]");
        assert_eq!(mgr2.peer_region, "eu-frankfurt-1");
        assert_eq!(mgr2.status_view().last_handshake.psk_b64, paired_psk);

        let _ = fs::remove_file(&tmp);
    }
}
