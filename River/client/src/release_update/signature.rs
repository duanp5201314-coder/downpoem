//! Detached ECDSA P-256/SHA-256 over a versioned, canonical release statement.
//! Public keys are compiled into the client, never supplied by a release feed.
use super::publisher;
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::*;

pub(super) fn verify(tag: &str, name: &str, size: u64, digest: &str, signature: &[u8]) -> Result<()> {
    ensure!(signature.len() == 64 && digest.len() == 64);
    let blob = STANDARD.decode(publisher::PUBLIC)?;
    ensure!(blob.len() == 72);
    let message = format!("River update v1\n{tag}\n{name}\n{size}\n{digest}\n");
    let hex = crate::core_pin::sha256(message.as_bytes())?;
    let mut hash = [0u8; 32];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i*2..i*2+2], 16)?;
    }
    // SAFETY: handles are used only on successful creation; all input buffers
    // outlive the synchronous CNG calls. The signature is fixed-width r || s.
    let valid = unsafe {
        let mut alg = null_mut();
        ensure!(BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_ECDSA_P256_ALGORITHM, null(), 0) >= 0);
        let mut key = null_mut();
        let imported = BCryptImportKeyPair(alg, null_mut(), BCRYPT_ECCPUBLIC_BLOB,
            &mut key, blob.as_ptr(), blob.len() as u32, 0) >= 0;
        let ok = imported && BCryptVerifySignature(key, null(), hash.as_ptr(), hash.len() as u32,
            signature.as_ptr(), signature.len() as u32, 0) >= 0;
        if imported { BCryptDestroyKey(key); }
        BCryptCloseAlgorithmProvider(alg, 0);
        ok
    };
    ensure!(valid, "更新包签名不受信任");
    Ok(())
}

#[cfg(not(feature = "preview"))]
pub(super) fn check() -> Result<()> {
    let mut sig = STANDARD.decode(publisher::PROBE)?;
    let d = "0".repeat(64);
    verify("diagnostic", "not-a-release", 123, &d, &sig)?;
    ensure!(verify("different", "not-a-release", 123, &d, &sig).is_err());
    ensure!(verify("diagnostic", "other", 123, &d, &sig).is_err());
    ensure!(verify("diagnostic", "not-a-release", 124, &d, &sig).is_err());
    ensure!(verify("diagnostic", "not-a-release", 123, &"1".repeat(64), &sig).is_err());
    ensure!(verify("diagnostic", "not-a-release", 123, &d, &sig[1..]).is_err());
    sig[10] ^= 1;
    ensure!(verify("diagnostic", "not-a-release", 123, &d, &sig).is_err());
    Ok(())
}
