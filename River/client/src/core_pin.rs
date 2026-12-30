//! The unprivileged and service builds must agree on the approved core bytes.
use anyhow::{anyhow, ensure, Result};
use std::{
    io::{ErrorKind, Read},
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
        BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE,
        BCRYPT_SHA256_ALGORITHM,
    },
};


use crate::local_file::Input;
const CORE_SHA256: &str = "c71bde2f994cdaf7b59d540f129cca6979a17d3c6041152809a7ae0b75bcf478";
pub(crate) const EXPECTED_VERSION: &str = "1.19.35-river.5";
const EXPECTED_BYTES: u64 = 50_339_328;

pub(crate) fn verified_core(path: &Path) -> Result<Input> {
    // Bind verification to the same file and directory handles held through spawn.
    // Reject unrecognized sizes before streaming any content.
    let pinned = Input::open(path)
        .map_err(|_| anyhow!("无法安全打开内核，请检查文件位置、链接和占用情况"))?;
    ensure!(
        pinned.size()? == EXPECTED_BYTES && sha256(pinned.file())? == CORE_SHA256,
        "内核未通过本版 SHA-256 校验，请恢复随附内核"
    );
    Ok(pinned)
}

struct Provider(BCRYPT_ALG_HANDLE);
struct Hash(BCRYPT_HASH_HANDLE);

impl Drop for Provider {
    fn drop(&mut self) {
        unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

impl Drop for Hash {
    fn drop(&mut self) {
        unsafe { BCryptDestroyHash(self.0) };
    }
}

pub(crate) fn sha256(mut reader: impl Read) -> Result<String> {
    let mut alg = null_mut();
    let status =
        unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, null(), 0) };
    ensure!(status >= 0, "无法初始化内核校验");
    let provider = Provider(alg);
    // CNG owns the hash object buffer. Drop the hash before its provider,
    // including on a failed read or hash operation.
    let mut handle = null_mut();
    let status = unsafe { BCryptCreateHash(provider.0, &mut handle, null_mut(), 0, null(), 0, 0) };
    ensure!(status >= 0, "无法创建内核校验对象");
    let hash = Hash(handle);
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let len = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(len) => len,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(anyhow!("无法读取内核文件")),
        };
        let chunk = buffer
            .get(..len)
            .ok_or_else(|| anyhow!("内核文件读取长度异常"))?;
        let status = unsafe { BCryptHashData(hash.0, chunk.as_ptr(), chunk.len() as u32, 0) };
        ensure!(status >= 0, "无法校验内核文件");
    }
    let mut digest = [0u8; 32];
    let status = unsafe { BCryptFinishHash(hash.0, digest.as_mut_ptr(), digest.len() as u32, 0) };
    ensure!(status >= 0, "无法完成内核校验");
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

