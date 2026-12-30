//! MRS-specific validation on the common pinned file type.
pub(super) use crate::local_file::Input;
use super::LIMIT;
use anyhow::{anyhow, ensure, Result};
use std::io::Read;

impl Input {
    pub fn mrs(&self) -> Result<usize> {
        let size = self.size()?;
        ensure!(
            size >= 8 && size <= LIMIT as u64,
            "MRS 文件为空、截断或超过 8 MiB"
        );
        let mut magic = [0u8; 4];
        self.file()
            .read_exact(&mut magic)
            .map_err(|_| anyhow!("无法读取 MRS 文件头"))?;
        ensure!(
            magic == [0x28, 0xb5, 0x2f, 0xfd],
            "文件不符合随包内核支持的 MRS 压缩格式"
        );
        Ok(size as usize)
    }
}
