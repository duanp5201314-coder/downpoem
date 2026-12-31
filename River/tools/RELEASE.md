# River Full.6 发布与验证

本版只更新桌面程序和说明，沿用 Full.5 的签名公钥、运行库、修改版内核源码和对应许可。

## 更新签名

客户端内置 `client/src/release_update/publisher.rs` 中的长期公钥。公钥指纹为 `f80d98be46c33f1094ca6c06655d4d0abe6af522e21531f7aa506c7b9def3e23`。它是 72 字节 CNG `ECCPUBLICBLOB` 的 SHA-256，小写十六进制。源码只包含公钥和一个签给无效发布标签的自检样例。维护者应通过受信任的记录核对公钥，私钥和凭据永远不能放入源码、构建目录或附件。

`sign-update.ps1` 要求 Windows 和 PowerShell 7.2 以上版本。正式签名使用对应的当前用户 DPAPI 保护文件。用户账户、私钥及其可恢复备份需要妥善保管。不要为已有分发渠道重新运行初始化。公钥变更需先通过旧密钥签发兼容的过渡版本。若无原密钥，只能通过独立可信途径手动安装。

## 准备候选包

1. 在 `client/src/release_update.rs` 更新版本标识和标签。更新运行库时需要同时更新代码、构建脚本和离线验收期望。使用干净构建目录。按 [离线验收说明](../qa/README.md) 检查构建和从包内解压出的副本。
2. 仅打包 `client/src/release_update/package.rs` 固定的 13 个文件，包含完整的对应内核源码及许可。`SHA256SUMS.txt` 列出另外 12 个文件的摘要。保留原有 `source/mihomo-1.19.35.zip` 入口名称，实际修改记录在该文件的 `RIVER-PATCH.md`。
3. 压缩包名称为 `River-X.Y.Z-Full.N-Windows-x64.zip`。唯一根目录与文件名去掉 `.zip` 后一致。ZIP 外部单独创建同名附加 `.sha256` 的 ASCII 文件，唯一一行由小写 SHA-256、两个空格、ZIP 文件名组成。
4. 在可信的工作副本中从 River 目录运行下面的命令。变量分别指向已验证的最终 ZIP、同次构建的输出目录及安全存放在源码树之外的密钥文件。脚本会检查 6 个构建摘要、包布局和清单，拒绝覆盖已存在的签名。

```powershell
.\tools\sign-update.ps1 -Archive $archive -Build $buildDir -KeyFile $keyPath
.\tools\sign-update.ps1 -Verify $archive
```

签名输入是以下各行的 UTF-8 无 BOM 字节。每行包括最后一行都以单个 LF 结束，大小采用十进制，摘要采用小写十六进制。使用 ECDSA P-256 和 SHA-256，附件内容是固定 64 字节的 IEEE P1363 格式。

```text
River update v1
river-vX.Y.Z-full.N
River-X.Y.Z-Full.N-Windows-x64.zip
<ZIP 字节数>
<ZIP SHA-256>
```

## 发布和回读

发布目标为对应的源码提交。将 ZIP、`.zip.sha256` 和 `.zip.sig` 作为三个独立附件上传。发布后重新获取标签、Latest 标识、实际附件和摘要，重新验证签名并核对仓库首页直链。打包后任何内容变化都需要重新验收、计算摘要和签名。签名证明发布来源及完整性，不替代实网、系统注销或电源中断测试。
