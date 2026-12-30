# River 0.1.7 Full.5 · Windows x64

[下载完整版 ZIP](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.5/River-0.1.7-Full.5-Windows-x64.zip) · [版本说明与附件](https://github.com/duanp5201314-coder/downpoem/releases/tag/river-v0.1.7-full.5) · [构建和升级说明](River/README.md) · [离线验收](River/qa/README.md)

River 将 Windows 桌面界面和后台网络会话分开管理。Full.5 增加后台失联提示、升级中断恢复和更新包签名校验，替换旧字体解析器，并重建随附内核。

**从 Full.4 或更早版本升级需要先停核。** 等可以短暂断开连接时，再保存编辑、等待导入结束、停止内核并确认系统代理恢复。完整解压到新目录，使用同一 Windows 账户打开 `River.exe`，即可沿用配置和订阅。旧版手动指定的内核路径会保留。使用随附内核时请点「恢复随附内核」。

随附内核不再支持裸 `chacha20`、`chacha8-ietf-poly1305`、`xchacha8-ietf-poly1305`、`2022-blake3-chacha8-poly1305` 及其旧别名。仍支持 `chacha20-ietf`、`chacha20-ietf-poly1305` 和 `2022-blake3-chacha20-poly1305`。使用旧方法的配置可能无法加载，请先确认节点兼容。此构建不包含 EasyTier 出站。OpenVPN 的 `comp-lzo` 仅接受留空或 `no`。

普通代理使用随附的 Mihomo。TUN 仍需已有授权服务。切换和恢复经过隔离验证，未使用真实代理或 TUN 会话做在线测试。
