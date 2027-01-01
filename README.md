# downpoem · River

## [⬇ 下载 River 0.1.7 Full.8 完整版（Windows x64 · 48.0 MiB）](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.8/River-0.1.7-Full.8-Windows-x64.zip)

[SHA-256 校验文件](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.8/River-0.1.7-Full.8-Windows-x64.zip.sha256) · [更新签名](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.8/River-0.1.7-Full.8-Windows-x64.zip.sig) · [版本说明](https://github.com/duanp5201314-coder/downpoem/releases/tag/river-v0.1.7-full.8) · [对应源码](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.8/River)

River 是 Windows 桌面代理客户端。完整版含 Mihomo 和四份 GEO 数据，解压后可直接打开。请自备可信订阅或 YAML。

**Full.8 新增跨目录接管。** 兼容的旧后台可继续运行内核和 TUN，由新目录中的窗口接管操作。首次从正式 Full.7、Fix5、Fix6 或更早版本换到新目录，仍需等到可以短暂断网时再切换。交接只经过隔离测试，未用真实 TUN 流量验证。

### 首次使用

1. 下载 ZIP 并核对 [SHA-256](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.8/River-0.1.7-Full.8-Windows-x64.zip.sha256)。建议同时下载 [签名](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.8/River-0.1.7-Full.8-Windows-x64.zip.sig)，按[签名验证说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.8/River#更新签名的使用范围)核验。更新包已签名，`River.exe` 未做 Windows 代码签名。
2. 完整解压到可写的本地目录，保留 `runtime` 文件夹。用普通用户权限双击 `River.exe`。建议使用 Windows 11 x64，处理器需支持 x86-64-v2。
3. 导入订阅或 YAML，选中配置，点击「启动内核」。拉取远程订阅、外部规则及连接节点需要网络。普通代理无需安装服务，TUN 需要已有的兼容 RiverTun 服务和授权，完整包不含服务安装程序。

### 如何升级到 Full.8

请先保存编辑，完成导入，建议先做加密备份。继续使用同一 Windows 账户即可沿用已保存的配置和订阅。

| 当前情况 | 操作 |
| --- | --- |
| Full.5 至 Full.7 正式版，在原目录更新 | 完成或取消 TUN 等待，进入「设置」→「检查更新」。兼容会话可按提示选择「无缝更新桌面」。原后台会继续运行，使用全部新功能需等方便时完整退出并重启新版。 |
| 原始 Full.7 Fix7 测试包已在联网 | 保留原目录和连接，按下方步骤交接到 Full.8。新包只认可[指定的原版 Fix7 清单](https://github.com/duanp5201314-coder/downpoem/blob/river-v0.1.7-full.8/River/FIX7.md)。 |
| 正式 Full.7、Fix5、Fix6 或更早版本要换目录 | 方便断开时停核，确认系统代理恢复，从托盘彻底退出旧版。保留旧目录，解压并打开新版。收起窗口不会退出后台。 |
| Full.4 或更早版本 | 升级前先停核。Full.3 和 Full.4 的旧更新器不验证发布签名，建议手动核验完整包。 |

原 Full.5 自动 TUN 测试版用户请先关闭自动 TUN，更新后按需重新开启。手动升级后请自行更新快捷方式，并在新版设置登录启动。固定的内核路径会保留。如需改用随附内核，停核并等导入完成后点击「恢复随附内核」。

### 跨目录接管

1. 保持原窗口和网络会话运行。准备完整的新目录，保留原名，把 ZIP 和同名 `.zip.sig` 放在解压文件夹旁边。不要放进文件夹内。不同正式版之间交接时两端均需原名签名包，目标须为更高且兼容的版本，内核和四份数据必须一致。
2. 在原窗口打开「设置」→「跨目录接管」，选择新目录的 `River.exe`。核对路径与会话，60 秒内点「确认切换到新目录」。
3. 新窗口显示「已接管原网络会话」后仍需保留两个目录。原后台继续持有内核和 TUN，请勿手动结束进程。交接不会自动迁移启动项或快捷方式。每次完整启动最多成功交接一次，已接管的窗口不能直接安装下一次更新。[查看支持的目录布局与恢复办法](https://github.com/duanp5201314-coder/downpoem/blob/river-v0.1.7-full.8/River/FIX7.md)

### 联网后自动开启 TUN

先确认已有 RiverTun 服务，当前配置和端口已获授权，使用随附内核和已保存的无脚本配置。在「设置」先打开「开机自动启动」，再打开「联网后自动开启 TUN」。**默认关闭，从下次登录 Windows 生效**。普通双击、交接和更新重启均不会触发。

如需网页认证，请先完成认证。Windows 连续 5 次报告联网且持续至少 8 秒后，River 才尝试一次 TUN。成功时会接管路由和 DNS，可能影响已有连接。等待时可点「取消本次等待」，失败不会循环重试。

- **旧网卡仍在释放**时，手动启动先复核约 3 秒，再显示阻塞原因。可选择「继续后台等待」或「改用普通代理」。后者仍需手动启动内核。登录时可后台观察最多 120 秒，请勿强删网卡。
- **关机清理**可在「设置」启用「关机时自动清理内核」。确认关机或重启后最多用约 4 秒尝试清理。Windows 仍可能需要时间回收网卡。
- **正在使用 Clash Verge** 时，River 会避让 Meta。可按[接管说明](https://github.com/duanp5201314-coder/downpoem/blob/river-v0.1.7-full.8/River/FIX6.md)先「预检接管」，再手动确认。切换可能导致短暂断网或流量直连。失败时仅在条件允许时尝试恢复 Meta，无法保证回退成功。

### 更新与恢复

启动约 8 秒后及运行期间每 24 小时检查一次 GitHub 正式版，可在「设置」关闭自动检查或手动检查。不会上传配置和订阅，也不会静默安装。Full.5 起的正式更新器会核对 GitHub 附件摘要、SHA-256、更新签名和包内清单。

若提示后台失联，网络状态未知。升级中断时保留原目录、`River-update.pending` 和整个 `River-update-时间戳-进程号` 文件夹。确认 River 会话已结束后，再从原路径打开 `River.exe` 恢复。请勿混用新旧文件。[查看更新与恢复说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.8/River#自动检查与一键更新)

### 兼容性

- 随附修改版 Mihomo v1.19.35-river.5，含对应源码、构建说明和许可。不含 EasyTier 出站。OpenVPN 的 `comp-lzo` 仅接受留空或 `no`。
- 不支持裸 `chacha20`、`chacha8-ietf-poly1305`、`xchacha8-ietf-poly1305`、`2022-blake3-chacha8-poly1305` 及旧别名。仍支持 `chacha20-ietf`、`chacha20-ietf-poly1305` 和 `2022-blake3-chacha20-poly1305`。
- 使用 `GEOSITE,gfw`、`GEOIP,telegram` 等旧版扩展分类的配置可能无法加载。参阅 [DB-IP 与 V2Fly 数据兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.8/River#数据兼容性)。

### 开发与源码

[Full.8 源码与构建说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.8/River) 对应上方完整包。主分支的 [River 目录](River/) 保留 0.1.7 Desktop3 的源码、构建脚本和离线用例。

[Desktop3 构建说明](River/README.md) · [实现边界](River/client/README.md) · [离线验收](River/qa/README.md)
