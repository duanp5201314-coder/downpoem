# downpoem · River

## [⬇ 直接下载 River 0.1.7 Full.7 完整版（Windows x64 · 47.7 MiB）](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.7/River-0.1.7-Full.7-Windows-x64.zip)

[SHA-256 校验文件](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.7/River-0.1.7-Full.7-Windows-x64.zip.sha256) · [更新签名](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.7/River-0.1.7-Full.7-Windows-x64.zip.sig) · [版本说明](https://github.com/duanp5201314-coder/downpoem/releases/tag/river-v0.1.7-full.7) · [源码与兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.7/River)

River 是一款 Windows 桌面代理客户端。完整版包含 Mihomo 内核和四个 GEO 数据文件。Full.7 合入 Fix2，修复[旧网卡重复等待](#旧网卡仍在释放时怎么办)，并在断网后重新检查网卡。[联网后自动开启 TUN](#联网后自动开启-tun) 默认关闭。

> **从 Full.4 或更早版本升级需停一次内核。** 请等到方便短暂断开连接时再切换。Full.5 和 Full.6 用户请参阅[升级说明](#如何升级到-full7)。

### 首次使用

1. **完整解压 ZIP** 到有写入权限的新文件夹，保留 `River.exe` 旁边的 `runtime` 目录。
2. **双击 `River.exe`**，使用普通用户权限即可。
3. **导入自己的订阅或 YAML 文件**，选中配置后点击「启动内核」。程序包不含节点或订阅。获取远程订阅和规则仍需联网。

建议使用 Windows 11 x64，处理器需支持 x86-64-v2。下载后请核对 ZIP 的 SHA-256。可用来自可信源码的脚本[验证 ZIP 签名](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.7/River#更新签名的使用范围)。程序未做 Windows 代码签名。

### 联网后自动开启 TUN

1. 先确认已有兼容的 **RiverTun 服务**，并已授权当前配置和端口。选择可信的已保存配置，使用随附内核。完整包不含服务安装程序，不会自动授权。
2. 打开「设置」，先开启「开机自动启动」，再开启「联网后自动开启 TUN」。**默认关闭，从下次登录 Windows 起生效**。启用开关不会立即切换当前网络。
3. 若需校园网或网页认证，先照常完成认证。Windows 连续 5 次报告可访问互联网，且持续至少 8 秒后，River 才会尝试启动一次 TUN。成功后会接管路由和 DNS，可能影响已有连接。

手动双击、更新重启和桌面交接不会触发这项功能。等待期间会暂停定时订阅刷新，可在首页点「取消本次等待」恢复刷新。要长期停用，请在设置中关闭开关。Windows 的联网状态不能保证认证已完成或节点可用。若一直等待，可取消后手动启动。启动失败不会循环重试。

### 旧网卡仍在释放时怎么办

登录后首次检测到互联网可用时，River 在后台检查旧网卡，同时等待网络稳定。手动开启 TUN 也会先检查网卡。等待时可继续操作，或在首页点「取消本次等待」。

**Full.7 已合入 Fix2。** 如果旧接口仍在，符合条件时后台最多等 120 秒。旧版显示的「剩余 106 秒」是当时的剩余上限。Windows 提前释放接口，River 就会复核。断网、无法读取联网状态或采样中断过久后，之前通过的检查失效，恢复联网后重新核对。

**启动服务前的最后复核限时 2 秒**，不会再等一轮 120 秒。Windows 回收网卡本身可能需要更久。若复核超时、网卡仍被占用或 Meta 已接管网络，River 会保留现有连接，结束本次尝试。请勿强制删除网卡。

### 如何升级到 Full.7

请先保存编辑，等导入完成。建议先用 River 的加密备份功能备份配置。同一 Windows 账户可沿用配置和订阅。

- **Full.5 或 Full.6 正式版** 在「设置」中点击「检查更新」。如果正在等待 TUN 启动，请先完成或取消等待。兼容会话可按提示选择「无缝更新桌面」。内核已停止时可选择「一键更新并重启」。无缝更新会保留原网络进程。**Fix2 的 2 秒最终复核在下次完整退出并重新启动 River，或下次登录并运行新版时生效**。无需为此立即断开连接。
- **Full.5 本机自动 TUN 版（含 Fix1、Fix2）** 先在设置中关闭「联网后自动开启 TUN」，升级后按需重新开启。
- **Full.3 或 Full.4** 请在方便断开时先停核并确认系统代理已恢复，再检查更新，选择「一键更新并重启」。重启后手动启动内核。这些旧版更新器不验证发布签名。
- **更早版本或手动升级** 请在方便断开时停核、确认代理已恢复并从托盘退出旧版。保留旧目录，将 ZIP 完整解压到新目录，启动其中的 `River.exe`。将快捷方式指向新目录，需要登录启动时请在新版本中重新设置。
- **已固定旧内核路径** 的用户请在停核且导入完成后点击「恢复随附内核」。自选路径会保留，旧内核可能无法通过新版摘要校验。

### 后续更新与恢复

1. 正常启动约 8 秒后及运行期间每 24 小时检查 GitHub 最新正式版。可在「设置」中关闭自动检查或手动检查。检查不上传配置、订阅，也不会静默安装。Full.5 及后续正式版会验证 GitHub 附件摘要、SHA-256、发布签名和包内清单。
2. 用 Full.5、Full.6 或 Full.7 建立会话后，只有内核、数据和协议兼容时才可点「无缝更新桌面」。保持窗口打开，按提示完成切换，等待新窗口确认接管。后台进程继续管理网络，看到两个 `River.exe` 属正常现象。切换期间请勿从托盘退出或手动结束进程。自动 TUN 和无缝交接仅经隔离测试，未用真实代理或 TUN 流量验证。
3. 若提示后台失联，网络状态未知，请勿假定代理已恢复。若升级中断，请保留原目录、`River-update.pending` 和整个 `River-update-时间戳-进程号` 目录。确认无运行中的 River 会话后，从原路径重新打开 `River.exe`，让程序核对并恢复。请勿混用新旧文件。[查看更新与恢复说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.7/River#自动检查与一键更新)

### 兼容性

- 随附内核不再支持裸 `chacha20`、`chacha8-ietf-poly1305`、`xchacha8-ietf-poly1305`、`2022-blake3-chacha8-poly1305` 及其旧别名。仍支持 `chacha20-ietf`、`chacha20-ietf-poly1305` 和 `2022-blake3-chacha20-poly1305`。使用旧方法的配置可能无法加载，请先确认节点兼容。
- 此构建不包含 EasyTier 出站。OpenVPN 的 `comp-lzo` 仅接受留空或 `no`。随包提供修改版 Mihomo v1.19.35-river.5 的对应源码、构建说明和依赖许可。
- 普通代理无需安装服务。**TUN 模式**需要已安装并授权的兼容 RiverTun 服务，完整包不含服务安装程序。
- DB-IP 与 V2Fly 数据沿用 Full.1。使用 `GEOSITE,gfw`、`GEOIP,telegram` 等旧版扩展分类的配置可能无法加载。请查看[数据兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.7/River#数据兼容性)。

### 开发与源码

[Full.7 源码和构建说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.7/River) 对应上方完整包。`main` 分支的 [River 目录](River/) 保留 0.1.7 Desktop3 的源码、构建脚本和离线检查用例。

[构建说明](River/README.md) · [实现边界](River/client/README.md) · [离线验收](River/qa/README.md)
