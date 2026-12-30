# downpoem · River

## [⬇ 直接下载 River 0.1.7 Full.4 完整版（Windows x64 · 41.7 MiB）](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.4/River-0.1.7-Full.4-Windows-x64.zip)

[SHA-256 校验文件](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.4/River-0.1.7-Full.4-Windows-x64.zip.sha256) · [版本说明](https://github.com/duanp5201314-coder/downpoem/releases/tag/river-v0.1.7-full.4) · [完整版源码与兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.4/River)

River 是一款 Windows 桌面代理客户端。完整版已包含 Mihomo 内核和四个 GEO 数据文件，无需编译或运行准备脚本。Full.4 将桌面窗口和网络会话分开管理，后续更新兼容的桌面版本时可以保留原连接。

### 首次使用

1. **完整解压 ZIP** 到有写入权限的新文件夹，保留 `River.exe` 旁边的 `runtime` 目录。
2. **双击 `River.exe`**，使用普通用户权限即可。
3. **导入自己的订阅或 YAML 文件**，选中配置后点击「启动内核」。程序包不含节点或订阅。获取远程订阅和规则仍需联网。

建议使用 Windows 11 x64，处理器需支持 x86-64-v2。程序未做代码签名，运行前请核对 ZIP 的 SHA-256。

### 如何升级到 Full.4

**首次迁移要停一次内核。** Full.4 无法接管旧版已建立的连接。请在方便短暂断开时操作，先保存编辑并等待导入完成。使用同一 Windows 账户即可沿用配置和订阅。

- **正在用 Full.3**，在「设置」点击「检查更新」。停止内核，确认系统代理已恢复，再点「一键更新并重启」。下载时保持窗口打开。如有提示，点击「完成更新并重启」。重启后请手动启动内核。
- **正在用 Full.2、Full.1 或 Desktop3**，从托盘退出旧版，保留旧目录。把上方 ZIP 完整解压到新目录，启动其中的 `River.exe`，再将桌面快捷方式指向新目录。若首页提示内核路径已固定，想改用随附内核时，请在停核后点击「恢复随附内核」。

### Full.4 之后怎样无缝更新

1. **检查新版本**。默认在正常启动约 8 秒后及运行期间每 24 小时检查一次。可在「设置」关闭自动检查，或点击「检查更新」。检查只读取 GitHub 最新正式版信息，不上传配置和订阅，也不会静默安装。
2. **保持连接更新桌面**。用 Full.4 建立普通代理或 TUN 会话后，发现更高的兼容版本时，保存编辑并等待导入完成，点击「无缝更新桌面」。下载时保持窗口打开。若曾收起窗口或程序正忙，返回后按提示点击「完成桌面切换」。
3. **等待新窗口接管**。新窗口会提示已接管原网络会话。后台进程继续管理原内核和代理状态，直到下次正常退出再启动时才更新。任务管理器中看到两个 `River.exe` 属正常现象。切换期间请勿从托盘退出或手动结束进程。

无缝交接已通过隔离测试，尚未用真实代理或 TUN 流量验证。**内核或 GEO 文件变化时，程序会拒绝在线切换。**请等到可以断开连接时停止内核，确认系统代理恢复，再用「一键更新并重启」。协议或包格式不兼容时，请手动完整解压升级。

更新器会核对 GitHub 附件摘要、SHA-256 文件和包内清单。交接失败时会尝试还原。请保留整个 `River-update-时间戳-进程号` 目录，后台进程可能仍在使用 `displaced` 中的文件。`previous` 只备份旧程序，不含个人配置。[查看更新与恢复说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.4/River#自动检查与一键更新)

### 兼容性

- 普通代理无需安装服务。**TUN 模式**需要已安装并授权的兼容 RiverTun 服务，完整包不含服务安装程序。
- Full.4 沿用 Full.1 的 DB-IP 与 V2Fly 数据。使用 `GEOSITE,gfw`、`GEOIP,telegram` 等旧版扩展分类的配置可能无法加载。请查看[数据兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.4/River#数据兼容性)。

### 开发与源码

[Full.4 源码和构建说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.4/River) 对应上方完整包。`main` 分支的 [River 目录](River/) 保留 0.1.7 Desktop3 的源码、构建脚本和离线检查用例。

[构建说明](River/README.md) · [实现边界](River/client/README.md) · [离线验收](River/qa/README.md)
