# downpoem · River

## [⬇ 直接下载 River 0.1.7 Full.3 完整版（Windows x64 · 41.5 MiB）](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.3/River-0.1.7-Full.3-Windows-x64.zip)

[SHA-256 校验文件](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.3/River-0.1.7-Full.3-Windows-x64.zip.sha256) · [版本说明](https://github.com/duanp5201314-coder/downpoem/releases/tag/river-v0.1.7-full.3) · [完整版源码与兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.3/River)

River 是一款 Windows 桌面代理客户端。完整版已包含 Mihomo 内核和四个 GEO 数据文件，无需编译或运行准备脚本。

### 首次使用

1. **完整解压 ZIP** 到有写入权限的新文件夹，保留 `River.exe` 旁边的 `runtime` 目录。
2. **双击 `River.exe`**，使用普通用户权限即可。
3. **导入自己的订阅或 YAML 文件**，选中配置后点击「启动内核」。程序包不含节点或订阅。获取远程订阅和规则仍需联网。

建议使用 Windows 11 x64，处理器需支持 x86-64-v2。程序未做代码签名，运行前请核对 ZIP 的 SHA-256。

### 从 Full.2 或更早版本升级

**首次需手动解压一次。** 在方便断开连接时，从托盘退出旧版，保留原文件夹，把上方 ZIP 完整解压到新目录。用同一个 Windows 账户双击新目录的 `River.exe`，即可沿用原配置和订阅。若使用桌面快捷方式，请确认它指向新目录。

随附内核会跟随新目录。若首页提示内核路径已固定，想切换时请先停止内核，再点击「恢复随附内核」。需要保留自选路径时无需操作。

### Full.3 起如何自动检查和一键更新

1. **检查版本**。默认在正常启动约 8 秒后检查一次，运行期间每 24 小时再检查。可在「设置」关闭自动检查，或随时点击「检查更新」。检查只读取 GitHub 最新正式版信息，不上传订阅和配置，也不会自动安装。
2. **一键更新**。发现更高版本时，首页和设置会显示版本和包大小。请先停止内核，等待系统代理恢复，保存编辑并完成导入，再点击「一键更新并重启」。下载时请保持窗口打开。若中途收起窗口或程序忙碌，返回后按提示点击「完成更新并重启」。
3. **更新后**。程序保留原路径和用户配置。更新后的首次重启不会自动启动代理，需要连接时请手动启动内核。后续启动仍按原设置执行。

更新器会核对 GitHub 附件摘要、SHA-256 文件和包内清单。请保留完整发行目录。旧程序备份保存在 `River-update-时间戳-进程号/previous`，其中不包含个人配置。若更新包格式不兼容或校验失败，请从上方重新下载并完整解压到新目录。[查看更新和恢复说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.3/River#自动检查与一键更新)

### 兼容性

- 普通代理无需安装服务。**TUN 模式**需要已安装并授权的兼容 RiverTun 服务，完整包不含服务安装程序。
- Full.3 沿用 Full.1 的 DB-IP 与 V2Fly 数据。使用 `GEOSITE,gfw`、`GEOIP,telegram` 等旧版扩展分类的配置可能无法加载。请查看[数据兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.3/River#数据兼容性)。

### 开发与源码

[Full.3 源码和构建说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.3/River) 对应上方完整包。`main` 分支的 [River 目录](River/) 保留 0.1.7 Desktop3 的源码、构建脚本和离线检查用例。

[构建说明](River/README.md) · [实现边界](River/client/README.md) · [离线验收](River/qa/README.md)
