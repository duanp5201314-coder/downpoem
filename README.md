# downpoem · River

## [⬇ 直接下载 River 0.1.7 Full.2 完整版（Windows x64 · 41.3 MiB）](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.2/River-0.1.7-Full.2-Windows-x64.zip)

[SHA-256 校验文件](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.2/River-0.1.7-Full.2-Windows-x64.zip.sha256) · [版本说明](https://github.com/duanp5201314-coder/downpoem/releases/tag/river-v0.1.7-full.2) · [完整版源码与兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.2/River)

River 是一款 Windows 桌面代理客户端。完整版已包含 Mihomo 内核和四个 GEO 数据文件，无需编译或运行准备脚本。

### 首次使用

1. **完整解压 ZIP** 到有写入权限的新文件夹，保留 `River.exe` 旁边的 `runtime` 目录。
2. **双击 `River.exe`**，使用普通用户权限即可。
3. **导入自己的订阅或 YAML 文件**，选中配置后点击「启动内核」。程序包不含节点或订阅。获取远程订阅和规则仍需联网。

建议使用 Windows 11 x64，处理器需支持 x86-64-v2。程序未做代码签名，运行前请核对 ZIP 的 SHA-256。

### 从旧版升级

1. 在方便断开连接时，从托盘退出旧版。保留原文件夹，把完整包解压到**新目录**，双击新目录的 `River.exe`。
2. 随附内核会跟随新目录。若首页提示**内核路径已固定**，请先停止内核，等导入完成后，在首页或设置点击**「恢复随附内核」**。要保留自选路径则无需操作。
3. River 会先校验新目录的内核和四份 GEO 文件，再保存切换。校验失败时会保留原设置，请重新完整解压。

### 兼容性

- 普通代理无需安装服务。**TUN 模式**需要已安装并授权的兼容 RiverTun 服务，完整包不含服务安装程序。
- Full.2 沿用 Full.1 的 DB-IP 与 V2Fly 数据。使用 `GEOSITE,gfw`、`GEOIP,telegram` 等旧版扩展分类的配置可能无法加载。请查看[数据兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.2/River#数据兼容性)。

### 开发与源码

[Full.2 源码和构建说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.2/River) 对应上方完整包。`main` 分支的 [River 目录](River/) 保留 0.1.7 Desktop3 的源码、构建脚本和离线检查用例。

[构建说明](River/README.md) · [实现边界](River/client/README.md) · [离线验收](River/qa/README.md)
