# downpoem · River

## [⬇ 直接下载 River 0.1.7 Full.1 完整版（Windows x64 · 41.3 MiB）](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.1/River-0.1.7-Full.1-Windows-x64.zip)

[SHA-256 校验文件](https://github.com/duanp5201314-coder/downpoem/releases/download/river-v0.1.7-full.1/River-0.1.7-Full.1-Windows-x64.zip.sha256) · [版本说明](https://github.com/duanp5201314-coder/downpoem/releases/tag/river-v0.1.7-full.1) · [完整版源码与兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.1/River)

River 是一款 Windows 桌面代理客户端。完整版已包含 Mihomo 内核和四个 GEO 数据文件，无需编译或运行准备脚本。

### 首次使用

1. **完整解压 ZIP** 到有写入权限的新文件夹，保留 `River.exe` 旁边的 `runtime` 目录。
2. **双击 `River.exe`**，使用普通用户权限即可。
3. **导入自己的订阅或 YAML 文件**，选中配置后点击「启动内核」。程序包不含节点或订阅。

建议使用 Windows 11 x64，处理器需支持 x86-64-v2。程序未做代码签名，运行前请核对 ZIP 的 SHA-256。

### 兼容性与升级

- 普通代理无需安装服务。**TUN 模式**需要已安装并授权的兼容 RiverTun 服务，完整包不含服务安装程序。
- 从旧版升级时，先从托盘退出旧版，再解压到新目录。若仍指向旧内核，请在「更换内核」中选择新目录下的 `runtime/mihomo.exe`。
- Full.1 更换了分流数据源。使用 `GEOSITE,gfw`、`GEOIP,telegram` 等旧版扩展分类的配置可能无法加载。请查看[数据兼容性清单](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.1/River#数据兼容性)。

### 开发与源码

[Full.1 源码和构建说明](https://github.com/duanp5201314-coder/downpoem/tree/river-v0.1.7-full.1/River) 对应上方完整包。`main` 分支的 [River 目录](River/) 保留 0.1.7 Desktop3 的源码、构建脚本和离线检查用例。

[构建说明](River/README.md) · [实现边界](River/client/README.md) · [离线验收](River/qa/README.md)
