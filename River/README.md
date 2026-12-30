# River 0.1.7 Full.4 · Windows x64 完整版

在方便中断旧版会话时，完整解压到可写的新文件夹，用普通用户双击 `River.exe`。无需运行准备脚本或另外下载运行库。导入自己的可信订阅或 YAML，选择配置后点击「启动内核」。首次获取远程订阅、规则或节点仍需联网。

- 建议使用 Windows 11 x64，CPU 需支持 x86-64-v2。程序未做代码签名，下载后请核对 SHA-256。
- 普通代理无需安装服务。TUN 仍依赖已安装且已授权的兼容 RiverTun 服务。请勿同时运行其他已接管系统网络的代理。
- 内核和 GEO 数据与 Full.1 一致，继续使用 `core-bundled-017-full1` 缓存。TUN 服务副本不变。

## 自动检查与一键更新

**首次切换仍需维护窗口。** Full.4 无法接管 Desktop3 至 Full.3 已建立的会话。请在可以断开旧连接时完成首次升级。使用同一 Windows 账户即可沿用加密配置库和订阅。

1. **检查版本**。正常启动约 8 秒后及运行期间每 24 小时查询一次 GitHub 最新正式版。可在「设置」关闭自动检查或点击「检查更新」。只读取公开版本信息，不上传配置和订阅，不会静默安装。
2. **保持连接更新桌面**。用 Full.4 建立普通代理或 TUN 会话后，如果发现更高的兼容正式版，保存编辑、等待导入结束，点击「无缝更新桌面」。下载期间保持窗口打开。如果曾收起窗口或进入忙碌状态，返回后点击「完成桌面切换」。切换期间请勿从托盘退出或在任务管理器结束进程。
3. **确认接管**。新窗口会提示已接管原网络会话，重新读取策略组。原网络进程继续持有内核、系统代理状态或 RiverTun 控制会话，下次完全退出并重新打开后再换成新版本。任务管理器中看到两个 River.exe 属于正常现象。
4. **需要停机的升级**。若内核或 GEO 文件有变化，在线更新会拒绝切换。等到可以断开时停止内核，确认系统代理已恢复，再用「一键更新并重启」。这次重启不会自动启动代理。协议或完整包结构不兼容时请在方便断开时手动升级。

更新器要求完整、可写的本地安装目录，校验 GitHub 附件摘要、独立 SHA-256 和包内清单。校验依赖官方仓库和 HTTPS，未使用独立发布者签名。仅交换变更的发行文件，保留程序路径和快捷方式，不改写个人配置，不安装或升级 TUN 服务。

更新目录下的 `previous` 是完整的旧程序备份，不含个人数据。`displaced` 可能仍被网络进程使用，请保留整个更新目录。文件交换失败或候选窗口未就绪时会尝试还原。若还原受阻，保留原目录，在可断开连接后使用 `previous/River.exe` 或重新完整解压。断电、网络进程或内核本身崩溃、系统注销以及上游网络变化均不在桌面更新的保护范围内。

无缝交接只经过隔离验证，没有在真实代理或 TUN 上做在线切换测试。

## 从旧版升级与恢复随附内核

**从 Full.3 升级**时，保存编辑并等待导入完成，在方便断开连接时停止内核，确认系统代理恢复。点击「设置」中的「检查更新」，再点击「一键更新并重启」。首次重启后需手动启动内核。Full.2 及更早版本请在退出旧版后完整解压到新目录。

**手动升级或恢复随附内核**

1. 选择方便断开连接的时段，从托盘退出旧版，保留旧目录。把整个新包解压到独立目录，双击新目录里的 `River.exe`。
2. 原来使用随附内核的配置会跟随新目录。最早的 `library.dat` 缺少内核选择标记时，也能识别 Desktop3 和 Full 发行目录下的 `runtime/mihomo.exe`。识别过程不访问旧路径，也不改写旧文件。
3. 固定路径仍然保留。要跟随新版本，请在内核停止、导入完成后，在首页或设置点击「恢复随附内核」。程序先校验当前目录的内核及四份 GEO 文件，保存成功后生效。若校验失败，请重新完整解压。要继续用自选内核，可以忽略提示。

## 数据兼容性

本版采用 DB-IP Lite、V2Fly 域名数据和单独生成的 GeoIPList。分流结果可能变化。与 Desktop3 原始数据文件逐项比较，以下标签在新文件中缺失。依赖这些标签的配置可能校验失败。请检查订阅提供方的规则，或继续使用与配置匹配的版本。

| 数据文件 | 缺失的旧标签 |
| --- | --- |
| geosite.dat | apple-cn、biliintl、gfw、google-cn、httpdns、sharepoint、tracker、win-extra、win-spy、win-update |
| geoip.dat | cloudflare、cloudfront、cn-without-bgp、facebook、fastly、google、netflix、telegram、tor、twitter |

## 重建运行库

下列文件在发行包的 `runtime` 目录中。自行编译时也可以从完整包复制该目录，或按以下说明还原。构建脚本与客户端均会校验 SHA-256。

| 文件 | 上游和处理方式 |
| --- | --- |
| mihomo.exe | [Mihomo v1.19.35 Windows amd64-v2](https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-v2-v1.19.35.zip) 解压，重命名。原程序未修改。[对应源码](https://github.com/MetaCubeX/mihomo/tree/v1.19.35)与 [GPLv3 许可](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/LICENSE) 随完整包提供。 |
| resources/ASN.mmdb | [DB-IP ASN Lite](https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz) 2026-12，解压后重命名。 |
| resources/Country.mmdb | [DB-IP Country Lite](https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz) 2026-12，解压后重命名。 |
| resources/geoip.dat | [DB-IP Country Lite CSV](https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz) 2026-12，单列 PRIVATE 地址，合并相邻同类地址段，将 IPv4、IPv6 地址转换为 CIDR 并编码成 V2Fly GeoIPList。 |
| resources/geosite.dat | [V2Fly domain-list-community 20261230035147](https://github.com/v2fly/domain-list-community/releases/download/20261230035147/dlc.dat)，仅改名，[MIT 许可](https://github.com/v2fly/domain-list-community/blob/20261230035147/LICENSE)。 |

IP Geolocation by [DB-IP](https://db-ip.com/). [Country Lite](https://db-ip.com/db/download/ip-to-country-lite) 和 [ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite) 数据遵循 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。本版使用的 GeoIPList 按同一许可提供。以上变更由本项目完成。

使用 Python 3.10 或更高版本从 River 目录执行。将上表国家 CSV 压缩包保存为 `country.csv.gz`，SHA-256 为 `903c1c7f052b5a42683c5b81190b4017a1f6356de6950fe7ef6218960684792d`。确保输出目录已存在且没有同名文件。

```powershell
python -I -B .\tools\build_geoip.py .\country.csv.gz .\runtime\resources\geoip.dat
python -I -B .\tools\verify_geoip.py .\country.csv.gz .\runtime\resources\geoip.dat
```

| 入口 | 用途 |
| --- | --- |
| [client/src/main.rs](client/src/main.rs) | 桌面程序入口 |
| [client/src/service_main.rs](client/src/service_main.rs) | 独立 RiverTun 服务入口 |
| [client/README.md](client/README.md) | 配置处理、脚本限制及权限边界 |
| [build.ps1](build.ps1) | 离线检查、编译和运行库校验 |
| [qa/README.md](qa/README.md) | 使用合成数据做离线回归检查 |

## 检查源码

使用 Windows x64、PowerShell 7、稳定版 Rust MSVC 工具链、Visual Studio C++ 生成工具和 Windows SDK。脚本从当前用户的默认 rustup 目录调用 Cargo。请在普通权限的 PowerShell 中进入本目录。

若本地尚未缓存依赖，先在允许联网的环境中执行一次以下命令。

```powershell
cargo +stable-x86_64-pc-windows-msvc fetch --locked --manifest-path .\client\Cargo.toml --target x86_64-pc-windows-msvc
```

依赖就绪后可以离线检查。该步骤不需要运行库，不启动桌面、内核或服务。

```powershell
.\build.ps1 -Action check -Tag check1
```

每次使用新的标签，由 1 至 25 个小写英文字母或数字组成。检查清单和日志写入 `builds/<标签>/`。路径过长时可通过 `-TargetDir` 指定更短的本机编译目录。

## 构建桌面程序

运行库就绪后再执行以下命令。

```powershell
.\build.ps1 -Action client -Tag desk1
```

输出目录为 `builds/desk1/`。按[离线验收说明](qa/README.md)检查该目录。单独编译服务可使用 `-Action service` 和新的标签，该步骤不会安装或授权服务。

请勿将真实订阅、配置预览原文或诊断日志提交到仓库。离线检查不验证实际联网、开机首启或 TUN 接管行为。
