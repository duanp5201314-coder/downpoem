# River 0.1.7 Full.8 · Windows x64 完整版

**首次使用**请从 [Full.8 发行页](https://github.com/duanp5201314-coder/downpoem/releases/tag/river-v0.1.7-full.8) 下载 Windows x64 ZIP、`.zip.sha256` 和 `.zip.sig`。核对摘要和[更新签名](#更新签名的使用范围)后，将 ZIP 完整解压到可写的本地新目录。用普通用户双击 `River.exe`，导入可信订阅或 YAML，选择配置后点击「启动内核」。运行库已随包提供。获取远程订阅、规则或节点仍需联网。

- 建议使用 Windows 11 x64，CPU 需支持 x86-64-v2。ZIP 有独立的发布签名，程序没有 Windows 代码签名。
- 普通代理无需安装服务。TUN 仍依赖已安装且已授权的兼容 RiverTun 服务。请勿同时运行其他已接管系统网络的代理。
- 随附内核 `v1.19.35-river.5` 和四份 GEO 数据沿用 Full.5。内核继续使用 `core-bundled-017-full5` 独立缓存，不迁移或清除旧缓存。已安装的 TUN 服务及其内核副本不变。

## 已有连接时如何选择

| 当前状态 | 建议操作 |
| --- | --- |
| Full.5 至 Full.7 正式版正在联网，想沿用原目录 | 在「设置」检查更新。若程序允许，可用[无缝更新桌面](#自动检查与一键更新)保留原后台。新版后台功能要等完整重启 River 后生效。 |
| 从正式 Full.7、Fix5、Fix6 或更早版本换到另一个目录 | 原后台不支持跨目录交接。请等到允许短暂断网时，从托盘完整退出，再打开新目录的程序。不要覆盖运行中的目录。 |
| 由原版 Full.7 Fix7 测试包或 Full.8 启动的后台正在运行普通代理或 TUN | 按[跨目录接管指南](FIX7.md)准备兼容包，在原窗口「设置」选择「跨目录接管」。新窗口沿用同一后台，两处目录都要保留。 |
| Clash Verge 的 Meta 正在联网，River 内核未启动 | 先看[从 Clash Verge 接管](FIX6.md)。预检不会关闭 Meta，确认切换后可能短暂断网或直连，失败时只在复核通过后尝试回退。 |

同一 Windows 账户沿用已保存的配置、订阅和偏好。先保存编辑。解压和跨目录交接不会自动修改快捷方式或登录启动项。迁移后请检查快捷方式目标，并在新目录的程序中核对开机启动设置。交接和回退只经过隔离测试，未在真实代理或 TUN 上验证连续联网。

## 联网后自动开启 TUN

1. 先确认已有兼容的 **RiverTun 服务**，并已授权当前配置和端口。选择可信的已保存配置，使用随附内核。完整包不含服务安装程序，不会自动授权。
2. 打开「设置」，先开启「开机自动启动」，再开启「联网后自动开启 TUN」。**默认关闭，从下次登录 Windows 起生效**。启用开关不会立即切换当前网络。
3. 若需校园网或网页认证，先照常完成认证。Windows 连续 5 次报告可访问互联网，且持续至少 8 秒后，River 才会尝试启动一次 TUN。成功后会接管路由和 DNS，可能影响已有连接。

手动双击、更新重启和桌面交接不会触发这项功能。等待时可在首页点「取消本次等待」。要长期停用，请在设置中关闭开关。Windows 的联网状态不能保证认证已完成或节点可用。若一直等待，可取消后手动启动。启动失败不会循环重试。

每次登录启动只等待一次。使用带脚本的配置、自定义内核或未选配置时跳过。等待期间暂停计划订阅刷新，手动编辑、切换配置或操作启动模式会取消本次等待。连续 15 次无法读取 Windows 联网状态时取消等待并提示。成功读到离线状态时会继续等。系统不提供该接口时，请手动开启 TUN。

## 旧网卡仍在释放时怎么办

- **手动开启 TUN** 时先快速复核约 3 秒。若仍有残留，请查看阻塞原因。「继续后台等待」按阻塞项最多等 12 秒或 120 秒，复核通过后自动尝试一次。「改用普通代理」只切换模式，仍需手动启动内核。
- **登录自动 TUN** 首次检测到互联网可用时就检查旧网卡，同时等待网络稳定。符合条件的旧接口最多在后台观察 120 秒，提前释放会提前复核。等待时可点「取消本次等待」。断网、无法读取联网状态或采样中断过久后，恢复联网时重新核对。
- 在「设置」打开「关机时自动清理内核」后，Windows 确认关机或重启时，River 最多用约 4 秒尝试停止自己的内核并检查 TUN 网卡释放情况。锁屏、休眠、取消关机或收起窗口不会触发加强清理。Windows 下次启动时仍可能需要时间回收网卡。

**启动服务前的最后复核限时 2 秒**，不会再等一轮 120 秒。Windows 回收网卡本身可能需要更久。若复核超时、网卡仍被占用或 Meta 已接管网络，River 会保留现有连接，结束本次尝试。请勿强制删除网卡。

若旧接口还在，系统可能仍需时间回收。后台检查只查询服务状态，不申请启动权限。确认释放后，发起启动前还会重新检查当前配置和系统状态。若登录自动启动在两次联网采样之间收到网卡释放通知，会再读一次联网状态。掉线或读取失败会重新计时。超时不会强制创建新网卡。

## 自动检查与一键更新

**从 Full.4 及更早版本切换均需停核。** 与这些旧版相比，内核字节已改变。请在可以断开旧连接时升级。使用同一 Windows 账户即可沿用加密配置库和订阅。Full.4 及更早的更新器不会执行 Full.5 引入的签名与恢复流程。

以下步骤适用于**同目录更新**。若正在等待 TUN 启动，请先完成或取消等待。旧的 Full.5 自动 TUN 测试版（含 Fix1、Fix2）需先在设置关闭该开关再更新，更新后按需重新开启。

1. **检查版本**。正常启动约 8 秒后及运行期间每 24 小时查询一次 GitHub 最新正式版。可在「设置」关闭自动检查或点击「检查更新」。只读取公开版本信息，不上传配置和订阅，不会静默安装。
2. **保持连接更新桌面**。Full.5 起的正式版建立普通代理或 TUN 会话后，如果发现更高的兼容正式版，保存编辑、等待导入结束，点击「无缝更新桌面」。下载期间保持窗口打开。如果曾收起窗口或进入忙碌状态，返回后点击「完成桌面切换」。切换期间请勿从托盘退出或在任务管理器结束进程。
3. **确认接管**。新窗口会提示已接管原网络会话，重新读取策略组。原网络进程继续持有内核、系统代理状态或 RiverTun 控制会话，任务管理器中看到两个 River.exe 属于正常现象。升级前的后台可能不支持跨目录交接或从 Clash Verge 接管。要使用全部新版功能，请在方便中断时完全退出后重新启动 Full.8。
4. **需要停机的升级**。若内核或 GEO 文件有变化，在线更新会拒绝切换。等到可以断开时停止内核，确认系统代理已恢复，再用「一键更新并重启」。这次重启不会自动启动代理。协议或完整包结构不兼容时请在方便断开时手动升级。

更新器要求完整、可写的本地目录。它验证 GitHub 附件摘要、独立 SHA-256 文件、发布签名和包内清单，仅交换变更的发行文件，不改写个人配置或升级 TUN 服务。下载中途运行状态改变时，必须重新确认切换方式。

变更发行文件前，程序在安装目录写入由用户账户保护的 `River-update.pending`。下次从原路径打开时会核对记录、目录和文件内容，确认切换完成或还原旧版。若有未知文件、记录损坏或文件系统不支持安全替换，程序会保留现场并提示。请保留整个 `River-update-时间戳-进程号` 目录，包括仍可能占用的 `displaced` 和完整备份 `previous`。确认没有运行中的 River 会话后，才可从完整备份或新解压目录手动恢复。不要混合新旧文件。

后台失联时窗口显示状态未知，暂停命令和保存。冷更新要等到新版窗口首次成功绘制并确认进程仍存活。未收到确认且进程状态不明时保留恢复记录，不强制结束后台。

### 更新签名的使用范围

从 Full.5 正式版开始，更新器要求同一发布密钥签发的 `.zip.sig`。签名覆盖标签、文件名、文件大小和 SHA-256。通过 Full.3 或 Full.4 更新器安装时，旧版仅校验原有摘要和清单。手动验证时，请从可信的 Full.8 源码进入 River 目录，将完整包及同名追加 `.sig` 的文件放在一起，在 PowerShell 7.2 或更高版本执行下面的命令。将路径替换为 ZIP 实际位置。

```powershell
.\tools\sign-update.ps1 -Verify '.\River-0.1.7-Full.8-Windows-x64.zip'
```

公钥指纹为 `f80d98be46c33f1094ca6c06655d4d0abe6af522e21531f7aa506c7b9def3e23`，取 Windows CNG ECCPUBLICBLOB 原始字节的 SHA-256。应使用独立可信的源码或公钥核对。ZIP 的分离签名不能消除 Windows 对未做 Authenticode 签名程序的提示。核对目录、摘要和公钥后再打开程序。

给维护者的说明见 [发行包签名和重建记录](tools/RELEASE.md)。

## 从旧版升级与恢复随附内核

从 Full.3 或 Full.4 可在方便短暂断网时先停核、确认系统代理已经恢复，再到「设置」检查更新并选择「一键更新并重启」，重启后手动启动内核。若旧版不完整、版本号相同但文件不同，或无法通过兼容性检查，请按下列步骤手动迁移。请勿绕过签名或清单检查。

**手动升级或恢复随附内核**

1. 选择方便断开连接的时段，从托盘退出旧版，保留旧目录。把整个新包解压到独立目录，双击新目录里的 `River.exe`。
2. 原来使用随附内核的配置会跟随新目录。最早的 `library.dat` 缺少内核选择标记时，也能识别 Desktop3 和 Full 发行目录下的 `runtime/mihomo.exe`。识别过程不访问旧路径，也不改写旧文件。
3. 手动固定的路径仍会保留。普通代理只接受摘要匹配的新内核。若固定的是旧文件，请在内核停止且导入完成后点击「恢复随附内核」，或选择新版副本。校验失败时请完整重新解压。

## 数据兼容性

随附内核不再支持裸 `chacha20`、`chacha8-ietf-poly1305`、`xchacha8-ietf-poly1305`、`2022-blake3-chacha8-poly1305` 及其旧别名。仍支持 `chacha20-ietf`、`chacha20-ietf-poly1305` 和 `2022-blake3-chacha20-poly1305`。使用旧方法的配置可能无法加载，请先确认节点兼容。此构建不包含 EasyTier 出站。OpenVPN 的 `comp-lzo` 仅接受留空或 `no`。

随附内核源于 Mihomo v1.19.35，更新 Go 依赖并移除了缺少明确许可文件的模块。原有 TUN 服务独立于本包，不能根据随附内核的版本推断已安装服务的功能。

本版采用 DB-IP Lite、V2Fly 域名数据和单独生成的 GeoIPList。分流结果可能变化。与 Desktop3 原始数据文件逐项比较，以下标签在新文件中缺失。依赖这些标签的配置可能校验失败。请检查订阅提供方的规则，或继续使用与配置匹配的版本。

| 数据文件 | 缺失的旧标签 |
| --- | --- |
| geosite.dat | apple-cn、biliintl、gfw、google-cn、httpdns、sharepoint、tracker、win-extra、win-spy、win-update |
| geoip.dat | cloudflare、cloudfront、cn-without-bgp、facebook、fastly、google、netflix、telegram、tor、twitter |

## 重建运行库

下列文件在发行包的 `runtime` 目录中。自行编译时也可以从完整包复制该目录，或按以下说明还原。构建脚本与客户端均会校验 SHA-256。

| 文件 | 上游和处理方式 |
| --- | --- |
| mihomo.exe | 基于 [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/tree/v1.19.35) 修改 Go 依赖并重建的 v1.19.35-river.5。对应源码在完整包 `source/mihomo-1.19.35.zip` 内。文件名沿用既有更新格式，按其中 `RIVER-PATCH.md` 重建。SHA-256 为 `c71bde2f994cdaf7b59d540f129cca6979a17d3c6041152809a7ae0b75bcf478`。修改记录和许可见 LICENSE、RIVER-NOTICES.txt。 |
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
