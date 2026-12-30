# River 0.1.7 · Desktop3

River 是一个用 Rust 和 egui 编写的 Windows 桌面客户端。它通过本机控制接口管理 Mihomo，支持导入 YAML 配置、查看连接和日志，以及诊断启动失败。TUN 模式依赖独立安装并授权的 Windows 服务。

此处保存 Desktop3（原构建标记 `deskfix3c`）的源代码。仓库不含可执行程序、Mihomo、地理数据库、订阅、用户配置或服务授权文件。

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

打包时需要自行准备以下文件。脚本逐个核对 [固定的 SHA-256](build.ps1)，其他版本即使同名也会被拒绝。四项地理数据的原始发行版本和再分发许可未核实，因此仅凭此仓库无法还原完整运行包。

```text
runtime/
├── mihomo.exe
└── resources/
    ├── ASN.mmdb
    ├── Country.mmdb
    ├── geoip.dat
    └── geosite.dat
```

原构建使用 [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) 的 Windows amd64-v2 内核。请核对[上游许可](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/LICENSE)及所用数据的许可。运行库就绪后再执行以下命令。

```powershell
.\build.ps1 -Action client -Tag desk1 -Runtime .\runtime
```

输出目录为 `builds/desk1/`。按[离线验收说明](qa/README.md)检查该目录。单独编译服务可使用 `-Action service` 和新的标签，该步骤不会安装或授权服务。

请勿将真实订阅、配置预览原文或诊断日志提交到仓库。离线检查不验证实际联网、开机首启或 TUN 接管行为。
