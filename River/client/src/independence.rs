//! Static checks. Only inspect an explicitly supplied library snapshot.
//! No service queries, scripts, configuration writes, core startup or HTTP.
mod readiness;
use crate::{bundle, engine, profiles, tunnel};
use anyhow::{anyhow, ensure, Result};
pub(crate) use readiness::panel;
use std::{ffi::OsString, io::Read, path::Path};

// A user-picked absolute path can name the current executable without being
// portable. Preserve that distinction without probing a custom file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CoreMode {
    Portable,
    FixedHere,
    Custom,
}
impl CoreMode {
    fn of(lib: &profiles::Library) -> Self {
        if !bundle::bundled(&lib.exe) {
            Self::Custom
        } else if lib.use_bundle {
            Self::Portable
        } else {
            Self::FixedHere
        }
    }
}

#[derive(Default, PartialEq, Eq, Debug)]
struct Shape {
    nodes: usize,
    groups: usize,
    inline: usize,
    remote: usize,
    plain_http: usize,
    service: bool,
}
fn shape(yaml: &str) -> Result<Shape> {
    inspected_shape(yaml, None)
}
fn inspected_shape(yaml: &str, mut detail: Option<&mut readiness::Summary>) -> Result<Shape> {
    let doc = engine::normalize(yaml)?;
    let mut s = Shape {
        nodes: doc["proxies"].as_sequence().map_or(0, Vec::len),
        groups: doc["proxy-groups"].as_sequence().map_or(0, Vec::len),
        ..Default::default()
    };
    for k in ["proxy-providers", "rule-providers"] {
        if let Some(map) = doc[k].as_mapping() {
            for entry in map.values() {
                if entry["type"] == "inline" {
                    s.inline += 1;
                    continue;
                }
                s.remote += 1;
                if entry["url"]
                    .as_str()
                    .is_some_and(|s| url::Url::parse(s).is_ok_and(|url| url.scheme() == "http"))
                {
                    s.plain_http += 1;
                }
            }
        }
    }
    let references = (s.remote == 0 || detail.is_some())
        && crate::local_copy::check_references(&doc, &[]).is_ok();
    if let Some(info) = detail.as_deref_mut() {
        info.observe(&doc, &s, references);
    }
    drop(doc);
    if s.remote == 0 && references {
        s.service = tunnel::validate_service_profile(yaml).is_ok();
        if !s.service {
            if let Some(info) = detail {
                info.failed_service();
            }
        }
    }
    Ok(s)
}
pub(crate) fn resolve_local(path: &Path) -> Result<std::path::PathBuf> {
    // Resolve relative *names* without canonicalizing untrusted links or shares.
    let full = if path.components().all(|c| {
        matches!(
            c,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    }) {
        std::env::current_dir()?.join(path)
    } else {
        path.to_path_buf()
    };
    Ok(full)
}
pub(crate) fn local_data(path: &Path, expand: bool) -> Result<(std::path::PathBuf, String)> {
    let full = resolve_local(path)?;
    ensure!(
        full.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("yaml")
                || e.eq_ignore_ascii_case("yml")
                || (expand && e.eq_ignore_ascii_case("txt"))),
        "不支持该本地配置文件格式"
    );
    let mut raw = String::new();
    crate::inline_files::open_checked(&full)?
        .take(8 * 1024 * 1024 + 1)
        .read_to_string(&mut raw)
        .map_err(|_| anyhow!("无法读取 UTF-8 配置"))?;
    ensure!(raw.len() <= 8 * 1024 * 1024, "配置超过 8 MiB");
    Ok((full, raw))
}
fn local_yaml(path: &Path, expand: bool) -> Result<String> {
    let (full, raw) = local_data(path, expand)?;
    if expand {
        crate::profiles::prepare_input(raw, Some(&full))
    } else {
        Ok(raw)
    }
}

#[derive(Debug, PartialEq)]
enum Check<'a> {
    Runtime,
    Profile(&'a Path, bool),
    Offline(&'a Path, &'a [OsString]),
    LibraryOffline(&'a Path, &'a [OsString]),
    Migration(&'a Path),
    Backup(&'a Path),
    Library(&'a Path),
    Preferences(&'a Path),
    Invalid,
}
fn parse(args: &[OsString]) -> Option<Check<'_>> {
    match args {
        [flag] if flag == "--check-runtime" => Some(Check::Runtime),
        [flag] if flag == "--check-tun" => None, // existing dedicated read-only code
        [flag, file]
            if flag == "--check-preferences"
                && !file.is_empty()
                && !file.to_string_lossy().starts_with('-') =>
        {
            Some(Check::Preferences(Path::new(file)))
        }
        [flag, file]
            if flag == "--check-library"
                && !file.is_empty()
                && !file.to_string_lossy().starts_with('-') =>
        {
            Some(Check::Library(Path::new(file)))
        }
        [flag, file]
            if flag == "--check-backup"
                && !file.is_empty()
                && !file.to_string_lossy().starts_with('-') =>
        {
            Some(Check::Backup(Path::new(file)))
        }
        [flag, file]
            if flag == "--check-migration"
                && !file.is_empty()
                && !file.to_string_lossy().starts_with('-') =>
        {
            Some(Check::Migration(Path::new(file)))
        }
        [flag, file, rest @ ..]
            if (flag == "--check-offline" || flag == "--check-library-offline")
                && rest.len() <= 512
                && args[1..]
                    .iter()
                    .all(|p| !p.is_empty() && !p.to_string_lossy().starts_with('-')) =>
        {
            if flag == "--check-library-offline" {
                Some(Check::LibraryOffline(Path::new(file), rest))
            } else {
                Some(Check::Offline(Path::new(file), rest))
            }
        }
        [flag, file]
            if (flag == "--check-profile" || flag == "--check-import")
                && !file.is_empty()
                && !file.to_string_lossy().starts_with('-') =>
        {
            Some(Check::Profile(Path::new(file), flag == "--check-import"))
        }
        _ if args.iter().any(|a| {
            a.to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("--check-")
        }) =>
        {
            Some(Check::Invalid)
        }
        _ => None,
    }
}
fn provider_files(rest: &[OsString]) -> Result<Vec<std::path::PathBuf>> {
    rest.iter().map(|p| resolve_local(Path::new(p))).collect()
}
fn offline_yaml(path: &Path, rest: &[OsString]) -> Result<String> {
    let (full, raw) = local_data(path, true)?;
    let yaml = crate::profiles::prepare_input(raw, None)?;
    let mut files = provider_files(rest)?;
    let mut batch = crate::provider_mrs::Batch::default();
    let base = crate::inline_files::expand_local(
        &full,
        &yaml,
        Some(crate::inline_files::Supplied {
            files: &mut files,
            batch: &mut batch,
        }),
    )?;
    crate::local_copy::check_snapshot(&base, &files, &mut batch)
}
fn offline_library(path: &Path, rest: &[OsString]) -> Result<Vec<profiles::Profile>> {
    let items = load_library_copy(path)?.profiles;
    crate::local_copy::freeze_library(items, &provider_files(rest)?)
}

// Opt-in conversions work only on designated snapshots. Never open the
// running library, execute an extension or infer a provider from the network.
fn prepare(args: &[OsString]) -> i32 {
    let usage = || {
        eprintln!("用法  River.exe --prepare-offline 本地配置 新文件.riverbak [节点和规则文件…]\n或  River.exe --prepare-library 配置库副本 新文件.riverbak\n或  River.exe --prepare-library-offline 配置库副本 新文件.riverbak [按配置顺序逐份先节点后规则…]");
        2
    };
    let [flag, source, output, rest @ ..] = args else {
        return usage();
    };
    let library = flag == "--prepare-library";
    let freeze = flag == "--prepare-library-offline";
    if !(library && rest.is_empty() || (freeze || flag == "--prepare-offline") && rest.len() <= 512)
        || args[1..]
            .iter()
            .any(|arg| arg.is_empty() || arg.to_string_lossy().starts_with('-'))
    {
        return usage();
    }
    // SAFETY: query only. This command never asks for elevated privileges.
    if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0 {
        eprintln!("请以普通权限转换配置副本。");
        return 2;
    }
    if bundle::verify_portable().is_err() {
        eprintln!("请核对完整的随包内核和地理资源。未创建备份。");
        return 4;
    }
    let collect = || -> Result<Vec<profiles::Profile>> {
        if freeze {
            return offline_library(Path::new(source), rest);
        }
        let mut items = if library {
            load_library_copy(Path::new(source))?.profiles
        } else {
            let yaml = offline_yaml(Path::new(source), rest)?;
            vec![profiles::import(
                "离线副本".to_string(),
                profiles::Source::Text(yaml),
            )?]
        };
        ensure!((1..=256).contains(&items.len()), "请指定 1 到 256 份配置");
        crate::archive::check_items(&mut items)?;
        for item in &items {
            let (remote, ready) = classify(item)?;
            ensure!(remote == 0 && ready, "配置仍有外部引用");
        }
        Ok(items)
    };
    let Ok(items) = collect() else {
        if freeze {
            eprintln!("未创建备份。请用 --check-library-offline 检查库副本，按配置顺序逐份匹配节点与规则文件。");
        } else if library {
            eprintln!("未创建备份。请检查配置库副本和当前账户，确认有 1 至 256 份可用配置，所有提供者已内嵌且服务格式检查通过。");
        } else {
            eprintln!("未创建备份。请核对本地配置文件和提供者顺序，可先用 --check-offline 检查。");
        }
        return 2;
    };
    let saved =
        resolve_local(Path::new(output)).and_then(|path| crate::archive::write_file(&path, items));
    let Ok(crate::archive::Outcome::Written(n)) = saved else {
        eprintln!("备份未完成。请保留原资料，换用未占用的本机 .riverbak 文件名，并确认加密后不超过 64 MiB。若本次已生成新文件，可能不完整，请勿用于恢复。");
        return 2;
    };
    println!("已加密并回读 {n} 份配置。未启动内核、联网、运行脚本或更改当前配置。");
    if freeze {
        println!("已保存每份配置的生效内容、前置规则和节点选择。未保留当前选中项、内核路径、订阅更新地址、定时计划、扩展脚本或草稿。启用后节点、健康检查和 DNS 仍可能联网。");
    } else if library {
        println!("仅备份配置。未迁移内核路径、端口、计划任务、待确认更新或服务授权。已有订阅地址仍保留，恢复时定时更新关闭。");
    } else {
        println!("静态离线副本已内嵌提供者，不能自动续订。");
    }
    0
}
pub(crate) fn cli(args: &[OsString]) -> Option<i32> {
    if args.iter().any(|arg| {
        let s = arg.to_string_lossy().to_ascii_lowercase();
        s.starts_with("--prepare-library") || s.starts_with("--prepare-offline")
    }) {
        return Some(prepare(args));
    }
    match parse(args)? {
        Check::Runtime => Some(match bundle::verify_runtime() {
            Ok(()) => {
                println!("River {} · Mihomo + 4 GEO OK", env!("CARGO_PKG_VERSION"));
                0
            }
            Err(e) => {
                eprintln!("{e}");
                2
            }
        }),
        Check::Invalid => {
            eprintln!("请单独使用 --check-runtime、--check-tun、--check-profile 文件.yaml 、--check-import 本地文件、--check-migration profiles.yaml、--check-preferences verge.yaml、--check-library 配置库.dat、--check-backup 文件.riverbak、--check-offline 主配置 [节点文件…] [规则文件…] 或 --check-library-offline 配置库副本 [按配置顺序逐份先节点后规则…]");
            Some(2)
        }
        Check::Preferences(path) => Some(crate::preferences::diagnostic(path)),
        Check::LibraryOffline(path, rest) => {
            Some(match offline_library(path, rest) {
                Ok(_) if bundle::verify_portable().is_err() => {
                    eprintln!("随附资源校验失败");
                    4
                }
                Ok(items) => {
                    println!("整库离线检查通过 · 配置 {} · 匹配提供者 {} · 远程提供者 0 · TUN 格式通过 {}", items.len(), rest.len(), items.len());
                    println!("按文件顺序检查结构，未核实同类文件的内容归属。未下载、保存、执行脚本或检查授权与网络。");
                    println!("另存备份时还需核验加密后文件大小，限 64 MiB。");
                    0
                }
                Err(_) => {
                    eprintln!("无法完整生成离线副本。请提供 1 至 256 份配置的本机库副本，逐份先选节点 YAML，再选规则 YAML、文本或匹配的 MRS，合计最多 512 个文件。请检查提供者引用和服务格式。");
                    2
                }
            })
        }
        Check::Library(path) => Some(match inspect_library(path) {
            Ok((inspection, mode, service_port, scheduled, builtin)) => {
                let a = &inspection.audit;
                let bundled = mode == CoreMode::Portable;
                println!("配置库 · 内核{} · 当前使用{} · 配置 {} · 可更新 {} · 已启用定时 {} · 远程提供者 {} · TUN 格式通过 {}",
                    if bundled{"随包"}else{"自选，需确认路径独立性"},
                    if builtin{"本机直连"}else{"已保存配置"},a.ok,a.updates,scheduled,a.remote,a.tun);
                println!("未访问自选程序。未下载、未执行脚本、未保存或检查实际授权。");
                if mode == CoreMode::FixedHere {
                    println!("自选路径目前与随附内核相同，但不会随程序移动。可在设置中选择「恢复随附内核」。");
                } else if !bundled {
                    println!("自选路径不会随新目录移动。如需改用随包内核，请在设置中选择「恢复随附内核」。");
                }
                if a.remote != 0 {
                    println!("有远程提供者。可用 --check-library-offline 查看每份配置需另选的节点和规则文件数量。");
                }
                if !service_port {
                    println!("端口不符合服务要求。");
                }
                inspection.print();
                if bundle::verify_portable().is_err() {
                    eprintln!("随附内核或地理资源核验失败。请用 --check-runtime 核对完整发行包。");
                    4
                } else if !bundled || !service_port || a.remote != 0 || a.ok != a.tun {
                    3
                } else {
                    0
                }
            }
            Err(_) => {
                eprintln!("请指定保留原文件名的本机配置库副本 library.dat、library-016.dat 或 library-017.dat，限当前 Windows 账户，最大 64 MiB。");
                2
            }
        }),
        Check::Backup(path) => Some(match inspect_backup(path) {
            Ok(inspection) => {
                let a = &inspection.audit;
                println!("备份检查 · 可恢复 {} · 可更新 {} · 已记节点 {} · 扩展草稿 {} · 远程提供者 {} · TUN 格式通过 {}",a.ok,a.updates,a.selections,a.drafts,a.remote,a.tun);
                println!(
                    "可选标识 {} · 建议间隔 {}。恢复时标识和定时更新均为关闭。",
                    a.agents, a.intervals
                );
                println!("仅核对当前账户的备份和随包资源。未写入、未执行草稿、未检查授权和网络。");
                inspection.print();
                if bundle::verify_portable().is_err() {
                    eprintln!("随附内核或地理资源核验失败。请用 --check-runtime 核对完整发行包。");
                    4
                } else if a.remote != 0 || a.ok != a.tun {
                    3
                } else {
                    0
                }
            }
            Err(_) => {
                eprintln!("无法读取或验证 River 备份。请使用本机当前 Windows 账户和完整的 .riverbak 文件。");
                2
            }
        }),
        Check::Migration(path) => Some(match inspect_index(path) {
            Ok(a) => {
                println!("索引检查 · 可复制 {} · 未通过 {} · 仅本地副本 {} · 可更新 {} · 已记节点 {} · 扩展草稿 {} · 远程提供者 {} · TUN 格式通过 {}",a.ok,a.failed,a.local_only,a.updates,a.selections,a.drafts,a.remote,a.tun);
                println!(
                    "可选标识 {} · 建议间隔 {} · 更新需复核 {}。只读取所选索引和关联文件。未执行草稿、未下载、未保存、未检查授权和网络。",a.agents,a.intervals,a.review
                );
                if a.failed != 0 {
                    2
                } else if bundle::verify_portable().is_err() {
                    4
                } else if a.remote != 0 || a.local_only != 0 || a.ok != a.tun || a.review != 0 {
                    3
                } else {
                    0
                }
            }
            Err(_) => {
                eprintln!("无法检查原版备份。请使用本地 profiles.yaml 及旁边的 profiles 文件夹。批量检查最多 256 份配置，主文件与整理后的数据各不超过 64 MiB。");
                2
            }
        }),
        Check::Offline(path, rest) => {
            let result = offline_yaml(path, rest);
            Some(match result {
                Ok(_) if bundle::verify_portable().is_err() => {
                    eprintln!("随附资源校验失败");
                    4
                }
                Ok(_) => {
                    println!(
                        "离线副本结构与服务格式检查通过，匹配 {} 个提供者。未保存或切换配置。",
                        rest.len()
                    );
                    0
                }
                Err(_) => {
                    eprintln!("无法生成离线副本。请按顺序提供节点 YAML 和规则 YAML、文本或匹配的 MRS，并检查文件引用。");
                    2
                }
            })
        }
        Check::Profile(path, expand) => {
            let result = local_yaml(path, expand).and_then(|s| shape(&s));
            Some(match result {
                Err(_) => {
                    eprintln!("无法通过静态检查，请检查本地 YAML、文件引用和配置结构");
                    2
                }
                Ok(_) if bundle::verify_portable().is_err() => {
                    eprintln!("随附资源校验失败");
                    4
                }
                Ok(s) => {
                    println!("格式通过。直接节点 {}，策略组 {}，内嵌提供者 {}，远程提供者 {}，明文 HTTP {}。TUN 格式{}。未检查实际授权或连通性。",s.nodes,s.groups,s.inline,s.remote,s.plain_http,if s.service{"通过"}else{"未通过"});
                    if s.remote == 0 {
                        0
                    } else {
                        3
                    }
                }
            })
        }
    }
}

fn inspect_index(path: &Path) -> Result<crate::migration::Audit> {
    let catalog = profiles::read_index(&resolve_local(path)?)?;
    Ok(crate::migration::prepare(catalog, crate::migration::Options::ALL)?.audit)
}

fn load_library_copy(path: &Path) -> Result<profiles::Library> {
    let path = resolve_local(path)?;
    let file = path
        .file_name()
        .ok_or_else(|| anyhow!("无效的配置库名称"))?;
    let legacy = file.eq_ignore_ascii_case("library.dat");
    ensure!(
        legacy
            || file.eq_ignore_ascii_case("library-016.dat")
            || file.eq_ignore_ascii_case("library-017.dat"),
        "请指定配置库副本"
    );
    const MAX: u64 = 64 * 1024 * 1024;
    let mut bytes = Vec::new();
    crate::inline_files::open_checked(&path)?
        .take(MAX + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= MAX,
        "配置库大小超限"
    );
    profiles::Library::from_snapshot(&bytes, legacy, false)
}
fn inspect_library(path: &Path) -> Result<(readiness::Inspection, CoreMode, bool, usize, bool)> {
    let mut lib = load_library_copy(path)?;
    let scheduled = lib
        .profiles
        .iter()
        .filter(|p| p.schedule.minutes != 0)
        .count();
    let inspection = readiness::Inspection::library(&mut lib.profiles)?;
    Ok((
        inspection,
        CoreMode::of(&lib),
        lib.port >= 1024,
        scheduled,
        lib.selected == 0,
    ))
}

fn inspect_backup(path: &Path) -> Result<readiness::Inspection> {
    let crate::archive::Outcome::Read(items) = crate::archive::read_file(&resolve_local(path)?)?
    else {
        return Err(anyhow!("无法打开备份"));
    };
    readiness::Inspection::backup(&items)
}

pub(crate) fn classify(p: &profiles::Profile) -> Result<(usize, bool)> {
    let config = shape(&p.effective_yaml()?)?;
    Ok((config.remote, config.service))
}

pub(crate) struct Report {
    pub summary: &'static str,
    pub details: Vec<String>,
}
fn report(files: bool, mode: CoreMode, port: u16, s: Result<Shape>, uses_url: bool) -> Report {
    let bundled = mode != CoreMode::Custom;
    let mut lines = vec![if files {
        "随附内核、地理数据和打包资源已通过校验。"
    } else {
        "随包文件缺失或校验失败，请从完整包重新解压。"
    }
    .to_owned()];
    lines.push(format!(
        "随附内核预期 v{}。服务内核是另一份文件，本次未核验它的版本或哈希。",
        crate::core_pin::EXPECTED_VERSION
    ));
    if mode == CoreMode::FixedHere {
        lines.push("自选路径目前与随附内核相同，移动程序后仍将指向旧目录。可在设置中选择「恢复随附内核」让路径随包移动。".into());
    } else if !bundled {
        lines.push("当前使用自选内核，未访问其路径。启动前必须通过本版 SHA-256 校验。".into());
    }
    let Ok(s) = s else {
        lines.push("当前配置未通过结构检查。请检查本地文件引用、提供者或未保存的扩展。".into());
        return Report {
            summary: "配置需要处理",
            details: lines,
        };
    };
    lines.push(format!(
        "当前配置含 {} 个直接节点、{} 个策略组和 {} 个内嵌提供者。",
        s.nodes, s.groups, s.inline
    ));
    if s.remote > 0 {
        lines.push(format!(
            "{} 个远程提供者由内核另行下载，其中 {} 个使用明文 HTTP。请确认下载源。",
            s.remote, s.plain_http
        ));
    }
    if uses_url {
        lines.push("订阅更新地址保存在 River 中。此次检查没有访问它。".into());
    }
    lines.push(
        if !bundled {
            "按需 TUN 服务需先恢复随附内核。"
        } else if port < 1024 {
            "按需 TUN 服务要求端口不低于 1024。"
        } else if !s.service {
            "未通过按需 TUN 格式检查。请使用内嵌的节点和规则并检查文件引用。"
        } else {
            "按需 TUN 配置格式通过。没有检查已安装服务或实际授权。"
        }
        .into(),
    );
    lines.push("静态检查未启动内核、执行脚本或验证网络。不会更改当前线路。".into());
    Report {
        summary: if !files {
            "随包文件需要处理"
        } else if !bundled {
            "当前依赖自选内核"
        } else if mode == CoreMode::FixedHere {
            "自选路径不会随程序移动"
        } else if s.remote > 0 {
            "普通代理格式通过，仍需下载远程资源"
        } else {
            "普通代理通过独立性静态检查"
        },
        details: lines,
    }
}

impl crate::app::River {
    pub(crate) fn check_independence(&mut self) {
        if self.importing || self.busy || self.editor.is_some() {
            return;
        }
        let mode = CoreMode::of(&self.lib);
        let cache = crate::profiles::core_dir(&self.dir, &self.lib.exe);
        let port = self.lib.port;
        let has_url = self.lib.selected_profile().is_some_and(|p| p.url.is_some());
        let yaml = self.lib.effective_yaml();
        let wake = self.wake.clone();
        let tx = self.worker.events.clone();
        self.check = None;
        self.importing = true;
        if std::thread::Builder::new()
            .name("River offline check".into())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let data = yaml.and_then(|s| shape(&s));
                    let mut r=report(
                        bundle::verify_runtime().is_ok(),
                        mode,
                        port,
                        data,
                        has_url,
                    );
                    if mode != CoreMode::Custom {
                        match crate::profiles::inspect_geo_cache(&cache) {
                            Ok(n)=>r.details.push(format!("已核验 {n}/4 份现有独立地理缓存。缺少的文件将在普通代理启动时从随包资源复制。")),
                            Err(_)=>{
                                r.summary="现有独立地理缓存需要处理";
                                r.details.push("发现无法读取或内容不匹配的缓存文件。请检查独立缓存目录，原文件已保留。".into());
                            }
                        }
                    }
                    r
                }))
                .ok();
                let _ = tx.send(crate::worker::Event::Checked(outcome));
                wake.request_repaint();
            })
            .is_err()
        {
            self.importing = false;
            self.note("无法启动本地检查", true);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_arguments_cannot_reach_desktop_or_install() {
        let classify = |args: &[&str]| {
            let a = args.iter().map(OsString::from).collect::<Vec<_>>();
            match parse(&a) {
                None => 0,
                Some(Check::Invalid) => 1,
                Some(Check::Runtime) => 2,
                Some(Check::Profile(_, false)) => 3,
                Some(Check::Profile(_, true)) => 4,
                Some(Check::Offline(..)) => 5,
                Some(Check::Migration(_)) => 6,
                Some(Check::Backup(_)) => 7,
                Some(Check::Library(_)) => 8,
                Some(Check::Preferences(_)) => 9,
                Some(Check::LibraryOffline(..)) => 10,
            }
        };
        for args in [
            &["--check-runtime", "more"][..],
            &["--check-preferences", "--check-runtime"],
            &["--check-profile"],
            &["--install-tun", "--check-runtime"],
            &["--check-tun", "--authorize-tun"],
            &["--check-profile", "--check-tun"],
            &["--CHECK-PROFILE", "demo.yaml"],
            &["--check-library", "--check-runtime"],
            &["--check-library-offline"],
            &["--check-library-offline", "library.dat", "--check-runtime"],
            &["--check-library-offline", "library.dat", "--install-tun"],
            &["--check-backup"],
            &["--check-backup", "--trial-tun"],
            &["--check-import"],
            &["--check-import", "--trial-tun"],
            &["--check-offline", "abc.yaml", "--check-tun"],
            &["--check-migration", "--check-tun"],
            &["--check-migration", "profiles.yaml", "extra"],
            &["--check-wrong"],
        ] {
            assert_eq!(classify(args), 1);
        }
        assert_eq!(classify(&["--check-migration", "profiles.yaml"]), 6);
        assert_eq!(classify(&["--check-library", "library.dat"]), 8);
        assert_eq!(
            classify(&["--check-library-offline", "library-017.dat", "规则.list"]),
            10
        );
        assert_eq!(classify(&["--check-runtime"]), 2);
        assert_eq!(classify(&["--check-profile", "资料.yaml"]), 3);
        assert_eq!(classify(&["--check-import", "节点.txt"]), 4);
        assert_eq!(classify(&["--check-tun"]), 0);
        assert_eq!(classify(&[]), 0);
    }
    #[test]
    fn ordinary_web_dependencies_are_not_a_tun_pass_and_are_redacted() {
        let doc="rules: [MATCH]\nrule-providers:\n  demo: {type: http, url: 'http://secret.invalid/never-show', behavior: domain, path: C:/retired/cache.yaml}";
        let d = shape(doc).unwrap();
        assert_eq!((d.remote, d.plain_http, d.service), (1, 1, false));
        let r = report(true, CoreMode::Portable, 17890, Ok(d), true);
        assert!(r.summary.contains("远程"));
        assert!(!r.details.join("").contains("secret"));
        assert!(!r.details.join("").contains("retired"));
        assert!(shape("rules: [MATCH]\nrule-providers: {test: {type: file, path: old}}").is_err());
        assert!(shape(profiles::DIRECT).unwrap().service);
    }
    #[test]
    fn summaries_separate_custom_path_low_port_and_launchability() {
        let r = report(true, CoreMode::Custom, 80, shape(profiles::DIRECT), false);
        assert!(r.summary.contains("自选"));
        let r = report(
            true,
            CoreMode::FixedHere,
            17890,
            shape(profiles::DIRECT),
            false,
        );
        assert!(r.summary.contains("移动") && r.details.join("").contains("恢复随附内核"));
        let r = report(true, CoreMode::Portable, 80, shape(profiles::DIRECT), false);
        assert!(r.summary.contains("普通代理") && r.details.join("").contains("1024"));
        assert!(report(
            false,
            CoreMode::Portable,
            8080,
            shape(profiles::DIRECT),
            false
        )
        .summary
        .contains("文件"));
        assert!(!report(
            true,
            CoreMode::Portable,
            8080,
            shape("proxies: invalid"),
            false
        )
        .summary
        .contains("通过"));
    }
}
