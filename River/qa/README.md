# 合成数据离线验收

在 River 目录中运行。需要普通权限、Windows x64 和启用断言的 Python 3.10 以上版本。以下命令用于检查自行构建的 Full.5。不要传入当前安装目录，不要用管理权限，不要用 Python 优化模式或单独运行 fixtures 内部模块。不要启动 GUI、内核和其他 TUN。不得使用 Cargo 测试目标或运行曾被拦截的程序。

先按[构建说明](../README.md)完成桌面构建，确认 builds/desk1 目录内有程序、运行库及构建清单。各项检查的输出目录必须是彼此独立、尚不存在且父目录存在的本机路径。下面的例子在源码根目录下创建独立的合成数据。每次换一组未使用过的目录名。遇到失败应停止并保留出错用例。

~~~powershell
$CommonArgs = @('--build', '.\builds\desk1')
$Checks = [ordered]@{
  upgrade = 'reg3'
  verify = 'reg1'
  security = 'sec1'
  startup = 'state1'
  coverage_offline = 'cov1'
  complement = 'ext1'
  display = 'display1'
  motion = 'motion1'
}
foreach ($Name in $Checks.Keys) {
  $MoreArgs = @()
  if ($Name -in @('display', 'motion')) { $MoreArgs = @('--rounds','4') }
  python -I -B ".\qa\$Name.py" @CommonArgs --out $Checks[$Name] @MoreArgs
  if ($LASTEXITCODE -ne 0) { throw "检查未通过 $Name" }
}
& .\qa\check-acl.ps1 -SecurityOutput sec1 -RegressionOutput reg1
~~~

`startup.py` 另行调用 `--check-updater` 及带多余参数的拒绝路径。无缝更新另用 `--check-seamless` 和 `--check-seamless-files`。前者通过匿名管道运行合成子进程，拒绝错误协议、校验窗口接管和最终退出。后者仅在当前临时目录与 TEMP、TMP 一致时创建全新的文本样例，验证备份、占用与回滚。二者均不调用实际代理。自检覆盖数字版本比较、正式版资产和重定向限制、摘要与包清单、旧配置默认值、关闭自动检查、忙碌及未保存状态。该命令不会访问 GitHub、替换文件或重启程序。

`upgrade.py` 通过 `--check-library` 检查合成配置库的内核选择，覆盖随包、显式固定、缺少标记、相似目录、共享路径与目录回退。每次核对输入文件未变，支持用 `--candidate` 指向另一个完整解压的程序目录。

如使用其他构建标签，请把 desk1 改为对应目录名。不要混用不同版本的文件、清单和日志。在线观测辅助模块沿用旧工程，离线验收不调用它们，不传 --observe，也不连接任何实际服务、API 或代理端口。程序启动参数限于固定诊断分支，不运行实际桌面，不读取真实订阅。只在合成目录中验证 DPAPI、文件创建和替换。

Full.5 增加了模拟工作线程退出、单向断管、拒绝交接后重试、首次绘制通知、清理回执与超时、六个交换中断点、恢复再次中断、归档重放、未知内容与长期读句柄检查。更新器检查还覆盖签名、缺失附件、字段变化及下载期间切换方式变化。合成进程和文本文件不证明真实进程映像占用、断电或系统注销时的行为。

显示诊断单独检查内置拉丁字形、截断字体和空输入。若 Windows 固定字体可用，还会尝试栅格化中文及图标。检查 `display.json` 内 `damage_check.fonts` 的 `latin`、`cjk`、`icons` 和 `truncated_rejected`。构建清单覆盖 `client/vendor` 下适配层的所有源文件和许可。仅对 River 所用的默认实例矢量轮廓做验收。

## 判读

| 记录 | 预期与范围 |
| --- | --- |
| checks.json 主回归 | 348 次诊断和 21 次脚本拒绝。旧 216 组中覆盖 215 组，排除实际调用内核的 GEO 测试。偏好中的跟随系统现已支持，两个含旧脚本标记的备份预期返回 3。 |
| security.json 与 acl.json | 20 次安全诊断，包括错误参数、脚本输入、合成数据创建与二次写入保护。检查 3 个私有目录、6 个私有文件及 4 个保留原状的模拟旧目录。 |
| startup.json | 12 次顶层启动检查（另含内部交接子进程）。有效输入通过，错误参数拒绝。未检查真实网卡、连接或服务重启。 |
| 补充 checks.json | 就绪与偏好 21 次、脚本拒绝 24 次，另有 38 次补充调用。部分范围重叠，无独立漏洞计数含义。 |
| display.json 与 reduced.json | 离屏像素、重绘边界和动画工作负载。用它们查回归，不用于推算实机前台 CPU、TUN 内存或网络可靠性。 |

脚本样例保留为负向用例，不应进入任何 JavaScript 引擎。MRS 验收不执行实际二进制转换。请将生成的日志和诊断输出保留在本地。
