# 清源 ClearSource

**Windows 深度体检 · 顽固软件卸载 · 残留清理 · 隔离回滚工作台**

> **English** — ClearSource is a zero-dependency Windows 10/11 workbench for deep health checks, stubborn-software uninstall, residue cleanup and **reversible** rollback. It never shows a scary "score": every finding carries evidence, every destructive step is dry-run by default, every deletion is exported to a local vault first, and an append-only hash chain logs it all. Pure Python standard library (psutil optional), portable build bundles its own runtime. MIT licensed.

代码版本 `1.4.0`，配套设计总纲 [v1.1](docs/清源ClearSource项目总纲_v1.1.md)（按 15 条评审意见修订）。变更记录见 [CHANGELOG](CHANGELOG.md)。

清源不是"一键加速/恐吓式打分"工具。它把 Windows 体检、卸载与清理拆成可检查的证据链：

- **先看证据**：体检输出严重度计数（严重 / 中等 / 提示）和逐条发现，不做未标定的 100 分制总分。
- **先隔离再删除**：文件/目录移动进 Vault 隔离仓，注册表键先 `reg export` 备份，删除/恢复全程写入哈希链审计日志。
- **默认干跑**：`uninstall`、`drivers --remove`、`vault purge` 等破坏性命令默认不执行，必须显式 `--apply --yes`。
- **Policy 红线**：`C:\Windows`、WinSxS、WindowsApps、`HKLM\SYSTEM` 等保护路径与关键服务不可被规则包覆盖。

---

## 快速开始

三种安装方式，按你的情况选：

| 方式 | 适合谁 | 做法 |
|---|---|---|
| **免安装版**（推荐给没有 Python 的人） | 任何 Windows 10/11 x64 | 解压 `ClearSource-portable.zip`，双击目录里的 `cs.cmd`；内置 Python 运行时，不写注册表、不改 PATH（用 `tools\build_portable.ps1` 可自行生成） |
| **命令安装** | 本机已有 Python 3.10+ | 双击 `install.cmd`，生成 `cs` 命令并加入用户 PATH；卸载用 `uninstall.cmd` |
| **源码直接跑** | 开发者 | `python -m clearsource ...` 或 `pip install -e .` |

> 若 PowerShell 执行策略拦截 `cs.cmd`，直接使用 `python -m clearsource ...`。

环境要求：Windows 10/11 x64，Python 3.10+（免安装版自带 3.12）；`psutil` 可选。

### 常用命令

| 命令 | 作用 | 是否修改系统 |
|---|---|---|
| `cs doctor` | 深度体检：软件盘点、启动项/服务/任务/壳扩展、签名、待重启、hosts、驱动包，可选系统盘扫描；生成 HTML/MD/JSON 报告 | 否（只写报告到数据目录） |
| `cs doctor --no-disk` | 快速体检（不扫盘，约 4–6 秒；`--no-appx --no-drivers --no-signatures` 可进一步提速） | 否 |
| `cs apps --limit 20` | 盘点已安装软件（注册表卸载项 + Appx 包；`--no-appx` 更快） | 否 |
| `cs orphans` | 扫描孤儿/残留：启动项、服务、计划任务、Shell 扩展、损坏卸载项 | 否 |
| `cs clean` | 清理"目标已不存在"的启动项与损坏卸载项（先 `reg export` 进隔离仓，默认干跑；`--apply --yes` 执行，HKLM 项需管理员） | 是（可回滚） |
| `cs restore-point list` / `create` | 查看 / 创建系统还原点（创建需管理员）；`uninstall`/`drivers --remove`/`clean`/`services --remove` 执行前会自动尝试创建，可用 `--no-restore-point` 跳过 | 创建是 |
| `cs services [--remove 名]` | 列出映像已不存在的死服务；`--apply --yes` 删除（先导出到隔离仓，需管理员） | 是（可回滚） |
| `cs inspect 7zip` | 单个软件的解剖卡与卸载计划（干跑） | 否 |
| `cs disk C:\ --out out\disk.html` | DiskLens 目录空间分析 + treemap HTML；`--dupes` 查重复文件 | 否 |
| `cs drivers` | DriverScope：`pnputil` 驱动包枚举、在用/旧版候选、占用大小（`--limit N` 只列前 N 个） | 否 |
| `cs selfcheck --verbose` | 离线自检 + 环境能力矩阵（管理员 / PowerShell / Appx / 系统还原 / 任务目录 / 长路径 / 代码页） | 否（临时目录内回环） |
| `cs feedback` | 生成诊断包（版本、能力、最近错误、审计尾部、最近体检摘要）到本地 zip，不自动上传 | 否（写报告） |
| `cs rules validate` / `cs rules list` | 校验/列出 Recipe 规则包 | 否 |
| `cs trace start --name X --roots "D:\Test"` | 记录目录快照；安装/运行后 `trace stop --name X --save-rule` 生成规则草稿 | 否（写快照） |
| `cs vault list` | 查看隔离仓事务 | 否 |
| `cs vault restore <txn>` | 回滚一个事务（逐项校验，目标已存在时拒绝覆盖） | 是（恢复） |
| `cs vault purge --older-than 30 --yes` | 清理超过 N 天的隔离数据 | 删除隔离副本 |
| `cs uninstall <查询>` | 卸载预检（干跑）；`--apply --yes` 才真正调用官方卸载器；`--level L1` 追加规则清理 | 默认否 |
| `cs drivers --remove oemXX.inf` | 删除驱动包预检（干跑）；`--apply --yes` 才调用 `pnputil /delete-driver`（需管理员） | 默认否 |
| `cs afterburn status` / `clear` | 查看/清空"待重启清理"本地作业队列（当前只入队，不注册开机 SYSTEM 任务） | 否 |
| `cs gui` | 启动 Tkinter 桌面窗口；若 Tcl/Tk 不可用自动回退本地网页控制台 | 否 |
| `cs web` | 启动本地网页控制台（只监听 `127.0.0.1`，可用 `--port 8765 --no-browser`） | 否 |

### 典型流程

```powershell
# 1. 先体检，拿报告
python -m clearsource doctor --no-disk --out out\doctor-sample

# 2. 看某个软件的卸载计划（不执行）
python -m clearsource inspect 7zip

# 3. 真卸载（机器级软件需要管理员终端）；L1 会先运行官方卸载器，再按命中的规则清理
python -m clearsource uninstall 7zip --apply --yes --level L1

# 4. 后悔了：按事务回滚
python -m clearsource vault list
python -m clearsource vault restore txn-20261218-145500-ab12cd
```

---

## 体检包含什么

`doctor` 当前按 **7 个领域** 输出发现（无总分、无 S/A/B/C/D 等级）：

1. **启动与驻留**（`startup`）：注册表 Run/RunOnce、启动文件夹；签名异常项（非微软签名无效/缺失）。
2. **残留与孤儿**（`residue`）：服务 ImagePath 缺失、启动项目标缺失、计划任务目标缺失、Shell 扩展 InprocServer32 指向缺失 DLL（聚合为一条）、损坏卸载项。
3. **安全面**（`security`）：未加引号的服务路径、hosts 自定义记录、启动项签名校验异常。
4. **服务与系统**（`system`）：服务元数据索引与自动启动计数。
5. **磁盘空间**（`disk`）：系统盘剩余比例告警；可选 DiskLens 全盘扫描摘要。
6. **驱动健康**（`drivers`）：DriverStore 包数量、在用数、旧版候选数。
7. **系统健康**（`health`）：待重启标记（CBS / Windows Update / PendingFileRenameOperations）、运行时长等。

报告位于 `%LOCALAPPDATA%\ClearSource\reports\doctor-<时间戳>\`，可用环境变量 `CLEARSOURCE_DATA` 改数据根目录。

---

## 隔离与回滚（Vault）

- 每次卸载/清理是一个事务，清单保存在 `Vault\manifests\<txn>.json`，负载在 `Vault\<txn>\`。
- 文件/目录通过**同卷移动**进隔离仓；跨卷时 `shutil.move` 会退化为复制+删除，元数据（ADS、EA、ACL、稀疏、硬链接、创建时间）不保证保留。
- 注册表键先 `reg.exe export` 到 Vault，再 `reg.exe delete /f`；恢复用 `reg.exe import`。
- **回滚承诺是可验证子集**：文件内容（单文件 SHA-256）、目录结构、导出的注册表键值、服务可查询状态。不承诺完整 ACL/32 位视图/服务 trigger 等语义。
- 恢复前逐项检测目标是否已存在；冲突时不覆盖，返回 `restore_failed` / `partially_restored` 和错误列表，可处理后对同一事务重试恢复。
- 审计日志在 `logs\audit.jsonl`，每条记录含前一条哈希（`prev`）与自身 SHA-256，`verify_chain()` 可校验篡改。

---

## 安全边界

- **保护路径**：`C:\Windows` 全树、WinSxS、WindowsApps、System32\DriverStore、`C:\ProgramData\Microsoft`、盘根及 `Program Files`/`ProgramData`/`Users` 顶层根目录等。
- **保护注册表**：`HKLM\SAM/SECURITY/SYSTEM/BCD`、Windows Policies 键、关键服务（RpcSs/DcomLaunch/PlugPlay/EventLog 等）、过宽根键。
- **不可信输入**：`UninstallString` 等注册表命令行绝不经过 `shell=True`；可执行路径解析后以参数列表调用。
- **卸载器准入门禁**：`cmd/command/powershell/pwsh/wscript/cscript/mshta` 一律拒绝作为卸载器启动（注册表里的命令行本质上不可信，不能让管理员权限替它跑任意脚本）；`rundll32/regsvr32` 为兼容老式卸载器保留；临时目录下的卸载器会给出警告。
- **系统工具绝对路径**：`reg/pnputil/msiexec/powershell` 一律通过 `%SystemRoot%\System32` 绝对路径调用，防止 PATH 劫持。
- **路径安全**：拒绝 `..` 遍历、NUL 字节、路径中任何已存在的重解析点（junction/symlink，含悬空链接），并在删除/隔离前再次校验；超过 247 字符的路径自动加 `\\?\` 长路径前缀。
- **本地 WebUI**：仅监听 `127.0.0.1`；校验 `Host` 头（防 DNS 重绑定）；`/api/disk` 拒绝 UNC 与设备路径；响应带 CSP / `X-Frame-Options` / `nosniff`。
- **规则包**：只接受 JSON 子集；拒绝通配符、保护路径、过宽注册表键、未知字段、重复 id；用户规则只能覆盖内置规则 id，不能废除 Policy。
- **不杀进程、不跨进程关句柄、不借 TrustedInstaller 令牌、不碰 WinSxS/Windows 核心**。
- **不做自动删除**：规则单独命中不等于可删；当前版本所有删除都需要用户显式 `--apply --yes`（L1 还要求先有规则包）。

---

## 目录结构

```
ClearSource/
├─ cs.cmd                     # 免安装入口（设置 PYTHONPATH 后调用 python -m clearsource）
├─ install.cmd / uninstall.cmd  # 生成 / 移除 cs 命令（用户 PATH）
├─ installer.iss               # Inno Setup 脚本（可选）
├─ pyproject.toml             # 可 pip install -e .，暴露 cs 命令
├─ rules/builtin.json         # 内置规则：7-Zip、Notepad++、VLC、Demo Downloader
├─ clearsource/
│  ├─ cli.py                  # 全部子命令（argparse）
│  ├─ gui.py                  # Tkinter 桌面窗口（不可用时回退 webui）
│  ├─ webui.py                # 本地网页控制台（http.server + 自包含 HTML）
│  ├─ core/
│  │  ├─ policy.py            # 保护路径/注册表/进程红线
│  │  ├─ pathguard.py         # 重解析点/遍历/越界校验
│  │  ├─ audit.py             # 哈希链审计日志
│  │  ├─ store.py             # SQLite（WAL）会话与发现存储
│  │  ├─ capabilities.py      # 环境能力探测
│  │  └─ models.py / util.py
│  ├─ winapi/
│  │  ├─ powershell.py        # -EncodedCommand + UTF-8 JSON 调用封装
│  │  ├─ restore.py           # 系统还原点
│  │  └─ signature.py         # 批量 Authenticode 签名查询
│  └─ engines/
│     ├─ inventory.py         # 软件盘点（注册表 + Appx）
│     ├─ orphan.py            # 孤儿/残留只读扫描
│     ├─ triage.py            # 体检编排（7 领域，严重度计数）
│     ├─ report.py            # HTML / Markdown / JSON 体检单（全字段转义）
│     ├─ disklens.py          # 目录遍历空间分析 + treemap HTML
│     ├─ driverscope.py       # pnputil 驱动包扫描（中英文本地化解析）
│     ├─ rules.py             # 规则校验与匹配
│     ├─ vault.py             # 隔离仓与回滚
│     ├─ uninstall.py         # 卸载计划 + L0/L1 执行
│     ├─ cleanup.py           # 死启动项 / 损坏卸载项 / 死服务清理
│     ├─ trace.py             # 安装前后目录快照差分 + 规则草稿
│     └─ afterburn.py         # 本地待重启清理队列（占位，不注册系统任务）
├─ docs/
│  ├─ 清源ClearSource项目总纲_v1.1.md   # 设计总纲（含 ADR / 验收矩阵 / 自我否定记录）
│  └─ 发布清单.md                       # 对外分发前的签名 / AV / 兼容矩阵清单
├─ tools/
│  ├─ build_portable.ps1      # 下载 Python embed 组包免安装版
│  └─ sign.ps1                # 代码签名脚本
└─ tests/                     # unittest 测试（48 项）
```

---

## v1.4.0 优化说明

- **新增 `cs services`**：列出"映像文件已不存在"的死服务（ACE/WeGame/WeType 等反作弊与残留服务），`--remove <名> --apply --yes` 删除；Policy 对 `HKLM\SYSTEM` 的红线仅对"Start≠0、非关键服务、映像确实缺失"的单个服务键开口，其余 SYSTEM 键仍一律拒绝。
- **`cs clean --only services`** 可一次清理全部死服务，同样先 `reg export` 到隔离仓。
- **计划任务快路径**：直接解析 `%SystemRoot%\System32\Tasks` 的 XML（无 PowerShell 启动开销）；目录不可读时自动回退 PowerShell 查询。
- **分发层**：`install.cmd`/`uninstall.cmd`、`installer.iss`、`tools\build_portable.ps1`（免安装版）、`tools\sign.ps1`、`cs selfcheck --verbose` 能力矩阵、`cs feedback` 诊断包、全局异常落盘 `last_error.txt`。

## v1.2.0 优化说明

- **新增 `clean`**：只处理"目标文件已不存在"的死启动项与损坏卸载项；每项先导出注册表到隔离仓再删除，`cs vault restore <txn>` 可整事务回滚；受保护键一律跳过。
- **新增 `restore-point`**：破坏性操作（卸载 / 删驱动 / clean）执行前自动尝试创建系统还原点；非管理员或系统还原被禁用时给出提示而不阻断。
- **性能**：`orphans`/`doctor` 的服务、计划任务、Shell 扩展三路采集并行（计划任务的 PowerShell 查询约 4s 是主要瓶颈，已与其他采集重叠）。

## v1.1.0 优化说明

本版在 1.0.0 基础上做了一轮"清洗与加固"，不新增高风险功能：

- **安全**：卸载器宿主准入门禁（拒绝 cmd/powershell/wscript/mshta 等作为卸载器）；系统工具按 `%SystemRoot%\System32` 绝对路径调用防 PATH 劫持；PathGuard 对悬空重解析点与 `OSError` 改为"失败即拒绝"；保护路径补齐盘根关键文件（pagefile/hiberfil/bootmgr 等）；WebUI 增加 Host 校验、CSP 与扫描路径限制。
- **性能**：`doctor` 把驱动枚举与磁盘扫描放到后台线程，与注册表/孤儿扫描并行（本机 `--no-disk` 由 5–9 秒降到约 4 秒）；DiskLens 与 DriverStore 体积统计改为单遍 `scandir`；Shell 扩展扫描少开一次注册表句柄。
- **兼容性**：pnputil 中英文本地化标签 + 未知语言按固定字段顺序回退解析；`oem1.inf`/`oem10.inf` 精确/前缀匹配避免误配；PowerShell 输出按 `utf-8-sig` 解码去 BOM；HKCU WOW6432Node 卸载项纳入盘点；`cs.cmd` 自动回退 `py -3` 并强制 UTF-8。
- **可靠性**：Vault 清单原子写；隔离优先同卷 `rename`，跨卷失败时清理半成品并保留源；`reg import` 按 32/64 位视图执行；`doctor` 各采集段独立兜底，单项失败不丢整份报告。
- **易用性**：新增 `cs selfcheck`、`--debug` 堆栈、`apps/doctor --no-appx`、`drivers --limit`、磁盘扫描进度输出；WebUI 体检会生成报告并显示路径。

---

## 测试

```powershell
python -m unittest discover -s tests -v
```

当前 48 项测试通过，覆盖：

- Policy 保护路径/注册表；PathGuard 遍历、越界、junction 重解析点拒绝；
- 规则包校验（通配符、保护路径、过宽注册表、重复 id）与匹配；
- DiskLens 体积汇总、重复文件、junction 跳过、HTML 生成；
- Vault 文件/目录隔离与恢复、冲突不覆盖、注册表删除与恢复、purge 需 `--yes`；
- 卸载计划（MSI msiexec /x、缺失卸载器、保护软件、L1 无规则拒绝）；
- L1 端到端（mock 官方卸载器）：文件 + HKCU 注册表清理，再整事务回滚；
- Trace 快照差分与规则草稿生成；HTML 报告 XSS 转义；审计哈希链与篡改检测；
- 能力探测与环境降级（PowerShell / 任务目录 / 长路径 / 代码页）。

---

## 已知边界（诚实清单）

- **不是原生程序**：当前用 Python 标准库 + psutil + Tkinter 实现，免安装版为 embed 包而非 Nuitka/PyInstaller 单文件，也没有代码签名/AV 报备。若对外分发，建议按总纲 v1.1 的 ADR 评估 C#/.NET 或原生模块，并完成签名。
- **无 MFT 直读**：DiskLens 是 `os.scandir` 安全遍历（跳过重解析点），百万文件全盘扫描性能取决于磁盘；MFT 加速留作原生后端。
- **无 Afterburn 开机任务**：`afterburn` 目前只是本地 `job.json` 队列和状态/清空命令，没有注册 SYSTEM 启动任务或 `MoveFileEx` 重启清理执行器。
- **无句柄枚举/关闭、不杀进程、不借 TI 令牌**：这些高风险动作按 v1.1 评审被移出当前范围。
- **无 USN/ETW 实时追踪**：`trace` 是目录前后快照差分，可能受安装期间系统其他活动污染（需人工审阅生成的规则草稿）。
- **驱动删除未在真实设备上验证**：`drivers --remove --apply` 只做了干跑与权限检查；真实删驱动前请先备份/创建还原点并逐项确认。
- **回滚子集**：见上文 Vault 节；跨卷移动、ADS/ACL/EA/稀疏/硬链接、32 位注册表视图和服务恢复动作未完整覆盖。
- **Appx / 计划任务依赖 PowerShell**：在 Windows PowerShell 5.1 下已按 UTF-8 JSON 验证读取路径；如企业策略禁用 PowerShell，相应项会降级为空/报错。
- **无评分标定集**：不做总分，因此不提供"分数变化"；后续若引入风险排序，需要公开标定集与故障注入结果。

---

## 普适性边界（诚实清单）

**设计上已普适**：安全模型（红线 / 重解析点 / 先导出后删 / 事务回滚 / 审计链）、数据来源（注册表、DriverStore、任务 XML、服务键）、零依赖运行。

**按环境自动降级**（`cs selfcheck --verbose` 可看当前机器的能力）：

| 缺失能力 | 影响 | 行为 |
|---|---|---|
| 非管理员 | HKLM 项无法删除 | 只读扫描正常；破坏性命令提示在管理员终端重试 |
| PowerShell 被禁用 | Appx 枚举、还原点、部分任务 | 任务改读 XML、服务读注册表；Appx/还原点跳过并说明 |
| 系统还原关闭 | 无法建还原点 | 提示后继续，不阻断 |
| 任务目录不可读 | XML 快路径失效 | 回退 PowerShell 查询 |
| 长路径未开启 | 深层路径访问失败 | 自动加 `\\?\` 前缀 |
| 非 zh/en 系统 | pnputil 标签不匹配 | 按固定字段顺序解析 |
| 无 psutil | 运行时长等少量指标缺失 | 其余体检正常 |

**尚未普适、需要发布流程才能解决**（见 `docs/发布清单.md`）：代码签名与 AV 报备（否则 SmartScreen/Defender 拦截）、Inno 安装器、Win10 与多语言虚拟机矩阵、崩溃自动上报（当前为手动 `cs feedback`）、CLI 仅有中文输出。

**明确不支持**：Windows 7/8.x、32 位系统、ARM64（嵌入包为 x64）、禁用一切脚本的企业锁定环境。

---

## 许可证 / License

[MIT](LICENSE) © 2026 Zhao Changfeng (赵昶沣)。可自由使用、修改、分发与商用；本软件按"原样"提供，不承担因误操作造成的损失。

## 免责声明

本工具会读取注册表、服务、计划任务与磁盘目录，并在用户显式确认后移动/删除文件与注册表键。请先在测试环境或虚拟机验证；执行破坏性操作前确保已有系统还原点/备份。因误操作或环境差异造成的损失由使用者自行承担。
