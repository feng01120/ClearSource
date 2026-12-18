# 清源 ClearSource 项目总纲 v1.1

> 修订说明：本版根据对 v1.0 的 15 条评审意见重写。v1.0 的模块清单与流水线保留，但**风险排序、范围、安全模型、回滚承诺、验收口径**以本版为准。
> 文中用「已实现 / 部分实现 / 设计待建」标注真实状态，不把规划写成既有能力。代码已演进到 `1.4.0`（见 [CHANGELOG](../CHANGELOG.md)），§3/§13/§14 中的“27 项单测”为 1.0.0 时点数据，当前为 48 项（含安全/兼容/清理回滚/能力探测测试）。

---

## 0. 一句话定位

**清源 ClearSource 是一个以「证据链 + 可回滚」为信任轴的 Windows 深度体检与顽固软件清理工作台。**

三条不妥协的原则：

1. **没有标定，就不给分数**：不输出 100 分制、S/A/B/C/D 等级或"开机速度提升百分比"；只输出严重度计数（严重 / 中等 / 提示）与逐条可核对的证据。
2. **不能验证回滚，就不承诺删除**：删除/清理先进入 Vault 隔离仓，回滚只承诺可验证子集；默认干跑，显式 `--apply --yes` 才执行。
3. **Policy 红线高于规则包**：系统关键路径、注册表根、关键服务不可被内置/用户规则覆盖；不杀进程、不跨进程关句柄、不借 TrustedInstaller 令牌、不碰 WinSxS 与 Windows 核心。

**明确非目标**：不做"一键加速"、不做开机时间百分比、不做全自动无人值守清系统、不做驱动批量删除的"暴力模式"、不做通过关闭句柄或杀进程强行解锁文件（这些动作留给用户手动处理或后续独立原生工具）。

---

## 1. 命名与品牌

- 中文名：**清源**；英文名：**ClearSource**；全称：**清源 ClearSource**。
- CLI 命令名 `cs` 与"清源"商标、域名、软著名称尚未完成正式检索与注册；对外发布前列为法务检查项（未完成，如实标注）。

---

## 2. 对 v1.0 的 15 条批评与 v1.1 决策

| # | v1.0 的问题 | v1.1 决策 | 当前状态 |
|---|---|---|---|
| 1 | 工期与范围严重失配，P0–P9 覆盖十个引擎 + MFT + GUI + 打包 + 红队 | 先交付一条完整纵切闭环（盘点→清单式体检→卸载 L0/L1→残留→Vault→回滚→故障注入）；DiskLens/DriverScope 作为共享引擎/独立小工具，不阻塞主线；Afterburn、MFT、驱动删除、原生模块移出 P0 | 纵切闭环与两个小工具已可运行；Afterburn 仅为本地队列占位 |
| 2 | "不做恐吓式打分"却给 100 分与 S/A/B/C/D；竞品漏掉微软电脑管家、winget、HiBit、Geek、Total Uninstall、火绒 | 删除总分与等级；主线改为证据链 + 可回滚；竞品表补全；winget 作为 L0 可选附加通道列入 P1 | 已删除总分/等级；竞品表见 §4；winget 通道待建 |
| 3 | Python 选型基于"本机已有"；Afterburn SYSTEM、句柄关闭、MFT 放 Python + Nuitka onefile 与可审计低误报冲突 | 重开 ADR：当前可运行版保留 Python（标准库 + psutil + Tkinter/webui），不打包 onefile、不注册 SYSTEM 启动任务；对外分发前评估 C#/.NET 或原生模块；明确"原生边界"预算 | Python 版已完成（1.4.0 含免安装 embed 包）；C#/原生重写与签名待做 |
| 4 | TrustedInstaller 令牌与红线冲突且大概率用不上 | 从 L2 删除；文档明确"不提供 TI 借用" | 已落实（无 TI 代码） |
| 5 | 句柄枚举/关闭粗略且与"不杀进程"矛盾 | 跨进程关句柄与杀进程退出当前范围；后续如做必须单独二次确认、重新打开验证路径、处理管道挂起 | 已落实（无句柄关闭、无杀进程代码） |
| 6 | 通用引擎漏"防复活"（failure actions / 看门狗） | 设计固定顺序：先 `ChangeServiceConfig(START=DISABLED)` 并清空恢复动作 → 停服务 → 观察是否重生；重装/守护进程识别列为 L2 设计 | 设计待建（当前仅删除映像缺失的死服务，不涉及停止/禁用） |
| 7 | 威胁模型漏不可信输入 + TOCTOU / 重解析点、UninstallString、HTML XSS、YAML `safe_load`、社区规则签名 | 路径统一走 `pathguard`（拒绝 `..`、NUL、已有组件中的重解析点、越界，Policy 复核）；`UninstallString` 不经过 shell；报告全字段 `html.escape`；规则格式用 JSON 子集（无 YAML 反序列化）；规则校验拒绝通配符/保护路径/过宽键；社区规则仍需评审 | 已实现并纳入单测 |
| 8 | 代码签名与 AV 信誉应是 P0 | 区分"本地自用"与"对外分发"：对外分发前把签名、SmartScreen/AV 报备、误报申诉、无隐藏常驻作为 P0 发布门禁；当前未分发，故未做但不得对外宣称"可分发" | 未做（发布门禁，见 `docs/发布清单.md`） |
| 9 | "一切可回滚 / 任意阶段可回滚"被高估 | 回滚承诺改为可验证子集：文件内容 SHA-256、同卷移动、目录结构、`reg export/import` 键值；明确不保证 ADS/EA/ACL/稀疏/硬链接、跨卷元数据、32 位注册表视图、服务 trigger/failure actions；恢复前做目标冲突预检 | 已实现子集与冲突预检；边界写入 README |
| 10 | 数据模型缺 snapshots/vault 表、schema 版本、证据溯源、审计链、只读权限矛盾、长路径与并发写 | 审计日志改为哈希链（`prev` + `hash` 可校验）；SQLite WAL + `schema_version`；证据字段带来源/时间；只读体检不写 Vault；长路径 `\\?\` 规范化；证据库可写与只读分离设计 | 审计链/SQLite/WAL 已实现；证据溯源元数据仅部分；snapshots 表未建 |
| 11 | 体检评分未校准、域间重复计分 | 删除总分；7 领域只计严重度与发现清单；若未来恢复排序必须公开标定集与校准方法 | 已落实（无总分） |
| 12 | 残留置信度加法可被规则包绕过；自动勾选循环论证 | 自动删除阈值与展示阈值分离；规则单独命中永不自动删除；自动操作须两路独立证据（规则 + 实测/孤儿特征）；删除阈值仅在两路证据同时满足时生效 | 当前版本不提供自动删除，所有删除需显式确认（最保守实现） |
| 13 | 验收偏自证、缺故障注入、"零误报"无定义、MFT 性能说法与 Python 矛盾 | 误伤=0 为一票否决；召回率第二位；不宣称 MFT 性能；故障注入入 P0：冲突恢复、Vault 冲突、审计篡改、重解析点、规则绕过由单测覆盖；断电/写满/重启对账列为 P0 剩余 | 48 项单测通过；断电/写满/重启对账未做 |
| 14 | USN 边界被低估；共享组件（SharedDLLs、InprocServer32 反查）漏覆盖 | USN 只作辅助：单卷、可重置/回绕、不记进程、重命名多记录；改用/补充 ETW Kernel-File 作为后续方案；`trace` 用目录快照避免 USN 边界；共享组件反查列入 P2 | USN 未实现；`trace` 为目录快照差分；SharedDLLs/COM 全量反查未实现（当前只聚合 InprocServer32 缺失 DLL） |
| 15 | 文档硬伤（7/8 域、§ 引用、12/20 问、P0 列 L4、P4 依赖 P5、BCU 链接、本地化 Learn 链接等） | 统一：**7 个体检领域**；P0 不含 L4 离线清理；Vault 属 P0，P4 不依赖 P5；删除未使用的自检问数；参考链接用官方英文/原始仓库；文档版本号与代码版本分离说明 | 本版修正，见 §15 |

---

## 3. 范围、纵切闭环与里程碑

### 3.1 首版纵切闭环（P0）

```
Inventory 盘库
  → Triage 问诊（7 领域，只读）
  → Surgeon 卸载预检（干跑） / L0 官方卸载器 / L1 官方卸载器 + 规则清理
  → Recipe 规则包（JSON 子集校验、用户规则覆盖）
  → Vault 隔离（同卷移动 + reg export）
  → Rollback 回滚（冲突预检，按事务逆序恢复）
  → Reporter 报告（HTML / Markdown / JSON，全字段转义）
  → Audit 哈希链日志
```

配套只读/分析工具：DiskLens（目录遍历 + treemap HTML + 重复文件候选）、DriverScope（pnputil 枚举 + 旧版候选 + 大小）、Trace（目录前后快照差分 + 规则草稿）。1.2–1.4 追加：`clean`（死启动项/损坏卸载项，先导出后删）、`services`（映像缺失的死服务）、`restore-point`、能力探测与自检、诊断包、免安装版。

### 3.2 里程碑重排

| 阶段 | 内容 | 验收门禁 | 状态 |
|---|---|---|---|
| **P0 纵切** | 上述闭环 + 单测 + 示例报告 | 单测通过；误删路径测试 = 0 误伤；保护路径/规则绕过/重解析点均被拒绝；Vault 冲突恢复不覆盖 | 已达成（Python 实现） |
| **P0 剩余** | 断电/写满/重启对账故障注入；磁盘满与 Vault 写入失败降级；并发写锁压力测试 | 故障注入可重复通过；失败不产生半删除状态 | 未做 |
| **P1 发布工程** | winget L0 附加通道；C# 或原生外壳评估；签名/SmartScreen/AV 报备；安装包与卸载器 | 签名可验证；杀软误报申诉流程；不隐藏常驻 | 分发层脚本已备（install/uninstall.cmd、installer.iss、build_portable.ps1、sign.ps1）；签名/报备未做 |
| **P2 追踪与驱动** | ETW Kernel-File / USN 差分；SharedDLLs 与 InprocServer32 全量反查；驱动仓库原生枚举；Afterburn 真实执行器（需签名与管理员） | 驱动删除在虚拟机多轮还原测试；共享 DLL 引用不误删 | 设计待建 |
| **P3 空间分析** | 原生 MFT 后端（与 `scandir` 引擎同接口） | 误差 < 0.5% 的独立对照集；性能有基准报告 | 设计待建 |

**不做**：L4 离线清理（不进 P0；如未来做，必须独立启动介质、独立验收，不在主程序内一键调用）。

---

## 4. 竞品与差异化

| 产品 | 强项 | 清源的差异/取舍 |
|---|---|---|
| Bulk Crap Uninstaller (BCU) | 开源、批量卸载、残留扫描、脚本化 | 清源不拼批量数量；增加 Vault 事务回滚、哈希链审计、路径防护与规则包安全校验 |
| Revo Uninstaller | 卸载前快照、强制卸载、残留清理成熟 | 清源不提供"强制解锁/杀进程"；回滚承诺更窄但可验证 |
| Sysinternals Autoruns | 启动项/服务/计划任务/壳扩展最全 | 清源只做只读摘要与孤儿发现，不自称覆盖 Autoruns 全部类别 |
| WizTree | MFT 直读极快 | 清源当前用 `scandir` 安全遍历，明确不宣称 MFT 性能；原生 MFT 列为 P3 |
| DriverStore Explorer (RAPR) | 驱动仓库管理成熟 | 清源 DriverScope 只做体检/旧版候选与干跑删除；删除需管理员且默认不执行 |
| 微软电脑管家 | 官方免费、中国市场、清理与加速 | 清源不做"加速"；不与官方安全组件冲突，定位为审计与可回滚工作台 |
| winget | Win11 标准卸载/安装通道 | 作为 L0 附加通道列入 P1；当前未接入 |
| HiBit Uninstaller / Geek / Total Uninstall | 轻量残留清理、安装监控 | 清源的 Trace 为目录快照差分（非驱动级监控）；不承诺全覆盖 |
| 火绒 | 启动项管理、文件粉碎 | 清源不做文件粉碎（不可回滚），文件清理必进 Vault |

**差异化主线**：不是"全科体检"的广度，而是**每条结论可查证据、每个删除可回滚、每条规则受 Policy 约束**。

---

## 5. 架构与模块

| 模块 | 职责 | 当前实现 |
|---|---|---|
| `core.policy` | 保护路径/注册表/进程红线；死服务开口判定 | 已实现 |
| `core.pathguard` | 路径规范化、重解析点/遍历/越界校验 | 已实现 |
| `core.audit` | 哈希链审计日志 | 已实现 |
| `core.store` | SQLite WAL、schema 版本 | 已实现（sessions/findings/quarantine/meta） |
| `core.capabilities` | 环境能力探测（管理员/PowerShell/Appx/还原点/长路径/代码页） | 已实现 |
| `engines.inventory` | 注册表三处 Uninstall + Appx 盘点、去重、id | 已实现 |
| `engines.orphan` | 启动项/服务/计划任务/壳扩展/损坏卸载项只读扫描（三路并行；任务 XML 快路径） | 已实现 |
| `engines.triage` | 7 领域体检编排、严重度计数（驱动/磁盘后台并行） | 已实现 |
| `engines.report` | HTML/MD/JSON 体检单，全字段转义 | 已实现 |
| `engines.rules` | JSON 规则校验、用户规则覆盖、匹配 | 已实现 |
| `engines.vault` | 事务、文件/目录隔离、reg export/delete、恢复与冲突检测、purge | 已实现 |
| `engines.uninstall` | 卸载计划、L0 官方卸载器、L1 规则清理、同事务回滚 | 已实现（真实 apply 未在本机做破坏性测试） |
| `engines.cleanup` | 死启动项 / 损坏卸载项 / 死服务：规划 + 先导出后删 | 已实现（本机实跑并回滚验证） |
| `engines.trace` | 目录前后快照差分、规则草稿 | 已实现 |
| `engines.disklens` | 目录遍历、Top 目录/文件/扩展名、重复候选、treemap HTML | 已实现 |
| `engines.driverscope` | pnputil 中英文解析、在用/旧版候选、大小、干跑删除 | 已实现（真实删除未验证） |
| `engines.afterburn` | 待重启清理队列 | 占位（仅 job.json 状态/清空） |
| `cli` / `gui` / `webui` | 命令行、Tkinter 窗口（失败回退本地网页控制台）、本地网页控制台 | 已实现 |

### 流水线（当前真实路径）

```
cs doctor:
  scan_apps() ─┬→ orphan.collect_all() → findings
               ├→ signature.batch (可选) → findings
               ├→ _pending_reboot / _hosts_info / 系统盘余量 → findings
               ├→ driverscope.scan(include_sizes=False) → 摘要 + finding
               └→ disklens.scan (可选) → 摘要
  → 严重度排序 + F-xxx 编号 → SQLite 会话 → report HTML/MD/JSON

cs uninstall:
  build_plan() → 干跑输出
  --apply --yes:
    Vault.create_transaction()
    → 备份卸载注册表键（reg export，不删除）
    → L0 官方卸载器（MSI / Appx / UninstallString 参数列表调用）
    → [--level L1] _apply_generic_l1(): 校验规则→隔离路径→删除注册表键
    → Vault.close(status) → audit
```

---

## 6. 安全模型

### 6.1 资产与对手

- **资产**：用户文件、注册表、服务配置、清源自身生成的证据报告与隔离仓。
- **对手**：
  1. 本机低权限用户：可能在被删路径预置 junction/symlink 或篡改目标目录（TOCTOU/重解析点提权）；
  2. 恶意或损坏的软件元数据：`UninstallString`、`DisplayIcon`、软件名、发布者字段是不可信输入；
  3. 被投毒或写错的规则包：试图通过通配符/保护路径/过宽注册表触发误删；
  4. 浏览器/报告阅读环境：软件名含 HTML/JS 触发报告 XSS；
  5. 本机其他进程并发修改被操作路径。

### 6.2 已落地的控制

- **Policy 优先**：任何破坏性操作前 `assert_safe_path()` 校验保护路径；注册表校验保护根/过宽键/关键服务。规则包不能覆盖 Policy。
- **重解析点与遍历**：`assert_no_reparse_components()` 检查路径每个已存在组件（`FILE_ATTRIBUTE_REPARSE_POINT` / symlink）；拒绝 `..` 组件、NUL；`allowed_roots` 时复核规范路径。
- **不可信命令行**：所有卸载调用使用 `subprocess.run(list, shell=False)`；`extract_command_path` 仅解析路径，不执行 shell 元字符。Appx 包名中的单引号转义后再交 PowerShell。`cmd/powershell/wscript/mshta` 等脚本宿主一律拒绝作为卸载器启动。
- **系统工具绝对路径**：`reg/pnputil/msiexec/powershell` 走 `%SystemRoot%\System32`，防 PATH 劫持。
- **HTML 转义**：报告生成 `html.escape(..., quote=True)` 覆盖所有字符串字段；单测包含 `<script>` 注入用例。
- **规则包校验**：仅 JSON（不做 YAML 反序列化，避免 `yaml.load` 风险）；拒绝通配符、保护路径、过宽注册表键、未知字段、重复 id；用户规则只能按 id 覆盖内置规则，不会放宽 Policy。
- **审计链**：JSONL 每条含 `prev` 与 `hash`（SHA-256），`verify_chain()` 检测字段篡改；单测覆盖。
- **默认干跑 + 显式确认**：卸载与删驱动必须 `--apply --yes`；L1 无规则直接拒绝；受保护软件/机器级软件在非管理员下拒绝。
- **本地 WebUI**：仅监听 127.0.0.1，Host 头校验，CSP/nosniff/DENY，拒绝 UNC/设备路径。
- **不做动作**：不杀进程、不跨进程关句柄、不借 TrustedInstaller 令牌、不删除/修改 WinSxS 与 Windows 核心。

### 6.3 仍存在的风险与后续

- 当前 `assert_safe_path` 与实际移动之间存在经典 TOCTOU 窗口；尚未使用 `FILE_FLAG_OPEN_REPARSE_POINT` 句柄级遍历/重命名原生 API。缓解：单机交互式使用、默认干跑、操作前复核；后续用原生 `PathGuard`（句柄相对打开）替换路径字符串校验。
- 证据库 ACL 仅当前用户可写（`%LOCALAPPDATA%`），未实现"只读模式 + 非管理员只读库"分离；v1.1 设计为只读报告与可写数据目录分离，列为 P1。
- 代码签名与 SmartScreen/AV 尚未处理；对外分发前为发布门禁。

---

## 7. 回滚承诺（可验证子集）

| 对象 | 承诺 | 不承诺 |
|---|---|---|
| 单文件 | 同卷移动到 Vault，记录 SHA-256；恢复后内容一致 | 跨卷元数据（ADS/EA/ACL/稀疏/硬链接/创建时间） |
| 目录 | 同卷移动整棵目录树（不跟随重解析点），记录总大小；恢复后结构一致 | 目录内混合重解析点、跨卷移动的完整属性 |
| 注册表键 | `reg export` 备份后 `reg delete /f`；恢复 `reg import` | 键 ACL、32/64 位视图完整语义、父键被删后的导入修复 |
| 卸载项 | 官方卸载前备份卸载注册表键；恢复后键值回来 | 卸载器自身写坏/留下的所有第三方文件（仅能靠 Vault 事务与规则） |
| 死服务 | 导出服务键后删除；恢复后服务键回来（不保证服务立即可启动） | trigger、delayed autostart、SID 类型、failure actions |
| 恢复冲突 | 目标已存在即拒绝覆盖，返回错误并保留 Vault 副本；处理后同一事务可重试 | 自动合并/覆盖新文件 |

**L4 离线清理**：不属于当前功能；若未来实现，是回滚原则的明确例外（不可回滚），必须独立工具、二次确认、单独文档。

---

## 8. 数据模型与 schema

已建 SQLite（WAL）表：`sessions`、`findings`、`quarantine`、`meta`；`meta` 存 `schema_version`。

已落地字段：会话时间/耗时/系统信息/计数；发现 id、领域、严重度、标题、详情、证据、建议；隔离事务 id、动作、目标、状态；文件项哈希/大小/原始路径/隔离路径/恢复时间；注册表项导出路径/视图/哈希。

设计待补（v1.1 目标，当前未全部建表）：
- `snapshots`（安装前/后快照元数据）；
- 证据来源元数据（采集工具版本、观测时间、快照 id、主机 id），使证据链可事后审计；
- `vault_items` 显式关系表（当前 manifest 以 JSON 保存在 Vault\manifests，SQLite 存摘要索引）；
- 迁移策略：`schema_version` 递增 + 单向迁移脚本。

---

## 9. 证据、严重度与置信度

- **无总分**：体检只输出严重度计数（严重/中等/提示）与领域分布；核心指标是"可执行动作数"与"证据完整度"。
- **严重度定义（当前实现）**：
  - 严重：自动启动且映像缺失的孤儿驱动/服务、系统盘余量 < 10%；
  - 中等：启动项目标缺失、Shell 扩展指向缺失 DLL（聚合）、损坏卸载项、系统盘 < 15%、未签名启动项（视签名状态）；
  - 提示：hosts 自定义、待重启、旧驱动候选、服务路径未加引号等。
- **展示阈值 vs 删除阈值**：当前版本不提供自动删除，所有删除必须用户显式确认；因此任何规则单独命中都不会触发自动勾选/自动删除（最保守满足评审意见 #12）。
- **未来若引入自动清理**：规则 + 实测/孤儿特征两路独立证据同时成立才允许进入"可自动"集合；并需公开标定集报告 precision/recall 与误伤基线。

---

## 10. 防复活与共享组件（设计待建）

### 10.1 服务防复活顺序（尚未实现为代码）

若未来加入服务停止/禁用：
1. `ChangeServiceConfig` 将 `START` 设为 `DISABLED`；
2. 清空 failure actions / 恢复动作；3. 停止服务；
4. 记录重启后状态并检测是否被守护进程/更新器重新注册；
5. 所有步骤进 Vault 事务（导出服务的注册表键），失败可恢复。

### 10.2 共享组件误删

- 当前只识别 Shell 扩展 `InprocServer32` 指向缺失 DLL 的孤儿并聚合展示。
- 计划：读取 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs` 引用计数、全量反查 `InprocServer32` 与 AppInit_DLLs 引用，任何被引用 DLL 不允许进入 L1 清理。

### 10.3 用户故事降级

v1.0 中"自动重装的流氓加速器 → 连根拔"改写为："移除并展示残留/更新器线索，提示用户禁用相关计划任务或安装源；不承诺阻止重装"。

---

## 11. USN / ETW 边界

- USN 日志：可重置/回绕、仅单卷、不记录进程、重命名产生多条记录、安装期间系统其他活动会污染差分。
- 当前 `trace` 采用目录前后快照差分（非 USN），已避免 USN 边界，但仍受"窗口内其他程序同时改动"影响；因此生成的规则只是草稿，必须人工审阅。
- 后续追踪方案：ETW `Microsoft-Windows-Kernel-File` 作为折中；若用 USN 需加"窗口内系统路径白名单过滤"与卷范围提示。

---

## 12. 技术选型 ADR

| ADR | 决策 | 状态与理由 |
|---|---|---|
| ADR-001 实现语言 | 当前采用 Python 3.10+ 标准库 + psutil；不打包 onefile；不注册 SYSTEM 任务 | 已实现。选型理由改写为：为"可运行纵切闭环"与零构建依赖，而不是"本机已有"；原生边界（MFT、ETW、句柄安全、服务控制、Afterburn）明确留给 C#/.NET 或原生模块，对外分发前重开评估 |
| ADR-002 界面 | Tkinter 作为桌面入口；Tcl/Tk 缺失时自动回退本地网页控制台（`http.server` + 自包含 HTML） | 已实现；网页控制台只调用只读接口与干跑预检 |
| ADR-003 规则格式 | JSON 子集（schema=1），不用 YAML | 已实现；避免 YAML 反序列化风险，便于校验与签名 |
| ADR-004 Vault | 同卷移动优先；恢复冲突拒绝覆盖；注册表 `reg export/import` | 已实现；限制写入 README |
| ADR-005 高风险动作 | 不杀进程、不关句柄、不借 TI 令牌；服务防复活留待独立阶段 | 已落实 |
| ADR-006 启动清理 | 当前 `afterburn` 仅为本地队列/状态查看，不注册 SYSTEM 任务 | 防止形成"未签名 + SYSTEM 启动 + 启动时删文件"的恶意画像；真实执行器需在发布工程完成签名后单独设计 |
| ADR-007 分发形态 | 免安装版使用 Python embed 包（目录形式），不用 Nuitka/PyInstaller onefile | 已实现（`tools/build_portable.ps1`）；onefile 自解压特征与"低误报"目标冲突 |

---

## 13. 验收矩阵与故障注入

**一票否决指标**：误伤 = 0（测试中任何保护路径/重解析点/越界/规则绕过导致的文件或注册表被修改即失败）；召回率与性能放第二位。

| 验收项 | 方法 | 当前状态 |
|---|---|---|
| 保护路径不可删 | Policy 单测 + PathGuard 单测 | 通过 |
| 重解析点不可穿越 | junction 测试（无权限则跳过并记录） | 通过 |
| 规则绕过（通配符/保护路径/过宽注册表/重复 id） | 规则校验单测 | 通过 |
| Vault 文件/目录/注册表隔离与恢复 | 单测（真实临时文件 + HKCU 测试键） | 通过 |
| 恢复目标已存在时不覆盖 | 冲突恢复单测 + 同一事务重试 | 通过 |
| L1 端到端（mock 官方卸载器）与整事务回滚 | 文件 + HKCU 键清理 → `vault.restore` 恢复 | 通过 |
| clean 清理死启动项 / 卸载项并回滚 | HKCU 测试键：导出→删值/删键→restore | 通过 |
| 卸载器宿主门禁 / 长路径 / 设备命名空间 | 安全面回归单测 | 通过 |
| 审计日志篡改检测 | 修改首条记录字段 → `verify_chain` 失败 | 通过 |
| HTML XSS | `<script>`/`<iframe>` 字段写入发现 → 输出被转义 | 通过 |
| Trace 差分与规则草稿 | 临时目录新增两个文件 → 生成可加载用户规则 | 通过 |
| DiskLens 汇总/重复/junction | 构造临时树，核对字节数、重复组、跳过重解析点 | 通过 |
| DriverScope 中英文解析 | 中英文 fixture 解析 | 通过 |
| 能力探测 | summary 结构与缓存一致性 | 通过 |
| 全盘 DiskLens 性能 | 百万文件 < 5s 的原生目标已删除；当前不宣称 | 未测 |
| 断电 / Vault 写满 / 回滚中途失败 / 重启后 journal 对账 | 故障注入框架 | 未做（P0 剩余） |
| 真实驱动删除 | 虚拟机 + 多轮还原测试 | 未做 |

当前自动化测试：`python -m unittest discover -s tests -v` → 48 项通过。

---

## 14. 当前实现对照（1.4.0）

本机（Windows 11 家庭版中文 10.0.26300，标准用户 / 管理员）冒烟结果，非通用基准：

- `cs selfcheck --verbose` → 8 项自检通过，能力矩阵正常；
- `cs rules validate` → 内置规则包通过 4 条（7-Zip、Notepad++、VLC、Demo Downloader）；
- `cs apps` → 约 270 个软件条目（注册表 + Appx，约 2 秒）；
- `cs orphans` → 启动项、服务、任务、壳扩展孤儿、损坏卸载项汇总（约 4–5 秒）；
- `cs doctor --no-disk` → 约 4 秒，生成 HTML/MD/JSON；
- `cs drivers` → 约 128 个驱动包，在用/旧版/未使用候选；
- `cs clean --apply` → 清理 3 项死残留（事务可回滚）；`cs services --remove` → 删除 7 个死服务（事务可回滚）；复查体检由 2 严重 / 10 中等降为 0 严重 / 1 中等；
- `cs disk` → 正确汇总体积、跳过重解析点、生成无脚本 treemap HTML；
- `cs trace start/stop --save-rule` → 差分并生成用户规则草稿。

未实现/仅占位：Afterburn 真实执行器、MFT 直读、ETW/USN、驱动真实删除验证、服务防复活、SharedDLLs 反查、原生句柄级 PathGuard、代码签名与 AV 报备、winget 通道、故障注入（断电/写满/重启）、`snapshots` 表与完整证据溯源、独立只读数据库。

---

## 15. 与 v1.0 的文档硬伤修正记录

- 体检领域统一为 **7 个**（启动与驻留、残留与孤儿、安全面、服务与系统、磁盘空间、驱动健康、系统健康），不再出现"八大体检域"。
- P0 范围删除 L4 离线清理；Afterburn 不作为 P0 已交付能力。
- Vault（P0）与验收（P0）同阶段；不存在"P4 验收依赖 P5 Vault"。
- 自检问卷与"20 问/12 问"表述删除，不在验收中引用。
- BCU 参考改为官网 `https://www.bcuninstaller.com/`；Microsoft Learn 链接统一用 `learn.microsoft.com/en-us/...` 或官方原始文档。
- 版本号说明：项目总纲为 **v1.1**，代码为 **1.4.0**；两者分开演进。

---

## 16. 参考（精选）

- Bulk Crap Uninstaller：https://www.bcuninstaller.com/
- Revo Uninstaller 手册：https://www.revouninstaller.com/online-manual/
- Sysinternals Autoruns：https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
- WizTree 官方说明：https://diskanalyzer.com/about
- DriverStore Explorer（RAPR）：https://www ghacks.net/2018/01/31/driverstore-explorer-manage-the-windows-driverstore/
- Microsoft Learn：Restart Manager：https://learn.microsoft.com/en-us/windows/win32/rstmgr/restart-manager-portal
- Microsoft Learn：MoveFileExW：https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw
- Microsoft Learn：Run from Driver Store：https://learn.microsoft.com/en-us/windows-hardware/drivers/develop/run-from-driver-store
- Microsoft Learn：USN 变更日志：https://learn.microsoft.com/en-us/windows/win32/fileio/change-journals
- winget 文档：https://learn.microsoft.com/en-us/windows/package-manager/winget/

---

## 17. 变更记录

| 版本 | 日期 | 内容 |
|---|---|---|
| v1.0 | 2026-12-18 | 初版总纲（15 模块、S0–S9、L0–L4、P0–P9） |
| v1.1 | 2026-12-18 | 按 15 条批评修订：范围纵切化、去总分、安全模型与 PathGuard、可信回滚子集、审计链、规则安全校验、验收与故障注入、文档硬伤修正；补当前实现对照 |
| 代码 1.0.0 → 1.4.0 | 2026-12-18 | 安全/性能/兼容加固（1.1）；clean + restore-point（1.2）；死服务 + 任务 XML 快路径（1.3）；能力探测/自检/诊断包/免安装版/安装脚本（1.4）；测试 27 → 48 项 |
