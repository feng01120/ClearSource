# Changelog

All notable changes to 清源 ClearSource. Dates are local (Asia/Shanghai).

## [1.4.0] - 2026-12-18

### Added
- 免安装版：`tools/build_portable.ps1` 打包嵌入式 Python 运行时，解压即用。
- `install.cmd` / `uninstall.cmd`：生成 `cs` 命令并加入用户 PATH。
- `cs selfcheck --verbose`：环境能力矩阵（管理员 / PowerShell / Appx / 系统还原 / 任务目录 / 长路径 / 代码页）。
- `cs feedback`：本地诊断包（不上传）；全局异常写入 `last_error.txt`，权限类错误给出人话提示。
- `installer.iss`、`tools/sign.ps1`、`docs/发布清单.md`。

### Changed
- 计划任务优先直读 `%SystemRoot%\System32\Tasks` XML，不可读时回退 PowerShell。
- README 新增"普适性边界"与三种安装方式。

## [1.3.0] - 2026-12-18

### Added
- `cs services`：列出/删除映像已不存在的死服务；Policy 对 `HKLM\SYSTEM` 红线仅对"Start≠0、非关键、映像缺失"的单个服务键放行。
- `cs clean --only services`。

## [1.2.0] - 2026-12-18

### Added
- `cs clean`：死启动项 / 损坏卸载项的导出后删除，可整事务回滚。
- `cs restore-point`：破坏性操作前自动尝试创建系统还原点。

### Changed
- orphans / doctor 三路并行采集。

## [1.1.0] - 2026-12-18

### Changed
- 安全加固：卸载器宿主门禁、系统工具绝对路径、悬空重解析点拒绝、盘根关键文件保护、WebUI Host 校验 + CSP。
- 性能：doctor 后台并行驱动与磁盘扫描；DiskLens / DriverStore 单遍 scandir。
- 兼容：pnputil 中英文 + 位置回退解析；PowerShell utf-8-sig；HKCU WOW6432Node；`cs.cmd` 回退 `py -3`。

## [1.0.0] - 2026-12-18

- 首个可运行版本：doctor / apps / orphans / disk / drivers / rules / trace / vault / uninstall / afterburn / audit，CLI + Tkinter + 本地 WebUI。
