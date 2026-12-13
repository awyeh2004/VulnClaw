# VulnClaw 优化待办清单（Backlog）

> 记录当前已识别的工程稳定性、架构拆分以及解题与情报能力演进方向，按优先级推进；完成项勾选归档。

---

## 一、P0：工程稳定性与 CI 门禁收口

- [x] **清理 Ruff 静态检查积压与未定义引用风险**
  - 已修复 `F821` 未定义名（`vulnclaw/agent/blackboard.py`、`vulnclaw/agent/tool_registry.py`）、`F811` 变量遮蔽（`vulnclaw/agent/builtin_tools.py`）、`F402` 导入遮蔽（`vulnclaw/agent/tool_call_manager.py`）以及全仓 `ruff check vulnclaw tests` 其余问题（全仓 0 错误）。
- [x] **修复 `OwnedMcpSession` 在事件循环关闭时的挂起**
  - 已在 `vulnclaw/mcp/session_owner.py` 对停止请求与非 scope 取消收敛任务取消计数，确保外层事件循环销毁时干净退出 teardown；新增回归测试并通过 `tests/mcp/test_session_owner.py`。
- [x] **解除单测对宿主机 `~/.vulnclaw` 配置与可选依赖/平台的隐式依赖**
  - 已修复 `tests/agent/test_tool_schema_quality.py` 宿主机平台凭证依赖、`vulnclaw/kb/store.py` 与 `vulnclaw/agent/remote.py` POSIX 下 Windows 路径兼容、`tests/agent/test_ocr_vision.py` / `tests/agent/test_vision_route_and_ocr_budget.py` / `tests/utils/test_http_client_egress_proxy.py` 可选依赖（`easyocr`/`PIL`/`socksio`），以及 `tests/agent/test_rar_and_stall_accounting.py` / `tests/agent/test_tool_registry.py` 对宿主机外部二进制的隐式假设。

---

## 二、P1：Web 控制面可靠性、前端测试与核心模块拆分

- [x] **修复 `WebApprovalChannel` 跨任务同命令哈希碰撞**
  - 已在 `vulnclaw/agent/exec_gate.py` 与 `vulnclaw/web/approvals.py` 实现按 `run_id` / `(task_id, request_hash)` 作用域隔离 pending/closed 状态，补充并发测试通过 `tests/web/test_web_approvals.py`。
- [x] **优化 `WebTaskManager` 持久化性能与多订阅 SSE 广播**
  - 已在 `vulnclaw/web/task_manager.py` 与 `vulnclaw/web/services/task_service.py` 改用防抖合并 + 后台线程原子落盘（`flush()` 兜底），并将事件流改为每连接独立队列广播，补充回归测试通过 `tests/web/`。
- [x] **补齐前端自动化测试并接入 CI**
  - 已在 `frontend/` 引入 Vitest（`frontend/package.json` `"test": "vitest run"`），覆盖 `approvals.ts`、`validation.ts`、`taskLabels.ts`、`preferences.ts`，并在 `.github/workflows/ci.yml` 增加 `Frontend test` 门禁步骤。
- [x] **增量拆分高膨胀核心模块**
  - 已从 `vulnclaw/agent/solver.py` 抽离门控/防卡死/早停辅助至 `vulnclaw/agent/solve_gates.py`，从 `vulnclaw/mcp/lifecycle.py` 抽离作用域 HTTP 请求/重定向混入至 `vulnclaw/mcp/_fetch_mixin.py`；保留原有模块兼容导出，且 `scripts/verify_execution_boundary.py` 通过。

---

## 三、P2：隔离收口与平台/依赖清理（详见 `TECH-DEBT.md`）

- [x] **完善 `VULNCLAW_PROFILE` 数据目录自动隔离**：已在 `vulnclaw/config/profile.py`、`settings.py`、`traffic/paths.py`、`run_context.py` 与 `scripts/profile_report.py` 实现 `sessions`、`targets`、`runs`、`kb`、`evidence`、`playbooks` 及状态 JSON 文件按 profile 后缀（`-prod`）自动隔离。
- [x] **统一 CTF2 练习/比赛适配路由与身份字段**：已在 `vulnclaw/platforms/ctf2.py` 按 `ChallengeRef.kind`（practice/stage/daily）分流读取并显式拦截非法 practice env/submit 调用；在 `vulnclaw/agent/playbook.py` 接入 `attachment_sha256` 前缀/全量匹配与 `AutoNotes` 去重。
- [x] **解耦 `mcp` SDK `<2.0` 版本锁定**：已在 `vulnclaw/mcp/transport_env.py`、`lifecycle.py`、`_probe_mixin.py` 与 `pyproject.toml` 兼容 `mcp 1.x`（`streamablehttp_client`）和 `mcp>=2.0`（`streamable_http_client + http_client`），放开为 `mcp>=1.0,<3.0`。

---

## 四、解题能力与近期公开漏洞学习管线

- [x] **接入实时组件/版本公告源（OSV + GitHub Advisories）**
  - 已扩展 `vulnclaw/intel/cve.py` 与 `vulnclaw/intel/tools.py`：接入 `api.osv.dev`（按漏洞 ID 或 `package+version+ecosystem`）与 GitHub Security Advisories（`/advisories`），并与 NVD 合并去重、补全受影响区间/修复版本/补丁链接。
- [x] **扩展只读研究白名单与公开模板/补丁正文读取**
  - 已扩充 `vulnclaw/config/url_utils.py` 中 `RESEARCH_HOSTS` 覆盖 OSV、Snyk、Huntr、Vulners、CISA、MITRE ATT&CK、HackTricks、GTFOBins、LOLBAS、PortSwigger 等研究域名（保持 `*.github.io` 不通配）；
  - 已在 `vulnclaw/intel/exploit_intel.py` 与 `vulnclaw/intel/tools.py` 实现 `nuclei-templates` 路径缓存、模板 YAML 请求形状与匹配条件摘要，以及 GitHub commit/PR diff（`.patch`/`.diff`）与 PoC README 正文摘要读取（仅对 `RESEARCH_HOSTS` 发起且不外泄 GitHub token）。
- [x] **新增组件与依赖精准指纹识别工具**
  - 已在 `vulnclaw/agent/recon_tools.py`、`tool_schemas.py`、`builtin_tools.py`、`roles.py`、`tool_call_manager.py`、`tool_effects.py` 与 `constraint_policy.py` 新增并接入 `tech_fingerprint`：支持从 HTTP 响应头/Cookie/HTML/版本清单端点及本地锁文件提取 `(组件, 版本, ecosystem)`，写入 `session_state.recon_data`、联动 OSV/GHSA 检索并挂载观测事实与验证角度至 Blackboard。
- [x] **打通 `solve()` 主循环的经验复用与近期 CVE 知识库同步**
  - 已将 `vulnclaw/agent/experience_context.py` 的 `build_experience_context` 通过 `_solver_experience_context` 接入 `vulnclaw/agent/solver.py` 主循环系统提示词（空 store 不创建磁盘目录）；
  - 已在 `vulnclaw/kb/updater.py` 与 `scripts/sync_recent_cves.py` 新增基于 CISA KEV + OSV/GHSA 的近期 CVE 同步脚本（支持 `--dry-run`、保留已有手写步骤）；在 `vulnclaw/agent/distiller.py` 与 `vulnclaw/orchestrator.py` 新增基于 flag/密钥脱敏与置信度/证据门控的分级自动晋升逻辑。
- [x] **构建可复现基准题集与多轮采样评估（N ≥ 3）**
  - 已新增 `benchmarks/suite.json` 基准题集配置、`vulnclaw/agent/solver.py` `turn_metrics` token 计数透出、`scripts/replay_turn_metrics.py` token 聚合解析与 `scripts/eval_benchmark.py`（强制 `N ≥ 3` 多轮采样统计通过率/步数/token 消耗并支持基线 regression diff 对比）。
