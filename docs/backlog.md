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

- [ ] **完善 `VULNCLAW_PROFILE` 数据目录自动隔离**：让 `sessions/`、`targets/`、`runs/`、`kb/`、`web_tasks.json` 在 `prod` profile 下可独立分离，降低手动配置 `VULNCLAW_CONFIG_DIR` 依赖。
- [ ] **统一 CTF2 练习/比赛适配路由与身份字段**：按 `ChallengeRef.kind` 区分路由，将已生成的 `attachment_sha256` 接入实例身份与去重键。
- [ ] **解耦 `mcp` SDK `<2.0` 版本锁定**：在 `pyproject.toml` 与传输封装层适配新版 SDK 命名。

---

## 四、解题能力与近期公开漏洞学习管线（待推进）

- [ ] **接入实时组件/版本公告源（OSV + GitHub Advisories）**
  - 扩展 `vulnclaw/intel/cve.py`，支持通过 `api.osv.dev`（按生态包名+版本检索）和 GitHub Security Advisories 获取 NVD 尚未收录的近期漏洞详情。
- [ ] **扩展只读研究白名单与公开模板/补丁正文读取**
  - 扩充 `vulnclaw/config/url_utils.py` 中 `RESEARCH_HOSTS` 覆盖主流安全公告源；
  - 让 `exploit_intel` / 情报工具支持直接读取并摘要化 `nuclei-templates` YAML 结构（请求形状、检测条件）以及参考提交 diff / PoC 说明，替代仅返回仓库名列表。
- [ ] **新增组件与依赖精准指纹识别工具**
  - 在 `vulnclaw/agent/recon_tools.py` 增加 `tech_fingerprint`（识别 HTTP 响应特征、构建清单、版本文件及附件中的依赖锁文件），自动提取 `(组件, 版本)` 并联动漏洞情报检索挂载到 Blackboard。
- [ ] **打通 `solve()` 主循环的经验复用与近期 CVE 知识库同步**
  - 将 `vulnclaw/agent/experience_context.py` 的 `build_experience_context` 接入 `solver.py`（目前仅 `AgentCore` 接入）；
  - 为 `vulnclaw/kb/updater.py` 与 Playbook 库补充可维护的近期高危 CVE 结构化同步脚本，并探索针对已验证闭环 run 经验的分级晋升策略（在脱敏与质量门控前提下减少全部卡在 `pending` 人工审批）。
- [ ] **构建可复现基准题集与多轮采样评估（N ≥ 3）**
  - 围绕 `TECH-DEBT.md` §E 与近年公开复现环境建立基准评测集，结合 `turn_metrics` 量化验证每次优化在成功率、步数与 Token 消耗上的真实提升。
