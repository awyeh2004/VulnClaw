# 多人协作看板（coordinator）

一场比赛里，同一队几个人各跑一个 VulnClaw 时会反复踩三个坑：

1. **撞题** —— 两个人各自在解同一道题，六百万 token 花了两遍（2026-11-22 实测：两个队列进程
   在同一批题上并行跑，其中一道题被起了两条 run，互相抢 LLM 预算）。
2. **死路重走** —— A 证明了"这条路不通"，B 第二天从头再证一遍。
3. **重复交旗** —— 同一个 flag 被两个人先后提交，平台限流 6–9 秒一次，还可能被判重复。

本模块把这三件事放到一块跨机看板上。它不是"锁"，而是**认领 + 交接**：
认领防止撞车，交接把死路传下去。

---

## 一、它解决什么

| 问题 | 机制 |
|---|---|
| 谁在做哪道题 | 租约（lease）：`owner` + `angle` + 心跳，默认 TTL 300s |
| 上一轮排除了什么 | `ruled_out`：**从黑板里已 MISS 的 angle 自动提取**，run 结束时发布 |
| 这个 flag 交过没有 | `sha256(flag)` 去重，**不存明文** |

设计上的三个取舍，改代码前先读：

- **软认领**：同一道题允许并行，只在**角度**相似时拒绝。硬独占一定会被私下绕过，那样碰撞反而看不见。
- **过期 ≠ 空闲**：租约失效后题变成 `abandoned`，接手的人会拿到上一轮的死路清单。
- **失败方向不对称**：**认领**失败拦住开工（防撞车），**收尾**失败落盘补投（死路不能丢）。
  这个不对称是刻意的，别"统一"掉。

---

## 二、部署（一次性的，5 分钟）

### 2.1 起看板

看板必须跑在一台**不会合盖休眠**的机器上（VPS）。放队友笔记本上，他一睡全场失联。

```bash
export VULNCLAW_COORDINATOR_TOKEN="$(python -c 'import secrets;print(secrets.token_urlsafe(24))')"
vulnclaw coordinator serve --port 9500
# 默认只绑 127.0.0.1；跨机由隧道暴露，见 2.2
```

数据库默认在 `~/.vulnclaw/coordinator.db`（`VULNCLAW_CONFIG_DIR` 改了会跟着挪）。
想放别处用 `--db /path/to/coord.db`。

> **Windows 坑**：端口不能落在系统保留段，否则报 `WinError 10013`。
> `netsh int ipv4 show excludedportrange protocol=tcp` 看区间（本机常见 `8726-9025`）。
> 避开即可，9500 是安全的。

> **没有 token 就不服务**：token 为空时 `/board` 一律返 503。空串不等于"开放看板"，
> 这是有意的 fail-closed——看板里有全队的死路和 flag 哈希。

### 2.2 跨机接入（frp 或 SSH 隧道，二选一）

**SSH 隧道（最省事，推荐）**：每个队员在自己机器上执行，把远端的 9500 拉到本地 9500：

```bash
ssh -N -L 9500:127.0.0.1:9500 user@your-vps
# 之后所有人统一用 http://127.0.0.1:9500
```

**frp**：只有"看板必须跑在某人自己的机器上"时才需要——此时那台机器跑 `frpc`，
把本地 9500 反代到 VPS 的 9500。VPS 侧 `frps.ini`：

```ini
[common]
bind_port = 7000
token = <frp-token>
```

看板所在机器 `frpc.ini`：

```ini
[common]
server_addr = your-vps
server_port = 7000
token = <frp-token>

[coordinator]
type = tcp
local_ip = 127.0.0.1
local_port = 9500
remote_port = 9500
```

**更推荐的做法**：看板直接跑在 VPS 上，队员连 `VPS:9500` 或走 SSH 隧道，
全队一台 frpc 都不需要。frp 在这里的唯一价值是"看板不在 VPS 上"时把它搬过去。

> 别把 9500 直接开到公网。它不是 HTTP 服务那么简单——拿着 token 就能读到全队进度。

### 2.3 队员配置（每人三个环境变量）

```bash
export VULNCLAW_COORDINATOR_URL=http://127.0.0.1:9500
export VULNCLAW_COORDINATOR_TOKEN=<同一个 token>
export VULNCLAW_COORDINATOR_OWNER=alice@laptop     # 不设则自动 user@host
```

Windows 永久生效用 `setx`（只对新开的终端生效）：

```powershell
setx VULNCLAW_COORDINATOR_URL "http://127.0.0.1:9500"
setx VULNCLAW_COORDINATOR_TOKEN "<token>"
setx VULNCLAW_COORDINATOR_OWNER "alice@laptop"
```

**不设 `VULNCLAW_COORDINATOR_URL` 就完全不启用**：不连接、不认领、5 个 agent 工具也不进 prompt。
单机跑题没有任何额外成本。

---

## 三、开赛前的 10 分钟

### 3.1 登记题目

一个人把当天所有题登记一遍（重复登记不会重置已有状态）：

```bash
vulnclaw coordinator add ctfd:281 --name Frame --points 993 --category Forensik
vulnclaw coordinator add ctfd:302 --name ByteDB --points 559 --category Exploatering
```

如果题目来自平台，建议 key 用平台 ref（`ctfd:<id>` / `ctf2:<...>`），
**不要用本地目录路径**——见第五节"已知限制"。

### 3.2 分工：不用人工排

```bash
vulnclaw coordinator board      # 谁在做什么、哪道题可以接手
vulnclaw coordinator status     # 统计
```

看板顺序即建议：

```
abandoned（有人退出，死路可继承）
  → near_miss（差一步）
    → 未碰过
      → parked（等人决策）
        → 进行中
          → 已解
```

人只需要在每个队员开工时说一句"自己 `coordinator_next` 挑"——agent 也能自己调这个工具。

---

## 四、比赛中的循环（每个人重复）

```
coordinator_next            ← 挑活（agent 也能自己调）
      ↓
 coordinator_claim(key, angle)   ← 认领；被拒就换题
      ↓
    干活（solve 会自动心跳续约）
      ↓
coordinator_release(key, state, ruled_out=[...])   ← 交棒，写死路
      ↓
coordinator_check_flag(flag, key)  ← 交平台前查重
```

### 4.1 角度怎么写

角度决定了"算不算撞车"。写**方法**，不要写题名：

| 好 | 差 | 原因 |
|---|---|---|
| `rdc chunk stream parse` | `解 Frame` | 后者和任何人都撞，但没说方法 |
| `vision ocr on thumbnail` | `图片` | 太宽，和 OCR 路线都撞 |
| `largebin attack + house of husk` | `堆` | 前者能与"tcache poisoning"区分开 |

判同算法：小写化 → 去停用词/标点 → 去复数 → Jaccard 相似度 ≥ 0.68 判为同一角度。
所以 `rdc chunk parse` 与 `parse chunks in rdc` 会撞，`rdc chunk parse` 与 `vision ocr on thumbnail` 不会。

**空角度永不冲突**——这是为了让"我没想好"不阻塞别人；自动 run 声明的是 `auto-solve`（真实角度），
所以两个自动 run 抢同一道题会被拦，这正是要防的浪费。

### 4.2 `solve` 自动做什么

配置了看板后，`vulnclaw solve` 会：

| 时机 | 动作 |
|---|---|
| 拿到本地锁之后 | `claim(origin, angle="auto-solve")`；被拒则**不进循环**，`stop_reason=coordinator_conflict` |
| 运行中 | 后台心跳续约（TTL 300s，约每 100s 一次） |
| 结束（含 Ctrl+C） | 发布一轮：`ruled_out` = 黑板上已 MISS 的 angle，`next_hint` = 还没试的 angle |

状态映射：

| run 结束方式 | 看板状态 |
|---|---|
| 完成 | `solved` |
| token_budget / stall_* / runaway / finalize_error | `abandoned`（可继承） |
| waiting_user 及其他 | `parked`（等人决策） |

要声明自己的角度（而不是 `auto-solve`）：

```bash
VULNCLAW_COORDINATOR_ANGLE="vision ocr on thumbnail" vulnclaw solve ./Frame ...
```

### 4.3 交棒时写什么

`ruled_out` 是**整块看板里最值钱的字段**。写"证明了什么不成立"，不要写"试过什么"：

```bash
vulnclaw coordinator release ctfd:281 --state abandoned --verdict stalled \
  --blocked "RenderDoc replay impossible on this GPU" \
  --ruled-out "VK_KHR_deferred_host_operations missing on Intel iGPU" \
  --ruled-out "renderdoccmd convert omits buffer data by design" \
  --hint "parse the rdc chunk stream directly"
```

下一轮接手的人会直接看到这三行，不会重走（这正是 2026-11-22 crate-CTF 上
把一道题从 120 次工具调用压到 13 步的那个机制）。

### 4.4 flag 查重

```bash
vulnclaw coordinator flag "cratectf{...}" --key ctfd:281
```

- 新旗 → `已登记 sha256=...`，可以交平台
- 重复 → `重复：alice@laptop 已交过这条（accepted=None），别再花一次平台提交`

平台判过之后补一次 `--accepted`（或 `--no-accepted`）就能把结论记上；不补也不影响去重，
只是重复提示里显示 `accepted=None` 而不是 `True`。

只上传 `sha256`，明文不落库（测试里直接断言 db 文件搜不到明文）。

**新旧版本兼容**：`/health` 返回 `{"ok": true, "version": N}`。客户端首次写
findings 时按 `version` 协商：v2+ 只发 `flag_sha256`；v1 直接发旧的 `flag` 字段；
版本未知（例如代理隐藏 `/health`）先发摘要，被 422 拒绝时再用明文重试一次并记住
该服务端。旧格式 spool 里残留的明文 `flag` 会在补投前先从磁盘擦除，只在内存中
用于本次重试。

---

## 五、降级与故障

| 现象 | 含义 | 处置 |
|---|---|---|
| `coordinator unreachable, refusing to start` | 看板连不上，按默认策略拒绝开工 | 起隧道/看板；或临时 `VULNCLAW_COORDINATOR_REQUIRE=0` 只跑本地 |
| `coordinator_conflict (angle_conflict with alice@pc1)` | 队友同角度占着 | 换题，或声明真正不同的角度 |
| release 返回 `spooled` | 看板当时不可达，轮次已落盘 | 不用管，下次任何成功调用会自动补投 |
| `released ... note=lease had expired` | 跑得比租约久（心跳丢了） | 死路照样记录了，无需重跑 |
| 401 `bad or missing bearer token` | token 不一致 | 全队核对同一个 token |
| 端口 `WinError 10013` | 落在系统保留段 | 换端口（见 2.1） |

**离线补投**：`release`/`check_flag` 在看板不可达时写到
`~/.vulnclaw/coordinator_spool/*.json`，之后任何一次成功调用都会重放。
断网不该让死路丢失，这是它存在的唯一理由。

**断网时的方向**：已经拿到租约的 run 照常跑完（fail-open），
想**新认领**的 run 被拒（fail-closed）。写反了比赛里会集体停摆。

---

## 六、已知限制（别当成 bug）

1. **key 必须全队一致。** 一个人用 `E:\work\Frame`、另一个用 `ctfd:281`，
   看板认为这是两道题，检测不到冲突。统一用平台 ref，或都设
   `VULNCLAW_COORDINATOR_KEY`。
2. **`coordinator_next` 不排除当前 run 自己的题。** 工具层拿不到 origin，只靠
   `already claimed by you` 文案区分。
3. **没有网页界面。** 全员都是 VulnClaw，MCP/CLI 够用；要给人看就 `coordinator board`。
4. **不做 flag 校验。** 它只查"这条交过没有"，对不对是平台说了算。
5. **租约靠心跳，不靠进程存活。** 机器断电后租约最多滞留一个 TTL（5 分钟）才变 `abandoned`。

---

## 七、什么时候不该用

- **单人比赛/练习**：不设 `VULNCLAW_COORDINATOR_URL` 就完全不影响。
- **需要严格独占的题**（例如靶机只有一个连接）：用本地 `solve_locks` 就够，
  看板是跨机的补充，不替代本地锁——两层都在。
