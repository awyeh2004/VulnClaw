---
name: ctf-pwn
description: CTF 二进制利用知识库 — 判题型与保护面（PIE/NX/Canary/RELRO）→ 栈溢出与 ROP、格式化字符串、堆利用（tcache/fastbin/unsorted）、libc 版本定位、seccomp 下的 ORW、静态链接的 syscall 链；强调先本地复现再打远程
routing:
  target_types: [ctf]
  task_types: [ctf]
shared_references:
  - operational-mechanisms.md
  - ctf-mechanisms.md
---

# CTF Pwn 二进制利用知识库

针对 CTF Pwn 题的实战知识库，给的是**判据与顺序**，不是 payload 大全——具体 payload 先用
`lookup_playbook` 查本库沉淀的同类配方（栈/ROP 有 60+ 篇）。

## 先判四件事，再写一个字节的 payload

1. **保护面**：`checksec` — PIE / NX / Canary / RELRO / FORTIFY。这四项直接决定哪条路可行：
   - 无 PIE → 可以直接用程序内地址（`.bss`、GOT、`pop rdi` gadget）；
   - 有 PIE 无泄漏 → 只能打部分覆写（只改低 2 字节）或先拿泄漏；
   - 有 Canary 无泄漏 → 先找格式化字符串 / 越界读 / `__stack_chk_fail` 绕过路径，别硬堆溢出；
   - 部分/全 RELRO → 决定能不能写 GOT。
2. **架构与链接方式**：`file` — amd64/i386/arm/mips，静态还是动态。静态链接没有 libc 可用，
   走纯 syscall ROP（`execve` / `open-read-write`）；动态的要定 libc 版本。
3. **libc 版本**：有泄漏（`puts`/`printf` 打 GOT）→ 用 `libc_lookup` 工具或 libc-database 按低 12 位匹配；
   题目给了 libc 文件就直接用。**不要凭感觉套 Ubuntu 版本号**，差一个 build 就偏移全错。
4. **输入面**：`scanf`/`read`/`gets` 的长度和缓冲区位置，`strlen`/`strcpy` 的截断行为。
   `read(0, buf, N)` 里 N 与 `buf` 大小的差就是溢出长度。

## 分型处置

| 观察到的形状 | 走法 |
|---|---|
| 无 Canary 的栈上 `read`/`gets` | `cyclic` 定偏移 → ret2win / ret2libc / ret2csu（无 `pop rdi` 时） |
| `printf(user_input)` | 格式化字符串：先 `%p` 定位自己的栈偏移，再 `%n` 写 GOT 或返回地址 |
| 有 Canary 的栈溢出 | 先找泄漏（越界读 / 未初始化 / 格式化字符串），拿到 canary 再溢出 |
| 有 `malloc/free` 且体积可控 | 堆：tcache poisoning（2.29+ 要 heap leak，safe-linking 会异或）、fastbin dup、unsorted bin 泄漏 libc |
| 开了 seccomp | 不能 `execve`，改 ORW：`open("/flag")` → `read` → `write(1,…)` |
| 静态链接 | 自己拼 syscall gadget，别找 libc |
| 一次只能改一两个字节 | 部分覆写返回地址低字节（ASLR 页对齐 → 12 位不变）；必要时爆破 |

## 有堆写、但"找不到劫持点"时：间接调用面菜单

glibc ≥ 2.34 移除了 `__free_hook`/`__malloc_hook`，于是"能写 libc 全局指针"这一步经常被判成
无用。**宣判"没有代码调用"之前，逐项过这张表**——它们都是"数据被当函数指针用"的位置：

| 面 | 怎么用 | 前置条件 |
|---|---|---|
| `__printf_function_table` + `__printf_arginfo_table`（**House of Husk**） | large bin attack 把两个全局指针改写成堆地址 → 堆上伪造 `table[spec]`/`arginfo[spec]` = win → 程序下一次 `printf` 用该 specifier 即调 win | 有堆写原语 + 程序里有 `printf`（`%p`/`%d` 都行） |
| `atexit` / `__exit_funcs` | 改函数表指针 → 退出时调用 | 通常要 PTR_MANGLE（有泄漏就行） |
| C++ vtable | 改对象 vptr → 虚调用 | C++ 目标 |
| locale / `strftime` specifiers | 同 printf 思路 | 有格式化时间输出 |
| TLS `dtor_list` / `__call_tls_dtors` | 线程退出时调用 | 能写 TLS |

配套纪律：
- **能写 libc 的全局指针 = 能执行**。别因为"堆指针没被直接调用"就放弃。
- large bin attack 在现代 glibc 仍可用（2.39 实测），只需 `bk_nextsize` 链上的检查通过。
- **先数 malloc 次数上限**（例如 create 上限 6 = 6 次分配）：把 n 次 sort（delete+create 成对）
  的预算算清楚再动手，否则原语到位也塞不进限额。
- `%p` 泄漏与"触发 printf"往往在同一处（菜单里的打印选项），先确认它走的是哪个 printf。

## 纪律：本地先跑通，再打远程

远程服务通常是单连接 + 短 alarm，盲试会烧掉机会。用 `pwn_local_replay` 对本地二进制反复调，
跑通再发远程；打完 `pwn_local_stop` 释放容器（`solver` 里有 pwn-local-first 提醒，是刻意的）。

调试要点：向程序要回显（`print` 泄漏值、`/proc/self/maps`、`elf.symbols`），不要靠猜偏移；
`pwntools` 的 `cyclic`/`cyclic_find` 求偏移比手数可靠。

## 与其它 skill 的边界

- `ctf-reverse`/`client-reverse` → 目标是"看懂算法并逆出输入"，不涉及内存破坏；
- 本 skill → 目标是"控制执行流"，需要二进制、保护面、libc 三个坐标。

## 参考

- `references/pwn-triage-and-offsets.md` — 判定流程、偏移求解、常见坑（含 pwntools 片段）
- 本库 playbook：`lookup_playbook` 搜「栈溢出 ROP canary libc」「格式化字符串」「tcache」等
