"""shell_command tool: hardened shell argv/spawn + process-tree kill.

The module imports ``subprocess``/``shutil``/``time`` as the real stdlib module
objects, so tests that patch ``builtin_tools.subprocess.run`` / ``builtin_tools.
time.perf_counter`` (an attribute set on the shared module object) still reach
this code. Names that tests patch on the *facade namespace* (``_spawn_captured``,
``_create_windows_kill_job``) are resolved through builtin_tools at call time.
"""

from __future__ import annotations

import asyncio
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from vulnclaw.utils.subprocess_text import hidden_console_creationflags

if TYPE_CHECKING:
    from vulnclaw.agent.agent_context import AgentContext


def _resolve_workdir(raw_workdir: Any) -> Path:
    workdir = Path(str(raw_workdir or os.getcwd())).expanduser()
    return workdir.resolve()


def _scratch_dir_if_configured(agent: AgentContext) -> Path | None:
    """Per-run scratch dir when ``session.solve_work_root`` is set, else None.

    Single source of truth for the scratch path: the tools' default workdir and
    the staging dir for generated scripts must not drift apart.
    """
    try:
        raw = str(getattr(agent.config.session, "solve_work_root", "") or "").strip()
    except Exception:
        return None
    if not raw:
        return None
    run_id = str(getattr(getattr(agent, "runtime", None), "run_id", "") or "").strip()
    safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", run_id)[:120] or "manual"
    try:
        scratch = (Path(raw).expanduser() / safe).resolve()
        scratch.mkdir(parents=True, exist_ok=True)
        return scratch
    except Exception:
        return None


def _default_workdir(agent: AgentContext) -> Path:
    """Process cwd, or the per-run scratch dir when session.solve_work_root is set.

    Solve runs used to drop every payload/probe/response file straight into the
    process cwd — the repo root when launched from the checkout — leaving a
    hundred stray files behind. When solve_work_root is configured, each run
    instead gets its own subdir named by run_id. Any failure falls back to the
    process cwd so a bad path can never take the tools down.
    """
    scratch = _scratch_dir_if_configured(agent)
    return scratch if scratch is not None else Path(os.getcwd()).resolve()


#: Subdirectory of the run scratch dir that holds staged python payloads.
#: Kept separate from the working directory on purpose — see ``_payload_script_dir``.
PAYLOAD_SCRIPT_SUBDIR = ".vulnclaw-scripts"


def _payload_script_dir(agent: AgentContext) -> str | None:
    """Where ``python_execute`` stages the script it is about to run.

    It used to go to the system temp dir (``%TEMP%\\tmpXXXX.py``). Generated
    payloads living there have two problems, both measured on 2026-09-23 while
    solving Weblogic CVE-2017-10271: the files are invisible to the rest of a
    run's artifacts, and an endpoint AV quarantines them mid-run — six
    `HEUR:Backdoor/JSP.WebShell.a` hits deleted the staged script between write
    and execute, and the run then spent several turns diagnosing whether
    ``python_execute`` itself was broken.

    The fix for that first moved staging *into the working directory*, which
    introduced a nastier failure: Python puts the script's own directory at
    ``sys.path[0]``, so any file in the work dir that shares a stdlib module
    name shadows the real one for every subsequent call. Measured 2026-10-31 on
    the oldsvr run: a helper the agent had written as ``dis.py`` made
    ``import pprint`` fail deep inside ``inspect`` with

        AttributeError: module 'dis' has no attribute 'COMPILER_FLAG_NAMES'

    — an error that names neither the work dir nor the offending file, so the run
    spent its remaining turns diagnosing a broken interpreter. Staging now goes
    to ``<scratch>/.vulnclaw-scripts``, a directory the model does not write
    into, so ``sys.path[0]`` holds only generated payloads.

    Returns None — meaning "use the system temp dir" — when no scratch root is
    configured or it cannot be created: staging must never fail a run.
    """
    scratch = _scratch_dir_if_configured(agent)
    if scratch is None:
        return None
    staged = scratch / PAYLOAD_SCRIPT_SUBDIR
    try:
        staged.mkdir(parents=True, exist_ok=True)
    except Exception:
        # A scratch dir we cannot subdivide still beats the system temp dir (the
        # AV problem above), so fall back to the scratch root itself.
        return str(scratch)
    return str(staged)


def _validate_command_url_scope(agent: AgentContext, command: str) -> str | None:
    # enforce_host_path_constraints is facade/policy and stays in builtin_tools,
    # so resolve it there at call time.
    from vulnclaw.agent import builtin_tools as _bt

    for match in re.finditer(r"https?://[^\s'\"<>]+", command):
        parsed = urlparse(match.group(0))
        host = (parsed.hostname or "").lower()
        path = parsed.path.rstrip("/")
        violation = _bt.enforce_host_path_constraints(
            agent,
            host=host,
            path=path,
            target=host,
        )
        if violation:
            return violation

    # Fail-closed additions (audit item C, 2026-10-24). The literal-URL loop
    # above only sees complete static URLs; `curl $URL`, `curl http://$h/x` and
    # `"http://"$(cat host)` executed unchecked. Blocked-host naming applies
    # whenever a denylist exists; the dynamic-target rules only bite when the
    # run actually carries scope, so unconstrained local runs are unchanged.
    blocked_text = _blocked_host_text_reason(agent, command)
    if blocked_text:
        return blocked_text
    if not _shell_constraints_active(agent):
        return None
    if _SHELL_FETCHER_RE.search(command):
        dynamic_reason = _dynamic_fetcher_target_reason(command)
        if dynamic_reason:
            return dynamic_reason
        if not re.findall(r"https?://[^\s'\"<>]+", command, re.IGNORECASE):
            host = _fetcher_target_host(command)
            if host and not _DYNAMIC_HOST_CHARS_RE.search(host):
                # Schemeless literal target (`curl allowed.test/x`): the literal
                # loop above never saw it because there is no scheme to match.
                violation = _bt.enforce_host_path_constraints(
                    agent, host=host, path="", target=host
                )
                if violation:
                    return violation
    return None


#: Commands that fetch over HTTP(S); their target must be scope-checkable.
_SHELL_FETCHER_RE = re.compile(r"(?i)\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)\b")
#: Shell constructs that can build a target at run time ($VAR, ${VAR}, $(...),
#: backticks, cmd's %VAR%). Deliberately narrow: `$1`/`$@` (awk/positional) and
#: percent-encoded URL text (`%2F`) do not match.
_SHELL_DYNAMIC_RE = re.compile(r"\$\{?[A-Za-z_]\w*|\$\(|`|%[A-Za-z_]\w+%")
#: Characters a literal hostname never contains; their presence means the
#: "host" is actually an unresolved expression.
_DYNAMIC_HOST_CHARS_RE = re.compile(r"[$`%(){}]")
#: curl/wget flags that CONSUME the next token; the first bare positional after
#: them (and after non-value flags) is the fetcher's target.
_FETCHER_VALUE_FLAGS = {
    "-o", "--output", "-H", "--header", "-d", "--data", "--data-raw",
    "--data-binary", "--data-urlencode", "-X", "--request", "-A", "--user-agent",
    "-e", "--referer", "-b", "--cookie", "-u", "--user", "-x", "--proxy",
    "--proxy-user", "--connect-timeout", "--max-time", "-m", "--retry", "-w",
    "--write-out", "--url", "-T", "--upload-file", "-F", "--form", "-E",
    "--cert", "--cacert", "--key", "-K", "--config",
}


def _shell_constraints_active(agent: AgentContext) -> bool:
    session = getattr(agent, "session_state", None)
    constraints = getattr(session, "task_constraints", None)
    return constraints is not None and not constraints.is_empty()


def _blocked_host_text_reason(agent: AgentContext, command: str) -> str | None:
    """Refuse a command that NAMES a blocked host anywhere (cheap first pass).

    Mirrors the python_execute side: the URL loop only sees complete literals,
    while the host can reach the network via a variable, ``$(cat f)`` or a
    socket tool. Sources are task constraints plus the hard ``safety.denied_hosts``
    denylist (read directly: a run that never installed scope would otherwise
    carry an invisible denylist). CIDR entries are address rules, not text.
    """
    entries: list[str] = []
    session = getattr(agent, "session_state", None)
    constraints = getattr(session, "task_constraints", None)
    if constraints is not None:
        entries.extend(str(h) for h in (constraints.blocked_hosts or []))
    safety = getattr(getattr(agent, "config", None), "safety", None)
    if safety is not None:
        entries.extend(str(h) for h in (getattr(safety, "denied_hosts", None) or []))
    hosts = [h.strip().lower() for h in entries if h.strip() and "/" not in h]
    if not hosts:
        return None
    lowered = str(command or "").lower()
    for host in hosts:
        if host in lowered:
            return (
                f"[constraint_violation] Command references blocked host '{host}'. "
                "Any request toward it is out of scope for this run."
            )
    return None


def _dynamic_fetcher_target_reason(command: str) -> str | None:
    """Refuse a fetcher whose target host cannot be named statically.

    When at least one clean literal URL fragment exists, the fetcher's named
    target is provably checkable (the literal loop above already checked it) and
    dynamic markers elsewhere -- e.g. ``-H "$AUTH"`` -- are headers, not the
    target, so no refusal fires. curl CAN take several URL operands, so a
    ``$URL`` next to a clean literal still escapes this pass; closing that needs
    egress-level enforcement (audit item C2), not more string scanning.
    """
    fragments = re.findall(r"https?://[^\s'\"<>]+", command, re.IGNORECASE)
    for fragment in fragments:
        host = urlparse(fragment).hostname or ""
        if not host or _DYNAMIC_HOST_CHARS_RE.search(host):
            return (
                f"[constraint_violation] network target '{fragment}' has no literal "
                "host to check against the task's scope. Write the full URL literal "
                "inside the allowed scope, or use the fetch / http_probe_batch tool."
            )
    if fragments:
        return None
    if _SHELL_DYNAMIC_RE.search(command):
        return (
            "[constraint_violation] a curl/wget/Invoke-WebRequest target is built "
            "from a variable or subcommand and cannot be scope-checked. Inline a "
            "literal URL inside the allowed scope, or use fetch / http_probe_batch."
        )
    return None


def _fetcher_target_host(command: str) -> str:
    """Host of the fetcher's first bare positional operand, when it is literal.

    Only called when no scheme'd URL exists in the command: ``curl allowed.test/x``
    has no ``http://`` for the literal loop to match. Token-level parsing is a
    heuristic; anything that does not look like a host returns "" (no check, no
    false block) and the dynamic-marker rule owns the variable case.
    """
    expect_value = False
    for token in command.split():
        if expect_value:
            expect_value = False
            continue
        if token.startswith("-"):
            if token in _FETCHER_VALUE_FLAGS:
                expect_value = True
            continue
        candidate = token.strip("\"'")
        if _SHELL_FETCHER_RE.fullmatch(candidate):
            continue
        host = candidate.split("/", 1)[0]
        if host and ("." in host or host.lower() == "localhost"):
            return host.lower()
        return ""
    return ""


# Prepended to every PowerShell -Command so the pipe and file cmdlets speak
# UTF-8. Windows PowerShell 5.1 reads BOM-less files (Get-Content/Set-Content/
# Out-File) with the ANSI codepage and writes its pipe with the OEM codepage —
# on a zh-CN host both are GBK, so `Get-Content -Raw notes.md` over a UTF-8
# file returns mojibake before our utf-8 decode ever runs (measured live on
# the 2026-10-12 run: the agent burned three recovery calls re-reading the
# file with [System.IO.File]::ReadAllBytes before it got clean text). The
# preamble is framework-fixed text, never derived from the model's command.
_PS_UTF8_PREAMBLE = (
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    "$OutputEncoding=[System.Text.Encoding]::UTF8;"
    "$PSDefaultParameterValues['*:Encoding']='utf8';"
)


def _shell_argv(command: str, shell_name: str) -> list[str]:
    """Build a fully-specified argv for one shell invocation.

    Hardening (C-1): never trust %ComSpec%/PATH lookups for system shells,
    never relax PowerShell execution policy, and disable CMD AutoRun.
    """
    normalized = (shell_name or "").strip().lower()
    if os.name == "nt":
        system_dir = _windows_system_dir()
        if normalized in {"cmd", "cmd.exe"}:
            return [str(system_dir / "cmd.exe"), "/D", "/S", "/C", command]
        if normalized in {"pwsh", "pwsh.exe"}:
            # pwsh is operator-installed: PATH lookup is acceptable here, the
            # binary location is an operator decision, not attacker-controlled.
            return [
                "pwsh.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _PS_UTF8_PREAMBLE + command,
            ]
        powershell = system_dir / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        exe = str(powershell) if powershell.is_file() else "powershell.exe"
        return [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _PS_UTF8_PREAMBLE + command]
    return ["/bin/sh", "-c", command]


def _windows_system_dir() -> Path:
    """Trusted system directory (never %ComSpec% or other env values)."""
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return Path(root) / "System32"


# Environment variables that must never reach a child spawned from
# model-influenced input: they hijack interpreters (BASH_ENV/NODE_OPTIONS/
# PYTHONSTARTUP), steal credentials (SSH_AUTH_SOCK/GIT_ASKPASS) or inject
# code into loaders (LD_*/DYLD_*). Matching is case-insensitive; DYLD_ is
# matched as a prefix because macOS exposes several variants.
_EXEC_ENV_BLOCKED_EXACT = frozenset({
    "BASH_ENV", "ENV", "CDPATH", "PYTHONPATH", "PYTHONSTARTUP",
    "PYTHONHOME", "NODE_OPTIONS", "GIT_ASKPASS", "SSH_AUTH_SOCK",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
})
_EXEC_ENV_BLOCKED_PREFIXES = ("DYLD_",)


# ── stdlib shadowing in the working directory ───────────────────────────────
#
# Python puts a script's own directory at ``sys.path[0]``, so a file in the
# working directory that shares a stdlib module name replaces the real one for
# that process. Measured 2026-10-31 (oldsvr, and 7 subagent sessions): a helper
# the agent had written as ``dis.py`` made every later ``import pprint`` fail
# inside ``inspect`` with
#
#     AttributeError: module 'dis' has no attribute 'COMPILER_FLAG_NAMES'
#
# — a message that names neither the work dir nor the offending file, so runs
# spent their remaining turns diagnosing a supposedly broken interpreter.
#
# ``python_execute`` now stages into a private subdirectory, which removes the
# whole class for that tool. ``shell_command`` cannot do the same — "run this in
# that directory" is its contract — so it warns instead: the model can see what
# is wrong and rename the file, which is a one-turn fix once named.
_SHADOWABLE_STDLIB: frozenset[str] | None = None


def _shadowable_stdlib() -> frozenset[str]:
    """Stdlib module names worth scanning for, cached.

    ``sys.stdlib_module_names`` is 3.10+; older interpreters fall back to a small
    list of the ones that actually get imported by a payload preamble and would
    break loudly.
    """
    global _SHADOWABLE_STDLIB
    if _SHADOWABLE_STDLIB is None:
        names = getattr(sys, "stdlib_module_names", None)
        if names:
            _SHADOWABLE_STDLIB = frozenset(names)
        else:  # pragma: no cover - only on interpreters below 3.10
            _SHADOWABLE_STDLIB = frozenset(
                {
                    "dis", "json", "random", "types", "copy", "string", "struct",
                    "socket", "select", "code", "token", "parser", "platform",
                    "queue", "signal", "stat", "time", "uuid", "warnings",
                }
            )
    return _SHADOWABLE_STDLIB


_IMPORT_STDLIB_RE = re.compile(
    r"(?:^|[\s;|&(])(?:python[\d.]*|py)\s+(?:-\S+\s+)*([\w./\\:-]+\.py)\b",
    re.IGNORECASE,
)


def shadowing_files(workdir: str | Path) -> list[str]:
    """Files in ``workdir`` whose name would shadow a stdlib module.

    Only the directory itself, not a recursive walk: ``sys.path[0]`` is one
    directory deep, so a shadowing file two levels down cannot be imported by
    bare name anyway.
    """
    try:
        root = Path(workdir)
        if not root.is_dir():
            return []
        wanted = _shadowable_stdlib()
        hits: list[str] = []
        for entry in root.iterdir():
            if not entry.name.endswith(".py") or not entry.is_file():
                continue
            if entry.stem in wanted:
                hits.append(entry.name)
        return sorted(hits)
    except OSError:
        return []


def shadowing_warning(command: str, workdir: str | Path) -> str:
    """Warn when ``command`` runs a Python script in a shadowing directory.

    Empty string when there is nothing to say, so callers can append
    unconditionally. Only Python is affected: PHP's ``include_path`` and Node's
    resolution do not consult the script directory the way ``sys.path[0]`` does.
    """
    if not _IMPORT_STDLIB_RE.search(str(command or "")):
        return ""
    hits = shadowing_files(workdir)
    if not hits:
        return ""
    listed = ", ".join(hits[:6])
    return (
        f"[!] The working directory contains {listed} — the same name as "
        f"stdlib module(s). Python puts the script's directory first on "
        f"sys.path, so any `import` of those modules will load these files "
        f"instead and fail inside the standard library with an error that does "
        f"not name them. Rename or move them before running Python here."
    )


def sanitized_exec_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Child-process environment: inherited minus interpreter-hijack vectors."""
    source = os.environ if base is None else base
    env: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if upper in _EXEC_ENV_BLOCKED_EXACT:
            continue
        if any(upper.startswith(prefix) for prefix in _EXEC_ENV_BLOCKED_PREFIXES):
            continue
        env[key] = value
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _spawn_captured(
    argv: list[str],
    *,
    cwd: str,
    env: dict[str, str] | None = None,
    timeout_s: float,
):
    """Run argv capturing output; on timeout kill the whole process tree.

    POSIX starts the child in its own session so ``killpg`` reaches every
    descendant; Windows falls back to ``taskkill /T /F``. Returns
    ``(returncode, stdout, stderr, timed_out)``.
    """
    # _create_windows_kill_job is patched on the facade by tests, so resolve it
    # there at call time (Windows-only patch path).
    from vulnclaw.agent import builtin_tools as _bt

    popen_kwargs: dict[str, Any] = {
        "cwd": cwd,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
    }
    if env is not None:
        popen_kwargs["env"] = env
    new_session = os.name != "nt"
    if new_session:
        popen_kwargs["start_new_session"] = True
    else:
        # A detached solver has no console of its own; without CREATE_NO_WINDOW
        # every python/powershell/cmd child pops up a fresh console window.
        popen_kwargs["creationflags"] = hidden_console_creationflags()

    proc = subprocess.Popen(argv, **popen_kwargs)
    process_group_id = proc.pid if new_session else None
    windows_job = _bt._create_windows_kill_job(proc)
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_tree(
            proc,
            process_group_id=process_group_id,
            windows_job=windows_job,
        )
        cleanup_deadline = time.monotonic() + 1.0
        try:
            out, err = proc.communicate(timeout=1.0)
        except subprocess.TimeoutExpired as exc:
            # A descendant may still hold inherited pipe handles after the
            # process tree has been terminated. Never turn the cleanup drain
            # into another unbounded wait.
            out = exc.output or b""
            err = exc.stderr or b""
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            remaining = max(0.0, cleanup_deadline - time.monotonic())
            if remaining > 0:
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    pass
    except BaseException:
        _kill_process_tree(
            proc,
            process_group_id=process_group_id,
            windows_job=windows_job,
        )
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        _close_windows_job(windows_job)
    return (
        proc.returncode,
        (out or b"").decode("utf-8", errors="replace"),
        (err or b"").decode("utf-8", errors="replace"),
        timed_out,
    )


def _create_windows_kill_job(proc: subprocess.Popen) -> Any | None:
    """Bind *proc* to a kill-on-close Windows Job Object when available."""

    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = 0x00002000  # KILL_ON_JOB_CLOSE
        configured = kernel32.SetInformationJobObject(
            job,
            9,  # JobObjectExtendedLimitInformation
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        assigned = configured and kernel32.AssignProcessToJobObject(
            job, wintypes.HANDLE(int(proc._handle))  # type: ignore[attr-defined]
        )
        if not assigned:
            kernel32.CloseHandle(job)
            return None
        return job
    except Exception:
        return None


def _terminate_windows_job(job: Any) -> bool:
    if os.name != "nt" or job is None:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        return bool(kernel32.TerminateJobObject(job, 1))
    except Exception:
        return False


def _close_windows_job(job: Any) -> None:
    if os.name != "nt" or job is None:
        return
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(job)
    except Exception:
        pass


def _kill_process_tree(
    proc: subprocess.Popen,
    *,
    process_group_id: int | None = None,
    windows_job: Any = None,
) -> None:
    if os.name != "nt":
        import signal

        if process_group_id is not None:
            try:
                # With start_new_session=True the child's pid is also its pgid.
                # The group can remain alive after its leader has already exited.
                os.killpg(process_group_id, signal.SIGKILL)
                return
            except (ProcessLookupError, PermissionError, OSError):
                pass
    else:
        if _terminate_windows_job(windows_job):
            return
        try:
            result = subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                timeout=10,
                check=False,
                creationflags=hidden_console_creationflags(),
            )
            if result.returncode == 0:
                return
        except Exception:
            pass
    if proc.poll() is not None:
        return
    try:
        proc.kill()
    except OSError:
        pass


async def execute_shell_command(agent: AgentContext, args: dict[str, Any]) -> str:
    """Run a local shell command and return command output as model-visible evidence."""
    # Gating/policy helpers and the spawn seam stay in the facade (tests patch
    # _spawn_captured there), so resolve them from builtin_tools at call time.
    from vulnclaw.agent import builtin_tools as _bt

    refused = _bt.dangerous_tool_refusal("shell_command", agent)
    if refused:
        return refused

    command = str(args.get("command") or args.get("cmd") or "").strip()
    if not command:
        return "[!] shell_command requires command"
    scope_violation = _validate_command_url_scope(agent, command)
    if scope_violation:
        return scope_violation
    # Answer-provenance guard, mirroring the python_execute side. Audit finding A3: the
    # identical intent was unguarded here, because the Python-side check is only called
    # from python_execute.
    flag_hunt = _bt._shell_flag_hunt_reason(command)
    if flag_hunt:
        return f"[!] {flag_hunt}"

    try:
        workdir = _resolve_workdir(args.get("workdir") or _default_workdir(agent))
    except OSError as exc:
        return f"[!] shell_command invalid workdir: {exc}"
    if not workdir.exists() or not workdir.is_dir():
        return f"[!] shell_command workdir does not exist or is not a directory: {workdir}"

    timeout_ms = int(args.get("timeout_ms") or 10000)
    timeout_ms = max(1000, min(timeout_ms, 120000))
    max_output_chars = int(args.get("max_output_chars") or 0)
    shell_name = str(args.get("shell") or "")
    argv = _shell_argv(command, shell_name)
    env = sanitized_exec_env()

    # ── ExecutionGate: per-request operator approval ─────────────────────
    from vulnclaw.agent.exec_gate import GateRequest, get_execution_gate

    model_risk = str(args.get("risk_self_assessment") or "").strip().lower()
    if model_risk not in ("safe", "review"):
        model_risk = ""  # omitted/unknown: local classifier stays the authority
    model_reason = str(args.get("assessment_reason") or "").strip()[:300]

    # cmd.exe has no POSIX single-quote quoting, so a read-only verdict from the
    # POSIX-oriented classifier is unsound for such commands. Escalate them to
    # the human path (model_risk="review" is one-way: it can only force review).
    from vulnclaw.agent.command_classifier import windows_shell_quoting_hazard

    quoting_hazard = windows_shell_quoting_hazard(command, shell_name)
    if quoting_hazard:
        model_risk = "review"
        model_reason = (
            quoting_hazard if not model_reason else f"{model_reason} | {quoting_hazard}"
        )[:300]

    gate = get_execution_gate(getattr(agent, "config", None))
    outcome = await gate.authorize(
        GateRequest(
            kind="shell",
            display=command,
            cwd=str(workdir),
            model_risk=model_risk,
            model_reason=model_reason,
        ),
        run_id=str(getattr(getattr(agent, "runtime", None), "run_id", "") or ""),
    )
    if not outcome.approved:
        return outcome.refusal_text("shell_command")

    started = time.perf_counter()
    try:
        loop = asyncio.get_running_loop()
        returncode, stdout, stderr, timed_out = await loop.run_in_executor(
            None,
            lambda: _bt._spawn_captured(
                argv,
                cwd=str(workdir),
                env=env,
                timeout_s=timeout_ms / 1000,
            ),
        )
    except FileNotFoundError as exc:
        return f"[!] shell_command failed: shell executable not found ({exc})"
    except Exception as exc:
        return f"[!] shell_command failed: {exc.__class__.__name__}: {exc}"

    if timed_out:
        # Preserve whatever the process wrote before the tree was killed: a
        # timed-out exploit often leaves the target's response or a partial
        # shell in stdout, and discarding it forces a blind replay.
        partial = ""
        if stdout:
            partial += stdout
        if stderr:
            partial += ("\n" if partial else "") + "[stderr]\n" + stderr
        partial = partial.strip()
        output_block = _bt.clip_text(partial, 4000) if partial else "(no output captured)"
        return (
            f"[!] shell_command timed out after {timeout_ms}ms\n"
            f"Command: {command}\n"
            f"Workdir: {workdir}\n"
            f"Output (partial, process tree terminated):\n{output_block}\n"
            "[side_effect_possible] true\n"
            "[next_step] The command may have partially executed. Do not replay it; "
            "inspect the target or local state first."
        )

    result_returncode = returncode
    result_stdout, result_stderr = stdout, stderr
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    parts = [
        f"Command: {command}",
        f"Workdir: {workdir}",
        f"Exit code: {result_returncode}",
        f"Wall time: {elapsed_ms}ms",
        "Output:",
    ]
    output = ""
    if result_stdout:
        output += result_stdout
    if result_stderr:
        output += ("\n" if output else "") + "[stderr]\n" + result_stderr
    if not output:
        output = "(no output)"
    raw_output = "\n".join(parts + [output])
    # Append the shadowing note only when it can explain what just happened: a
    # python run in a directory holding a stdlib-named file. It goes last so a
    # failure traceback and this explanation travel together.
    hint = shadowing_warning(command, workdir)
    if hint:
        raw_output = f"{raw_output}\n\n{hint}"
    if max_output_chars > 0 and len(raw_output) > max_output_chars:
        clip = max_output_chars // 2
        return raw_output[:clip] + "\n...[truncated by max_output_chars]...\n" + raw_output[-clip:]
    return raw_output
