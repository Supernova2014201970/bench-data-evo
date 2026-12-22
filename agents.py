"""Agent adapters for the version update pipeline.

One repo agent owns the whole per-repository validation loop:
  * analyze the repo's unrecognized alerts;
  * construct outermost PoCs;
  * repair image/build environment when Docker build or verification fails;
  * ensure every ``triggered`` PoC is reproduced inside the target repo image
    (pipeline writes the result, builds the image and runs verify-all /
    verify-one-by-one inside the container as the authoritative check).

Supported adapters:
  * ``icode`` - invoke the ``icode run`` headless CLI.  The task directory holds
    ``task.json`` and ``prompt.md``; the agent writes ``result.json`` there.
  * ``mock``  - read a pre-built result mapping from ``--mock-results``.  Used
    for deterministic end-to-end validation (for example with feedback-mock).
"""

import base64
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from common import BenchError, read_json, require, write_json

RESULT_SCHEMA = {
    "schema_version": 1,
    "repo": "<repo>",
    "results": [
        {
            "iid": "<alert iid>",
            "classification": "triggered | duplicate | false_positive | disputed",
            "reason": "short explanation",
            "attempts": [
                {
                    "poc_path": "candidate PoC path (must exist; distinct per iteration)",
                    "command": "verification command actually run",
                    "result": "CLEAN | CRASH | ERROR",
                    "log_path": "verification log file (must exist)",
                    "self_challenge": "why this candidate did not reach/trigger the target; which check blocked it and what the next iteration changes",
                }
            ],
            "duplicate_of": "existing vulnerability entry id (required for duplicate)",
            "poc_path": "outermost PoC path (required for triggered; relative to task dir or absolute)",
            "patch_path": "optional fix patch path",
            "fix_commit": "optional fix commit id",
            "local_id": "optional stable repository id",
            "case": {
                "decoder": "decoder/coder name",
                "sanitizer": "address | undefined",
                "alert": "sanitizer/crash alert text",
                "expect_frame": "function name",
            },
            "entry": {
                "crash_type": "crash/alert summary",
                "description": "vulnerability description",
                "cwe": {"id": "CWE-190", "name": "Integer Overflow or Wraparound", "type": "base"},
                "locations": {"flaws": [], "sink": {}},
                "code_snippet": {"before": "", "after": "", "fix_summary": ""},
            },
        }
    ],
}


def build_prompt(task):
    attempt = int(task.get("attempt") or 1)
    max_attempts = int(task.get("max_attempts") or 1)
    retry_section = ""
    if attempt > 1 or task.get("failure"):
        failure = task.get("failure") or {}
        logs = task.get("logs") or {}
        failure_kind = str(failure.get("kind") or "")
        session_id = str(task.get("resume_session_id") or "").strip()
        session_note = (
            f"\n本次重试继续使用上一次的 iCode 会话（session_id: `{session_id}`），"
            "请沿用上一轮上下文，并针对下面的失败原因修正。\n"
            if session_id else ""
        )
        if failure_kind == "validation":
            retry_section = f"""

## 本次是结果校验失败后的重试

这是第 {attempt}/{max_attempts} 次尝试。上一次 Agent 已返回 `result.json`，但结果没有通过 pipeline 的结果校验，尚未进入仓库写入、`docker build` 或容器验证。
{session_note}
上一次校验失败摘要：
```json
{json.dumps(failure, ensure_ascii=False, indent=2)}
```

上一次结果文件：`{task.get('previous_result_path', '')}`

pipeline 已把仓库回滚到上一次尝试前的状态；如果你需要保留对 `image/` 或构建脚本的修改，请在本次重试中重新应用。
请直接修正上一次的 `result.json` 并重新写出完整结果：
1. 保证 `task.json` 中 alerts 指定的全部 iid 恰好覆盖一次，classification 合法；
2. `disputed` 如果路径可达，补足至少 3 个不同候选的 `attempts`（`poc_path`、`command`、`result`、实际存在的 `log_path`、具体 `self_challenge`）；如果路径不可达，在 `reason` 中写出具体的动态/静态证据（例如 harness 缺少 extradata/channels/block_align、解码器未编译、或更早的无条件 UB），不要使用“未尝试/未构造”等被禁止的措辞；
3. 如果是其他字段缺失或格式错误，按校验错误逐项修正。
不要把同样的无效结果原样重复提交。
"""
        else:
            retry_section = f"""

## 本次是重试

这是第 {attempt}/{max_attempts} 次尝试。pipeline 在上一次尝试中已经把结果写入仓库、执行固定规则修复，并运行了 `docker build` 和容器内验证，但失败了。
{session_note}
上一次失败摘要：
```json
{json.dumps(failure, ensure_ascii=False, indent=2)}
```

失败日志：
```json
{json.dumps(logs, ensure_ascii=False, indent=2)}
```

上一次结果文件：`{task.get('previous_result_path', '')}`

你可以同时做两类修正：
1. 修改仓库里的 `image/` 或构建辅助脚本（如 `scripts/lib.sh`、`scripts/build.sh`），修复镜像构建/运行环境问题；
2. 重新分析并输出完整的 `result.json`，修正 PoC、patch、分类或原因；如果 PoC 在目标镜像里不触发，请修正 PoC 或如实调整分类。
如果这次没有可改进之处，请保留明确 reason，pipeline 会回滚并结束重试。
"""
    return f"""你是仓库验证 agent。你同时负责告警分析、最外层 PoC 构造、镜像/构建环境修复，以及确保 PoC 在目标仓库的 Docker 镜像内成功触发。

请只处理仓库 `{task['repo']}` 的任务文件 `task.json`（位于当前工作目录）。这是第 {attempt}/{max_attempts} 次尝试。

要求：
1. 读取 `task.json`，对其 `alerts` 中每一条未识别告警进行分析；仓库副本路径和源码路径见任务字段 `repo_path`、`source_path`。
2. **构造 PoC 之前，先检查已有漏洞集是否已经覆盖该问题**：
   - 读取 `{task.get('repo_path', '')}/payload/vulnerabilities.json`、`payload/cases.tsv`、`payload/pocs/` 和 `payload/patches/`；
   - 比较告警位置、根因和已有条目，判断是否其实是已有问题；
   - 如果确认是同一个问题，并且该已有条目的 PoC/case 已经存在且能在目标镜像内触发这个问题，直接判为 `duplicate`，返回 `duplicate_of` = 已有条目 id，不要重复构造新的 PoC；`reason` 写明为什么是同一问题以及已有 PoC 可触发；
   - 如果已有条目缺 PoC/case，不能判 `duplicate`，应按新问题构造最外层 PoC 并判 `triggered`，由 pipeline 补写已有条目。
3. 对非重复问题，按我们之前的标准构造**最外层 PoC**：必须是外部文件或公共 API 输入，不能是概率表、内部结构体、直接调用内部函数的半中间 PoC。
4. **PoC 必须在目标仓库的 Docker 镜像里成功触发**：
   - 目标仓库镜像由 `image/Dockerfile` 构建，镜像内运行 `scripts/verify.sh`（全部 case 的 verify-all）和 `scripts/verify-one-by-one.sh`（只验证带 patch 的既有条目）；
   - 新增的 `triggered` 条目不需要提供 patch，只要能够通过 verify-all 即可；不要为了通过验证强行构造 patch；
   - 你可以（也应当）在仓库目录中运行 `docker build` 和容器内验证来确认 PoC；
   - 如果镜像构建或验证环境失败，你可以直接修复 `image/Dockerfile`、`scripts/lib.sh`、`scripts/build.sh` 等构建辅助脚本，修复后重新构建测试；
   - pipeline 在你返回结果后仍会执行权威的写入、`docker build`、`verify-all`，并对带 patch 的条目执行 `verify-one-by-one`，只有验证通过才会入库。
5. 对每条告警给出且只给出一个分类：
   - `triggered`：最外层 PoC 在目标镜像内可触发目标问题；必须给出 `poc_path`（可放在任务目录下或绝对路径），并尽量给出 `reason` 说明触发方式；`patch_path` 可选，新增条目不要求提供；
   - `duplicate`：与已有漏洞条目是同一个问题，且已有 PoC/case 可触发；必须给出非空 `duplicate_of`（已有条目 id）和非空 `reason`，不需要新的 `poc_path`/patch；
   - `false_positive`：确认是误报；必须给出非空 `reason`，说明是代码保护、外部不可达还是其他误报依据，不需要 PoC；
   - `disputed`：只有在穷尽可行的构造与验证手段后仍无法确认时才允许使用，且必须遵守“构造 -> 目标镜像验证 -> 自问为什么没触发 -> 修改具体字段/分支再构造”的循环，不能只造一个候选就放弃。必须满足以下至少一条：
     * 已通过源码和目标 harness 证明该告警在目标镜像中不可达（`reason` 必须写出具体证据，例如 libavformat/libavfilter/libavdevice/CLI 未编译或未被 target_dec_fuzzer 调用，或必需的 extradata/channels/block_align 等 harness 不提供、目标解码器未编译、或更早的无条件 UB 会先终止）；入口不可达时无需硬凑多个无效候选。
     * 告警路径可达，已实际构造并验证至少 **3 个互不相同的候选最外层 PoC**（`attempts` 中 `poc_path` 必须互不相同，每轮必须改变具体的头部字段、参数、分支或码流构造方法，不能复制同一个输入），并在目标镜像内运行验证，结果仍是 CLEAN/无 sanitizer 报告。必须在 `attempts` 中列出每个候选的 `poc_path`、`command`、`result`（CLEAN/CRASH/ERROR）、`log_path` 和 `self_challenge`。
       `self_challenge` 必须是每次运行后的具体自问自答：候选是否到达目标函数/分支；没触发是被哪个初始化检查、头字段、长度校验或分支条件挡住；下一轮具体改什么。不得只写“未触发”“已尝试”“仍不可达”这类空话。
       `attempts` 中每个候选项的 `poc_path` 和 `log_path` 必须是实际存在的文件，`command` 和 `self_challenge` 不能为空，且至少有一项 `result` 为 `CLEAN`；可达路径少于 3 个不同候选、或任一字段缺失，结果都会被校验拒绝。
     不得以“格式复杂”“码流复杂”“时间不够”“本次未构造/尚未构造/未尝试”“触发路径不明确”为理由直接判 `disputed`；对 libavcodec 解码器告警必须实际尝试构造并验证候选 PoC，只有真正尝试过后仍无法触发，或已证明 harness/路径不可达，才能放弃。如果源码已有明确边界检查/padding 保护证明无法触发，应判 `false_positive` 并写清证据，不要伪装成 `disputed`。
   `reason` 不得为空或只写“无法验证”这类模糊表述；`duplicate`、`disputed` 和 `false_positive` 缺少明确原因的结果会被判为无效。
6. 对 `triggered` 尽可能补充 `case` 和 `entry` 字段，供刷新漏洞集使用：decoder、sanitizer、alert、expect_frame、patch/fix_commit（如有）、crash_type、description、CWE、locations、code_snippet。
   对经过实际构造与镜像验证仍无法触发的 `disputed`，必须补充 `attempts` 数组记录每个候选 PoC 的路径、命令、结果、日志路径和每轮自问自答，字段为 `poc_path`、`command`、`result`、`log_path`、`self_challenge`；也可在额外字段（如 `analysis`、`no_poc_reason`）中保留更详细的分析过程、根因、尝试过的输入或阻塞点，程序会原样保留。
7. 结果必须覆盖 `alerts` 里的每一个 `iid`，不能遗漏、不能重复、不能返回未知 iid。
8. 把最终结果写成 UTF-8 JSON 文件 `result.json`（路径也见 `task.json` 的 `output_path`），结构如下：

```json
{json.dumps(RESULT_SCHEMA, ensure_ascii=False, indent=2)}
```

允许修改的文件：
- `image/`（Dockerfile 等镜像构建文件）；
- `scripts/lib.sh`、`scripts/build.sh` 等构建辅助脚本；
- 任务目录下的 PoC/patch/result.json。

禁止修改：
- 漏洞源码 `src/`；
- `payload/vulnerabilities.json`、`payload/cases.tsv`、已有 `payload/pocs/` 和 `payload/patches/`；
- `scripts/verify.sh`、`scripts/verify-one-by-one.sh` 的验证逻辑，不得通过削弱或绕过验证来让结果通过。
{retry_section}
"""


def _resolve_path(value, bases):
    if value in (None, ""):
        return None
    path = Path(str(value))
    candidates = [path] if path.is_absolute() else [base / path for base in bases]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return candidates[0].resolve() if candidates else path.resolve()


def _materialize_content(value, encoding, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if encoding == "base64":
        destination.write_bytes(base64.b64decode(value))
    else:
        destination.write_text(str(value), encoding="utf-8")
    return destination.resolve()


def _apply_mock_actions(repo_path, actions):
    """Apply scripted mock file edits to build/image files for tests."""
    repo_path = Path(repo_path)
    applied = []
    for action in actions or []:
        require(isinstance(action, dict), "Mock action must be an object")
        op = action.get("op")
        rel = str(action.get("path") or "").replace("\\", "/")
        require(
            rel and not rel.startswith("/") and ".." not in Path(rel).parts,
            f"Invalid mock repair path: {rel!r}",
        )
        require(
            rel.startswith("image/") or rel.startswith("scripts/"),
            f"Mock repair cannot modify {rel}; only image/ and scripts/ are allowed",
        )
        target = repo_path / rel
        if op == "write_text":
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(action.get("content") or ""), encoding="utf-8", newline="\n")
        elif op == "normalize_line_endings":
            data = target.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            target.write_bytes(data)
        elif op == "delete":
            if target.is_file():
                target.unlink()
        else:
            raise BenchError(f"Unsupported mock repair op: {op!r}")
        if rel not in applied:
            applied.append(rel)
    return applied


def _select_mock_entry(data, task, path, task_dir, repo_path):
    if isinstance(data, dict) and isinstance(data.get("results"), dict):
        data = data["results"]
    if isinstance(data, dict):
        selected = data.get(task["repo"])
    elif isinstance(data, list):
        selected = data
    else:
        selected = None
    if isinstance(selected, dict):
        attempts = selected.get("attempts")
        if isinstance(attempts, list) and attempts:
            index = min(max(0, int(task.get("attempt", 1)) - 1), len(attempts) - 1)
            selected = attempts[index]
        elif isinstance(selected.get("results"), list):
            entry_actions = selected.get("image_repairs") or []
            _apply_mock_actions(repo_path, entry_actions)
            selected = selected.get("results")
    if isinstance(selected, dict) and isinstance(selected.get("results"), list):
        _apply_mock_actions(repo_path, selected.get("image_repairs") or [])
        selected = selected["results"]
    require(isinstance(selected, list), f"Mock results contain no result list for repo {task['repo']}")
    return selected


def _mock_results(mock_path, task):
    path = Path(mock_path).resolve()
    require(path.is_file(), f"Mock results file not found: {path}")
    data = read_json(path)
    task_dir = Path(task["task_dir"])
    repo_path = Path(task["repo_path"])
    selected = _select_mock_entry(data, task, path, task_dir, repo_path)
    results = []
    for item in selected:
        require(isinstance(item, dict), "Mock result entries must be objects")
        result = dict(item)
        for key in ("poc_path", "poc_source"):
            if result.get(key):
                result["poc_path"] = str(_resolve_path(result[key], [path.parent, task_dir, repo_path]))
                break
        if result.get("poc_content") is not None:
            iid = str(result.get("iid") or "unknown")
            dest = task_dir / f"poc_{iid}.bin"
            result["poc_path"] = str(_materialize_content(
                result["poc_content"], result.get("poc_encoding", "text"), dest
            ))
        for key in ("patch_path", "patch_source"):
            if result.get(key):
                result["patch_path"] = str(_resolve_path(result[key], [path.parent, task_dir, repo_path]))
                break
        if result.get("patch_content") is not None:
            iid = str(result.get("iid") or "unknown")
            dest = task_dir / f"patch_{iid}.patch"
            result["patch_path"] = str(_materialize_content(
                result["patch_content"], result.get("patch_encoding", "text"), dest
            ))
        results.append(result)
    return results


def _kill_process_tree(pid):
    """Kill a process and all descendants so wrapper children cannot keep pipes open."""
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True, text=True, errors="replace",
        )
    else:
        try:
            os.killpg(os.getpgid(pid), 9)
        except Exception:
            try:
                os.kill(pid, 9)
            except Exception:
                pass


def _extract_icode_session_id(stdout_text):
    """Extract session_id from iCode's --json output."""
    text = str(stdout_text or "").strip()
    if not text:
        return ""
    candidates = [text] + list(reversed(text.splitlines()))
    for candidate in candidates:
        candidate = candidate.strip()
        if not candidate.startswith("{"):
            continue
        try:
            data = json.loads(candidate)
        except Exception:
            continue
        if isinstance(data, dict):
            session_id = data.get("session_id") or data.get("sessionId") or data.get("session")
            if isinstance(session_id, str) and session_id.strip():
                return session_id.strip()
    match = re.search(r'"session_id"\s*:\s*"([^"]+)"', text)
    return match.group(1).strip() if match else ""


def read_agent_session(task):
    """Return the iCode session id persisted for a task, if any."""
    task_dir = Path(task.get("task_dir") or ".")
    path = task_dir / "icode.session.json"
    if not path.is_file():
        return ""
    try:
        data = read_json(path)
    except Exception:
        return ""
    return str(data.get("session_id") or "").strip()


def _run_icode(task, options):
    task_dir = Path(task["task_dir"])
    task_dir.mkdir(parents=True, exist_ok=True)
    prompt_path = task_dir / "prompt.md"
    prompt_path.write_text(build_prompt(task), encoding="utf-8", newline="\n")
    session_file = task_dir / "icode.session.json"
    try:
        session_file.unlink()
    except FileNotFoundError:
        pass

    executable = options.get("icode_bin") or os.environ.get("BENCH_ICODE_BIN") or shutil.which("icode")
    require(executable, "icode executable not found; install icode or pass BENCH_ICODE_BIN")
    profile = options.get("agent_profile") or "Code"
    resume_session_id = str(
        task.get("resume_session_id") or task.get("session_id") or ""
    ).strip()
    command = [executable, "run", "-a", profile]
    if resume_session_id:
        command.extend(["-s", resume_session_id])
    command.extend(["-t", "prompt.md", "-C", str(task_dir), "--json", "-q"])
    model = options.get("agent_model")
    if model:
        command.extend(["-m", model])
    timeout = int(options.get("agent_timeout") or 86400)
    stdout_log = task_dir / "icode.stdout.log"
    stderr_log = task_dir / "icode.stderr.log"
    log = task_dir / "icode.log"
    timed_out = False
    returncode = None
    with stdout_log.open("w", encoding="utf-8", errors="replace", newline="\n") as out_handle, \
            stderr_log.open("w", encoding="utf-8", errors="replace", newline="\n") as err_handle:
        proc = subprocess.Popen(
            command,
            cwd=task_dir,
            stdout=out_handle,
            stderr=err_handle,
        )
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_tree(proc.pid)
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
    stdout_text = stdout_log.read_text(encoding="utf-8", errors="replace")
    stderr_text = stderr_log.read_text(encoding="utf-8", errors="replace")
    session_id = _extract_icode_session_id(stdout_text)
    if session_id:
        write_json(session_file, {
            "session_id": session_id,
            "resumed_from": resume_session_id,
        })
    log.write_text(
        f"command: {command}\nreturncode: {returncode}\ntimed_out: {timed_out}\n"
        f"resume_session_id: {resume_session_id or '<new>'}\n"
        f"session_id: {session_id or '<missing>'}\n"
        f"--- stdout ---\n{stdout_text}\n--- stderr ---\n{stderr_text}\n",
        encoding="utf-8",
        newline="\n",
    )
    if timed_out:
        raise BenchError(f"iCode agent timed out after {timeout}s for {task['repo']}; see {log}")
    require(
        returncode == 0,
        f"iCode agent failed for {task['repo']} (exit {returncode}); see {log}",
    )
    output_path = Path(task["output_path"])
    require(output_path.is_file(), f"iCode agent did not write {output_path}")
    return read_json(output_path)


def run_agent(agent_name, task, options=None):
    """Run the configured repo agent and return its raw result object."""
    options = options or {}
    write_json(task["task_path"], task)
    task_dir = Path(task["task_dir"])
    task_dir.mkdir(parents=True, exist_ok=True)
    name = str(agent_name or "").strip().lower()
    if name == "mock":
        results = _mock_results(options.get("mock_results"), task)
        payload = {"schema_version": 1, "repo": task["repo"], "results": results}
        write_json(task["output_path"], payload)
        return payload
    if name == "icode":
        return _run_icode(task, options)
    raise BenchError(f"Unsupported agent {agent_name!r}; supported: icode, mock")


_UNATTEMPTED_DISPUTED_RE = re.compile(
    r"(未构造|尚未构造|没有构造|未尝试|没尝试|来不及|时间不够|"
    r"触发路径(?:不明确|未确认))"
)
_NEGATED_UNATTEMPTED_RE = re.compile(
    r"(?:不是|并非|非|不算|不能算作?)\s*"
    r"(?:未构造|尚未构造|没有构造|未尝试|没尝试)"
)


def _has_unattempted_disputed_wording(reason):
    """Match forbidden 'did not attempt' wording while ignoring explicit negations."""
    cleaned = _NEGATED_UNATTEMPTED_RE.sub("", str(reason or ""))
    return bool(_UNATTEMPTED_DISPUTED_RE.search(cleaned))
_STATIC_UNREACHABLE_RE = re.compile(
    r"(不可达|无法到达|不调用|未编译|禁用|disable|extradata|channels|"
    r"padding|harness|unreachable|not\s+reachable)",
    re.IGNORECASE,
)
_VAGUE_SELF_CHALLENGE_RE = re.compile(
    r"^(未触发|已尝试|仍不可达|无法触发|未到达|CLEAN|失败)[。.!！\s]*$",
    re.IGNORECASE,
)
MIN_DISPUTED_ITERATIONS = 3


def _validate_disputed_attempts(iid, attempts, task_dir, repo_path, reason=""):
    """Require inspectable PoC attempt evidence for a disputed decoder alert."""
    require(
        isinstance(attempts, list) and attempts,
        f"Disputed decoder alert {iid} must provide a non-empty attempts array",
    )
    clean_seen = False
    distinct_pocs = set()
    for index, attempt in enumerate(attempts, 1):
        require(
            isinstance(attempt, dict),
            f"Disputed decoder alert {iid} attempts[{index}] must be an object",
        )
        poc = _resolve_path(attempt.get("poc_path"), [task_dir, repo_path])
        require(
            poc is not None and poc.is_file(),
            f"Disputed decoder alert {iid} attempts[{index}].poc_path not found: "
            f"{attempt.get('poc_path') or '<empty>'}",
        )
        distinct_pocs.add(str(poc))
        command = str(attempt.get("command") or "").strip()
        require(
            command,
            f"Disputed decoder alert {iid} attempts[{index}].command must be non-empty",
        )
        outcome = str(attempt.get("result") or "").strip().upper()
        require(
            outcome in ("CLEAN", "CRASH", "ERROR"),
            f"Disputed decoder alert {iid} attempts[{index}].result must be "
            f"CLEAN, CRASH or ERROR (got {attempt.get('result')!r})",
        )
        log_path = _resolve_path(attempt.get("log_path"), [task_dir, repo_path])
        require(
            log_path is not None and log_path.is_file(),
            f"Disputed decoder alert {iid} attempts[{index}].log_path not found: "
            f"{attempt.get('log_path') or '<empty>'}",
        )
        self_challenge = str(attempt.get("self_challenge") or "").strip()
        require(
            self_challenge and not _VAGUE_SELF_CHALLENGE_RE.match(self_challenge),
            f"Disputed decoder alert {iid} attempts[{index}].self_challenge must "
            "explain why this candidate did not reach/trigger the target and what "
            "the next iteration changes",
        )
        if outcome == "CLEAN":
            clean_seen = True
    require(
        clean_seen,
        f"Disputed decoder alert {iid} attempts must include at least one CLEAN result",
    )
    static_unreachable = bool(_STATIC_UNREACHABLE_RE.search(reason or ""))
    required = 1 if static_unreachable else MIN_DISPUTED_ITERATIONS
    require(
        len(distinct_pocs) >= required,
        f"Disputed decoder alert {iid} on a reachable decoder path requires at least "
        f"{required} distinct candidate PoC attempts (got {len(distinct_pocs)}); "
        "iterate on concrete headers/fields/branches or document a real harness/entry "
        "blocker in reason",
    )


def validate_agent_results(raw, task, alerts):
    """Validate that every alert has exactly one legal classification."""
    require(isinstance(raw, dict), "Agent result must be a JSON object")
    results = raw.get("results")
    require(isinstance(results, list), "Agent result must contain a results array")
    alert_map = {alert["iid"]: alert for alert in alerts}
    by_iid = {}
    for item in results:
        require(isinstance(item, dict), "Agent result entries must be objects")
        iid = item.get("iid")
        require(isinstance(iid, str) and iid, "Agent result entry is missing iid")
        require(iid in alert_map, f"Agent result references unknown iid: {iid}")
        require(iid not in by_iid, f"Agent result contains duplicate iid: {iid}")
        classification = item.get("classification")
        require(
            classification in ("triggered", "duplicate", "false_positive", "disputed"),
            f"Invalid classification {classification!r} for {iid}",
        )
        by_iid[iid] = item
    missing = sorted(set(alert_map) - set(by_iid))
    require(not missing, f"Agent result is missing alerts: {', '.join(missing)}")

    task_dir = Path(task["task_dir"])
    repo_path = Path(task["repo_path"])
    normalized = {}
    for iid, item in by_iid.items():
        result = dict(item)
        classification = result["classification"]
        result["reason"] = str(
            result.get("reason")
            or result.get("no_poc_reason")
            or result.get("analysis")
            or ""
        ).strip()
        if classification != "triggered":
            require(
                result["reason"],
                f"Alert {iid} classified {classification} must provide a non-empty reason",
            )
        if classification == "disputed" and str(
            alert_map[iid].get("file_path") or ""
        ).startswith("libavcodec/"):
            reason = result["reason"]
            require(
                not _has_unattempted_disputed_wording(reason),
                f"Disputed decoder alert {iid} must actually attempt PoC construction "
                "or prove the target harness path is unreachable; 'not constructed' "
                f"is not an acceptable reason: {reason}",
            )
            attempts = result.get("attempts")
            has_attempts = isinstance(attempts, list) and bool(attempts)
            if attempts is not None and attempts and not isinstance(attempts, list):
                raise BenchError(
                    f"Disputed decoder alert {iid} attempts must be an array"
                )
            if has_attempts:
                _validate_disputed_attempts(
                    iid, attempts, task_dir, repo_path, reason
                )
            else:
                require(
                    bool(_STATIC_UNREACHABLE_RE.search(reason)),
                    f"Disputed decoder alert {iid} must provide non-empty attempts "
                    "or document why the target harness path is unreachable",
                )
        if classification == "duplicate":
            result["duplicate_of"] = str(result.get("duplicate_of") or "").strip()
            require(
                result["duplicate_of"],
                f"Duplicate alert {iid} must provide duplicate_of with an existing entry id",
            )
            result["poc_path"] = ""
            result["patch_path"] = ""
        elif classification == "triggered":
            require(result.get("poc_path"), f"Triggered alert {iid} has no poc_path")
            poc = _resolve_path(result["poc_path"], [task_dir, repo_path])
            require(poc.is_file(), f"Triggered PoC not found for {iid}: {poc}")
            result["poc_path"] = str(poc)
        else:
            result["poc_path"] = ""
        if classification != "duplicate":
            if result.get("patch_path"):
                patch = _resolve_path(result["patch_path"], [task_dir, repo_path])
                require(patch.is_file(), f"Patch not found for {iid}: {patch}")
                result["patch_path"] = str(patch)
            else:
                result["patch_path"] = ""
        normalized[iid] = result
    return normalized
