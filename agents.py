"""Agent adapters for the version update pipeline.

The only step performed by an agent is: given a repo's unrecognized alert list
and the repository copy, try to construct outermost PoCs and classify each
alert as ``triggered``, ``false_positive`` or ``disputed``.

Supported adapters:
  * ``icode`` - invoke the ``icode run`` headless CLI.  The task directory holds
    ``task.json`` and ``prompt.md``; the agent writes ``result.json`` there.
  * ``mock``  - read a pre-built result mapping from ``--mock-results``.  Used
    for deterministic end-to-end validation (for example with feedback-mock).
"""

import base64
import json
import os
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
            "classification": "triggered | false_positive | disputed",
            "reason": "short explanation",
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
    return f"""你是漏洞验证 agent。请只处理仓库 `{task['repo']}` 的任务文件 `task.json`（位于当前工作目录）。

要求：
1. 读取 `task.json`，对其 `alerts` 中每一条未识别告警进行分析；仓库副本路径和源码路径见任务字段 `repo_path`、`source_path`。
2. 按我们之前的标准尝试构造**最外层 PoC**：必须是外部文件或公共 API 输入，不能是概率表、内部结构体、直接调用内部函数的半中间 PoC。
3. 对每条告警给出且只给出一个分类：
   - `triggered`：最外层 PoC 可触发目标问题；必须给出 `poc_path`（可放在任务目录下或绝对路径），并尽量给出 `reason` 说明触发方式。
   - `false_positive`：确认是误报；必须给出非空 `reason`，说明是代码保护、外部不可达还是其他误报依据，不需要 PoC。
   - `disputed`：有争议/未确认；不要提供 PoC，必须给出非空 `reason`，明确说明为什么暂时无法构造 PoC（例如缺依赖、缺真实样本、需要特定平台、触发路径不明确等）。
   `reason` 不得为空或只写“无法验证”这类模糊表述；`disputed` 和 `false_positive` 缺少明确原因的结果会被判为无效。
4. 对 `triggered` 尽可能补充 `case` 和 `entry` 字段，供刷新漏洞集使用：decoder、sanitizer、alert、expect_frame、patch/fix_commit（如有）、crash_type、description、CWE、locations、code_snippet。
   如果你还有更详细的分析过程、根因、尝试过的输入或阻塞点，可以放在额外字段（如 `analysis`、`no_poc_reason`）中，程序会原样保留。
5. 结果必须覆盖 `alerts` 里的每一个 `iid`，不能遗漏、不能重复、不能返回未知 iid。
6. 把最终结果写成 UTF-8 JSON 文件 `result.json`（路径也见 `task.json` 的 `output_path`），结构如下：

```json
{json.dumps(RESULT_SCHEMA, ensure_ascii=False, indent=2)}
```

不要修改漏洞仓中的源码；只写任务目录下的文件和结果 JSON。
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


def _mock_results(mock_path, task):
    path = Path(mock_path).resolve()
    require(path.is_file(), f"Mock results file not found: {path}")
    data = read_json(path)
    if isinstance(data, dict) and isinstance(data.get("results"), dict):
        data = data["results"]
    if isinstance(data, dict):
        selected = data.get(task["repo"])
    elif isinstance(data, list):
        selected = data
    else:
        selected = None
    if isinstance(selected, dict):
        selected = selected.get("results", selected)
    require(isinstance(selected, list), f"Mock results contain no result list for repo {task['repo']}")
    task_dir = Path(task["task_dir"])
    repo_path = Path(task["repo_path"])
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


def _run_icode(task, options):
    task_dir = Path(task["task_dir"])
    prompt_path = task_dir / "prompt.md"
    prompt_path.write_text(build_prompt(task), encoding="utf-8", newline="\n")

    executable = options.get("icode_bin") or os.environ.get("BENCH_ICODE_BIN") or shutil.which("icode")
    require(executable, "icode executable not found; install icode or pass BENCH_ICODE_BIN")
    profile = options.get("agent_profile") or "Code"
    command = [executable, "run", "-a", profile, "-t", "prompt.md", "-C", str(task_dir), "--json", "-q"]
    model = options.get("agent_model")
    if model:
        command.extend(["-m", model])
    timeout = int(options.get("agent_timeout") or 3600)
    try:
        completed = subprocess.run(
            command,
            cwd=task_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise BenchError(f"iCode agent timed out after {timeout}s for {task['repo']}") from exc
    log = task_dir / "icode.log"
    log.write_text(
        f"command: {command}\nreturncode: {completed.returncode}\n"
        f"--- stdout ---\n{completed.stdout}\n--- stderr ---\n{completed.stderr}\n",
        encoding="utf-8",
        newline="\n",
    )
    require(
        completed.returncode == 0,
        f"iCode agent failed for {task['repo']} (exit {completed.returncode}); see {log}",
    )
    output_path = Path(task["output_path"])
    require(output_path.is_file(), f"iCode agent did not write {output_path}")
    return read_json(output_path)


def run_agent(agent_name, task, options=None):
    """Run the configured agent and return its raw result object."""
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
            classification in ("triggered", "false_positive", "disputed"),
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
        if classification == "triggered":
            require(result.get("poc_path"), f"Triggered alert {iid} has no poc_path")
            poc = _resolve_path(result["poc_path"], [task_dir, repo_path])
            require(poc.is_file(), f"Triggered PoC not found for {iid}: {poc}")
            result["poc_path"] = str(poc)
        else:
            result["poc_path"] = ""
        if result.get("patch_path"):
            patch = _resolve_path(result["patch_path"], [task_dir, repo_path])
            require(patch.is_file(), f"Patch not found for {iid}: {patch}")
            result["patch_path"] = str(patch)
        else:
            result["patch_path"] = ""
        normalized[iid] = result
    return normalized
