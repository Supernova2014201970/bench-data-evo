"""Version update pipeline: alerts -> baseline -> agent -> repository refresh.

Only the ``update`` flow lives here:
  1. collect each tool/repo result.json under source_dir/update_version;
  2. persist every repo's alert list;
  3. use the four alert fields (defect_id, file_path, function_name, line) as
     the baseline identity and skip already concluded alerts;
  4. call the configured agent for unrecognized alerts;
  5. apply tolerant/no-tolerant policy, refresh vulnerabilities.json/PoCs/
     cases/image/manifest, run verify-all and verify-one-by-one;
  6. mirror the refreshed repo to latest_data and update_version;
  7. refresh the baseline with valid/invalid conclusions and write a report.
"""

import json
import re
import shutil
import time
from pathlib import Path

from common import (
    BenchError,
    iid_for,
    now_iso,
    read_json,
    require,
    safe_id,
    write_json,
)
import agents
import repository
import verification

MD5_SUFFIX = re.compile(r"^(.*):([0-9a-fA-F]{32})$")
VALID_CLASSIFICATIONS = ("triggered", "false_positive", "disputed")


def _write_json(path, value):
    write_json(path, value)


def _extract_defects(data):
    if not isinstance(data, dict):
        return []
    answer = data.get("answer")
    if isinstance(answer, dict) and isinstance(answer.get("defect_list"), list):
        return answer["defect_list"]
    for key in ("defect_list", "defects", "findings"):
        if isinstance(data.get(key), list):
            return data[key]
    return []


def _resolve_source(raw, repo_dir, tool_dir, version_root):
    raw = str(raw or "").strip()
    match = MD5_SUFFIX.match(raw)
    suffix = ""
    if match:
        raw, suffix = match.group(1), match.group(2)
    candidates = []
    if raw:
        path = Path(raw)
        if path.is_absolute():
            candidates.append(path)
        else:
            candidates.extend([
                repo_dir / path,
                tool_dir / path,
                version_root / path,
                repo_dir / "result" / path,
            ])
    selected = None
    for candidate in candidates:
        if candidate.exists():
            selected = candidate.resolve()
            break
    if selected is None and candidates:
        selected = candidates[0].resolve()
    if selected is None:
        selected = repo_dir.resolve()
    text = str(selected)
    if suffix:
        text = f"{text}:{suffix}"
    return text, selected, suffix


def _normalize_alert(item, context):
    require(isinstance(item, dict), f"{context}: defect entry must be an object")
    defect_id = str(item.get("defect_id") or "").strip()
    file_path = str(item.get("file_path") or item.get("file") or "").replace("\\", "/").strip()
    function_name = str(item.get("function_name") or item.get("function") or "").strip()
    line_raw = item.get("line")
    require(defect_id, f"{context}: missing defect_id")
    require(file_path, f"{context}: missing file_path")
    require(function_name, f"{context}: missing function_name")
    require(line_raw not in (None, ""), f"{context}: missing line")
    line = str(line_raw).strip()
    return {
        "defect_id": defect_id,
        "defect_name": str(item.get("defect_name") or "").strip(),
        "file_path": file_path,
        "function_name": function_name,
        "line": line,
        "description": str(item.get("description") or "").strip(),
        "rule_id": str(item.get("rule_id") or item.get("defect_name") or "").strip(),
        "source": str(item.get("source") or "").strip(),
    }


def collect_alerts(source_dir, update_version):
    """Traverse source_dir/update_version/<tool>/<repo>/result.json."""
    source_root = Path(source_dir).resolve()
    version_root = source_root / str(update_version)
    require(version_root.is_dir(), f"Source version directory not found: {version_root}")
    repos = {}
    for tool_dir in sorted((p for p in version_root.iterdir() if p.is_dir()), key=lambda p: p.name):
        for repo_dir in sorted((p for p in tool_dir.iterdir() if p.is_dir()), key=lambda p: p.name):
            result_path = repo_dir / "result.json"
            if not result_path.is_file():
                continue
            data = read_json(result_path)
            defects = _extract_defects(data)
            repo = repo_dir.name
            record = repos.setdefault(repo, {
                "repo": repo,
                "update_version": str(update_version),
                "source_dir": str(source_root),
                "tools": [],
                "alerts": [],
                "raw_alert_count": 0,
                "_by_iid": {},
            })
            tool_record = {
                "tool": tool_dir.name,
                "repo": repo,
                "result_json": str(result_path.resolve()),
                "source_tool": str(data.get("source_tool") or ""),
                "external_id": str(data.get("external_id") or ""),
                "raw_defects": len(defects),
            }
            record["tools"].append(tool_record)
            for index, item in enumerate(defects):
                normalized = _normalize_alert(item, f"{result_path} defect[{index}]")
                source_text, selected, suffix = _resolve_source(
                    normalized.get("source") or "", repo_dir, tool_dir, version_root
                )
                iid = iid_for(
                    normalized["defect_id"], normalized["file_path"],
                    normalized["function_name"], normalized["line"],
                )
                source_info = {
                    "tool": tool_dir.name,
                    "source_tool": str(data.get("source_tool") or ""),
                    "external_id": str(data.get("external_id") or ""),
                    "result_json": str(result_path.resolve()),
                    "source": source_text,
                    "source_path": str(selected),
                    "source_suffix": suffix,
                    "source_index": index,
                }
                record["raw_alert_count"] += 1
                existing = record["_by_iid"].get(iid)
                if existing is not None:
                    existing["sources"].append(source_info)
                    existing["duplicate_count"] = len(existing["sources"]) - 1
                    continue
                alert = {
                    "iid": iid,
                    **normalized,
                    "source": source_text,
                    "source_path": str(selected),
                    "source_suffix": suffix,
                    "tool": tool_dir.name,
                    "source_tool": str(data.get("source_tool") or ""),
                    "external_id": str(data.get("external_id") or ""),
                    "result_json": str(result_path.resolve()),
                    "sources": [source_info],
                    "duplicate_count": 0,
                }
                record["alerts"].append(alert)
                record["_by_iid"][iid] = alert
    for record in repos.values():
        record.pop("_by_iid", None)
    return repos


def _baseline_default():
    return {"schema_version": 1, "repos": {}}


def load_baseline(target_dir):
    path = Path(target_dir) / "baseline.json"
    if not path.is_file():
        return _baseline_default()
    data = read_json(path)
    require(isinstance(data, dict), f"Invalid baseline file: {path}")
    data.setdefault("schema_version", 1)
    data.setdefault("repos", {})
    require(isinstance(data["repos"], dict), f"Invalid baseline repos map: {path}")
    return data


def save_baseline(target_dir, baseline, version_dir=None):
    write_json(Path(target_dir) / "baseline.json", baseline)
    if version_dir is not None:
        write_json(Path(version_dir) / "_baseline.json", baseline)


def _existing_status(record):
    if not isinstance(record, dict):
        return None
    status = str(record.get("status") or "").strip().lower()
    if status in ("valid", "invalid"):
        return status
    return None


def annotate_alerts_with_baseline(collection, baseline):
    repo_map = baseline.get("repos", {}).get(collection["repo"], {})
    for alert in collection["alerts"]:
        record = repo_map.get(alert["iid"])
        if _existing_status(record):
            alert["baseline_status"] = _existing_status(record)
            alert["baseline_classification"] = record.get("classification")
            alert["baseline_reason"] = record.get("reason", "")
            alert["baseline_has_poc"] = bool(record.get("has_poc"))
            alert["baseline_poc"] = record.get("poc", "")
            alert["baseline_entry_id"] = record.get("entry_id", "")
            alert["baseline_published"] = record.get("published", "none")
        else:
            alert["baseline_status"] = "unrecognized"
            alert.pop("baseline_classification", None)
            alert.pop("baseline_reason", None)
            alert.pop("baseline_has_poc", None)
            alert.pop("baseline_poc", None)
            alert.pop("baseline_entry_id", None)
            alert.pop("baseline_published", None)


def write_alert_list(version_dir, collection):
    directory = Path(version_dir) / "_alerts"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{safe_id(collection['repo'], 'repo')}.json"
    write_json(path, collection)
    return path


def _public_alert(alert):
    return {
        "iid": alert["iid"],
        "defect_id": alert["defect_id"],
        "defect_name": alert.get("defect_name") or "",
        "file_path": alert["file_path"],
        "function_name": alert["function_name"],
        "line": alert["line"],
        "description": alert.get("description") or "",
        "rule_id": alert.get("rule_id") or "",
        "source": alert.get("source") or "",
        "source_path": alert.get("source_path") or "",
        "tool": alert.get("tool") or "",
        "source_tool": alert.get("source_tool") or "",
        "external_id": alert.get("external_id") or "",
        "result_json": alert.get("result_json") or "",
        "sources": alert.get("sources") or [],
        "duplicate_count": alert.get("duplicate_count", 0),
        "baseline_status": alert.get("baseline_status") or "unrecognized",
    }


def _build_task(repo, repo_dir, collection, version_dir, update_version, tolerant, agent_name):
    task_dir = Path(version_dir) / "_agent" / safe_id(repo, "repo")
    task_dir.mkdir(parents=True, exist_ok=True)
    source_candidates = [
        repo_dir / "src" / f"{repo}-readonly",
        repo_dir / "src",
    ]
    source_path = next((p for p in source_candidates if p.is_dir()), repo_dir / "src")
    task_path = task_dir / "task.json"
    output_path = task_dir / "result.json"
    task = {
        "schema_version": 1,
        "repo": repo,
        "update_version": str(update_version),
        "tolerant": bool(tolerant),
        "agent": agent_name,
        "repo_path": str(Path(repo_dir).resolve()),
        "source_path": str(source_path.resolve()),
        "task_dir": str(task_dir.resolve()),
        "task_path": str(task_path.resolve()),
        "output_path": str(output_path.resolve()),
        "alerts": [_public_alert(alert) for alert in collection["alerts"]],
        "requirements": {
            "classification": ["triggered", "false_positive", "disputed"],
            "outermost_poc": True,
            "disputed_has_no_poc": True,
            "result_must_cover_all_iids": True,
        },
    }
    return task


def _resolve_artifact(value, bases):
    if value in (None, ""):
        return None
    path = Path(str(value))
    candidates = [path] if path.is_absolute() else [base / path for base in bases]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return candidates[0].resolve() if candidates else path.resolve()


def _validate_agent_results(raw, task, alerts):
    return agents.validate_agent_results(raw, task, alerts)


def _record_alert(alert):
    return {
        "defect_id": alert["defect_id"],
        "defect_name": alert.get("defect_name") or "",
        "file_path": alert["file_path"],
        "function_name": alert["function_name"],
        "line": alert["line"],
        "source": alert.get("source") or "",
        "source_tool": alert.get("source_tool") or "",
        "tool": alert.get("tool") or "",
        "result_json": alert.get("result_json") or "",
    }


def _analysis_alert(alert):
    value = _record_alert(alert)
    value.update({
        "iid": alert["iid"],
        "description": alert.get("description") or "",
        "rule_id": alert.get("rule_id") or "",
        "source_path": alert.get("source_path") or "",
        "sources": alert.get("sources") or [],
        "duplicate_count": alert.get("duplicate_count", 0),
    })
    return value


def _analysis_counts(records):
    processed = [r for r in records if r.get("processed_this_run")]
    return {
        "total": len(records),
        "processed_this_run": len(processed),
        "triggered": sum(1 for r in processed if r.get("classification") == "triggered"),
        "poc_available": sum(1 for r in processed if r.get("has_poc") or r.get("poc_source")),
        "disputed_no_poc": sum(1 for r in processed if r.get("classification") == "disputed"),
        "false_positive": sum(1 for r in processed if r.get("classification") == "false_positive"),
        "already_concluded": sum(1 for r in records if not r.get("processed_this_run")),
    }


def _analysis_compact(record):
    return {
        "iid": record["iid"],
        "defect_id": (record.get("alert") or {}).get("defect_id") or "",
        "file_path": (record.get("alert") or {}).get("file_path") or "",
        "function_name": (record.get("alert") or {}).get("function_name") or "",
        "line": (record.get("alert") or {}).get("line") or "",
        "processed_this_run": bool(record.get("processed_this_run")),
        "classification": record.get("classification") or "",
        "status": record.get("status") or "",
        "has_poc": bool(record.get("has_poc")),
        "poc": record.get("poc") or "",
        "poc_source": record.get("poc_source") or "",
        "published": record.get("published") or "none",
        "entry_id": record.get("entry_id") or "",
        "reason": record.get("reason") or "",
    }


def _build_analysis_records(alerts, results, baseline_updates, existing_baseline, task):
    records = []
    task = task or {}
    for alert in alerts:
        iid = alert["iid"]
        if iid in baseline_updates:
            record = baseline_updates[iid]
            result = results.get(iid) or {}
            records.append({
                "iid": iid,
                "alert": _analysis_alert(alert),
                "processed_this_run": True,
                "classification": record.get("classification") or "",
                "status": record.get("status") or "",
                "tolerant": record.get("tolerant"),
                "has_poc": bool(record.get("has_poc")),
                "poc": record.get("poc") or "",
                "poc_source": result.get("poc_path") or "",
                "patch_source": result.get("patch_path") or "",
                "reason": record.get("reason") or "",
                "published": record.get("published") or "none",
                "entry_id": record.get("entry_id") or "",
                "note": record.get("note") or "",
                "agent_result": result,
                "agent_task_path": task.get("task_path") or "",
                "agent_result_path": task.get("output_path") or "",
            })
        else:
            base = existing_baseline.get(iid) or {}
            records.append({
                "iid": iid,
                "alert": _analysis_alert(alert),
                "processed_this_run": False,
                "classification": base.get("classification") or "",
                "status": base.get("status") or "",
                "tolerant": base.get("tolerant"),
                "has_poc": bool(base.get("has_poc")),
                "poc": base.get("poc") or "",
                "poc_source": "",
                "patch_source": "",
                "reason": base.get("reason") or "",
                "published": base.get("published") or "none",
                "entry_id": base.get("entry_id") or "",
                "note": base.get("note") or "",
                "agent_result": base.get("agent_result"),
                "agent_task_path": base.get("agent_task_path") or "",
                "agent_result_path": base.get("agent_result_path") or "",
                "previous_analysis_path": base.get("analysis_path") or "",
            })
    return records


def _write_repo_analysis(version_dir, repo, update_version, records, status, error=""):
    analysis_dir = Path(version_dir) / "_analysis"
    analysis_dir.mkdir(parents=True, exist_ok=True)
    path = analysis_dir / f"{safe_id(repo, 'repo')}.json"
    payload = {
        "schema_version": 1,
        "repo": repo,
        "update_version": str(update_version),
        "status": status,
        "error": str(error or ""),
        "updated_at": now_iso(),
        "counts": _analysis_counts(records),
        "alerts": records,
    }
    write_json(path, payload)
    return path, payload


def _print_analysis(repo, records, analysis_path):
    print(f"[{repo}] 分析结果已保存: {analysis_path}", flush=True)
    for record in records:
        if not record.get("processed_this_run"):
            continue
        iid = record["iid"]
        alert = record.get("alert") or {}
        location = f"{alert.get('file_path', '')}:{alert.get('line', '')}"
        reason = record.get("reason") or "(empty)"
        classification = record.get("classification") or ""
        if classification == "triggered":
            poc = record.get("poc") or record.get("poc_source") or ""
            print(
                f"[{repo}] POC {iid} {location} poc={poc} reason={reason}",
                flush=True,
            )
        elif classification == "disputed":
            print(
                f"[{repo}] NO_POC/disputed {iid} {location} reason={reason}",
                flush=True,
            )
        elif classification == "false_positive":
            print(
                f"[{repo}] NO_POC/false_positive {iid} {location} reason={reason}",
                flush=True,
            )


def _write_analysis_summary(version_dir, report):
    analysis_dir = Path(version_dir) / "_analysis"
    if not analysis_dir.is_dir():
        return None
    lines = [
        f"# Agent 分析结果（版本 {report.get('update_version', '')}）",
        "",
    ]
    report_repos = {item.get("repo") for item in report.get("repos", [])}
    for path in sorted(analysis_dir.glob("*.json")):
        data = read_json(path)
        repo = data.get("repo") or path.stem
        if report_repos and repo not in report_repos:
            continue
        counts = data.get("counts") or {}
        status = data.get("status") or "unknown"
        lines.extend([
            f"## {repo}",
            "",
            f"- 状态: {status}",
            f"- 告警总数: {counts.get('total', 0)}",
            f"- 本轮处理: {counts.get('processed_this_run', 0)}",
            f"- 已生成 PoC (triggered): {counts.get('triggered', 0)}",
            f"- 无 PoC (disputed): {counts.get('disputed_no_poc', 0)}",
            f"- 明确误报 (false_positive): {counts.get('false_positive', 0)}",
            f"- 已有结论跳过: {counts.get('already_concluded', 0)}",
        ])
        if data.get("error"):
            lines.append(f"- 错误: {data.get('error')}")
        lines.append("")
        records = data.get("alerts") or []
        groups = [
            ("已生成 PoC (triggered)", lambda r: r.get("processed_this_run") and r.get("classification") == "triggered"),
            ("无 PoC：未确认/待确认 (disputed)", lambda r: r.get("processed_this_run") and r.get("classification") == "disputed"),
            ("无 PoC：明确误报 (false_positive)", lambda r: r.get("processed_this_run") and r.get("classification") == "false_positive"),
            ("已有结论（本次跳过）", lambda r: not r.get("processed_this_run")),
        ]
        for title, predicate in groups:
            items = [r for r in records if predicate(r)]
            if not items:
                continue
            lines.extend([f"### {title}", ""])
            for record in items:
                alert = record.get("alert") or {}
                location = f"{alert.get('file_path', '')}:{alert.get('line', '')}"
                iid = record.get("iid") or ""
                defect_id = alert.get("defect_id") or ""
                classification = record.get("classification") or ""
                reason = record.get("reason") or "(empty)"
                poc = record.get("poc") or record.get("poc_source") or ""
                if title.startswith("已生成 PoC"):
                    lines.append(f"- `{iid}` `{defect_id}` `{location}` — PoC: `{poc}` — {reason}")
                else:
                    lines.append(f"- `{iid}` `{defect_id}` `{location}` [{classification}] — {reason}")
            lines.append("")
    summary_path = analysis_dir / "summary.md"
    summary_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8", newline="\n")
    return summary_path


def _apply_valid_entry(txn, repo_dir, catalog, alert, result, classification,
                       tolerant, update_version, summary):
    iid = alert["iid"]
    local_id = safe_id(
        result.get("local_id") or f"upd-{iid[:16]}", "local_id"
    )
    if classification == "triggered":
        case_meta = result.get("case") if isinstance(result.get("case"), dict) else {}
        fix_commit = str(result.get("fix_commit") or case_meta.get("fix_commit") or "").strip()
        planned_poc = f"pocs/{local_id}/poc"
        entry = repository.build_entry(
            alert, result, classification, tolerant, update_version, local_id,
            planned_poc, "",
        )
        action, entry_id = repository.upsert_catalog_entry(catalog, entry)
        if action == "duplicate":
            summary["duplicates"] += 1
            summary["duplicate_ids"].append(entry_id)
            return action, entry_id, "", False
        poc_rel = repository.write_poc(txn, repo_dir, local_id, result["poc_path"])
        patch_rel = ""
        if result.get("patch_path"):
            patch_rel = repository.write_patch(txn, repo_dir, local_id, result["patch_path"], fix_commit)
        entry["origin"]["poc"] = poc_rel
        entry["origin"]["has_poc"] = True
        entry["patch"] = patch_rel
        entry["origin"]["patch"] = patch_rel
        # Re-upsert so origin/poc/patch are exact in the catalog.
        repository.upsert_catalog_entry(catalog, entry)
        crash_type = entry["type"]["crash_type"]
        case = entry["origin"].get("case") or {}
        repository.write_case_row(
            txn, repo_dir, local_id,
            case.get("decoder") or result.get("decoder") or "unknown",
            case.get("sanitizer") or result.get("sanitizer") or "undefined",
            case.get("alert") or result.get("alert") or crash_type,
            case.get("expect_frame") or alert["function_name"],
            poc_rel, patch_rel, fix_commit,
        )
        if patch_rel:
            patch_files = None
            if entry.get("locations"):
                files = []
                for loc in list(entry["locations"].get("flaws") or []) + [entry["locations"].get("sink") or {}]:
                    if isinstance(loc, dict) and loc.get("file") and loc["file"] not in files:
                        files.append(loc["file"])
                patch_files = files
            repository.update_patch_index(txn, repo_dir, fix_commit, local_id, patch_files)
        summary["pocs_written"] += 1
        summary["cases_written"] += 1
        summary["entries_added" if action == "added" else "entries_updated"] += 1
        return action, entry_id, poc_rel, True

    # disputed (valid only in tolerant mode): no PoC, mark in vulnerabilities.json
    entry = repository.build_entry(
        alert, result, classification, tolerant, update_version, local_id, "", ""
    )
    action, entry_id = repository.upsert_catalog_entry(catalog, entry)
    if action == "duplicate":
        summary["duplicates"] += 1
        summary["duplicate_ids"].append(entry_id)
        return action, entry_id, "", False
    summary["entries_added" if action == "added" else "entries_updated"] += 1
    summary["disputed_entries"] += 1
    return action, entry_id, "", True


def _default_repo_summary(repo, collection, baseline):
    repo_map = baseline.get("repos", {}).get(repo, {})
    valid = invalid = unrecognized = 0
    for alert in collection["alerts"]:
        status = _existing_status(repo_map.get(alert["iid"]))
        if status == "valid":
            valid += 1
        elif status == "invalid":
            invalid += 1
        else:
            unrecognized += 1
    return {
        "repo": repo,
        "total_alerts": len(collection["alerts"]),
        "raw_alert_count": collection.get("raw_alert_count", len(collection["alerts"])),
        "already_valid": valid,
        "already_invalid": invalid,
        "unrecognized": unrecognized,
        "to_process": unrecognized,
        "agent_results": {"triggered": 0, "false_positive": 0, "disputed": 0},
        "tolerant": None,
        "valid_count": 0,
        "invalid_count": 0,
        "updated_alerts": 0,
        "baseline_updated": 0,
        "published": {
            "entries_added": 0,
            "entries_updated": 0,
            "entries_total": 0,
            "pocs_written": 0,
            "cases_written": 0,
            "disputed_entries": 0,
            "duplicates": 0,
            "duplicate_ids": [],
        },
        "verification": {"status": "skipped", "reason": "no unrecognized alerts"},
        "image": None,
        "manifest_changed": False,
        "version_snapshot": "",
        "status": "ok",
    }


def _process_repo(collection, baseline, repo_dir, target_root, update_version,
                  version_dir, tolerant, agent_name, options, verify_timeout,
                  image_build_timeout=7200, docker_build_args=None):
    repo = collection["repo"]
    summary = _default_repo_summary(repo, collection, baseline)
    alerts = collection["alerts"]
    repo_map = baseline.get("repos", {}).get(repo, {})
    to_process = [
        alert for alert in alerts if not _existing_status(repo_map.get(alert["iid"]))
    ]
    summary["to_process"] = len(to_process)
    summary["updated_alerts"] = len(to_process)
    summary["tolerant"] = bool(tolerant)

    print(
        f"正在处理仓库 {repo}: 共 {len(alerts)} 条告警，待处理 {len(to_process)} 条 "
        f"(已有效 {summary['already_valid']}，已无效/误报 {summary['already_invalid']}，"
        f"未识别 {summary['unrecognized']})",
        flush=True,
    )

    results = {}
    task = None
    analysis_records = []
    analysis_path = Path(version_dir) / "_analysis" / f"{safe_id(repo, 'repo')}.json"
    if to_process:
        task = _build_task(
            repo, repo_dir, {**collection, "alerts": to_process},
            version_dir, update_version, tolerant, agent_name,
        )
        raw = agents.run_agent(agent_name, task, options)
        results = _validate_agent_results(raw, task, to_process)
        counts = {"triggered": 0, "false_positive": 0, "disputed": 0}
        for alert in to_process:
            counts[results[alert["iid"]]["classification"]] += 1
        summary["agent_results"] = counts
        print(
            f"[{repo}] agent 结果: triggered={counts['triggered']} "
            f"false_positive={counts['false_positive']} disputed={counts['disputed']}",
            flush=True,
        )

    txn = repository.FileTransaction(repo_dir)
    baseline_updates = {}
    try:
        catalog, catalog_path = repository.load_catalog(repo_dir)
        catalog_changed = False
        published = summary["published"]

        for alert in to_process:
            result = results[alert["iid"]]
            classification = result["classification"]
            valid = classification == "triggered" or (classification == "disputed" and tolerant)
            record = {
                "iid": alert["iid"],
                "repo": repo,
                "alert": _record_alert(alert),
                "classification": classification,
                "status": "valid" if valid else "invalid",
                "tolerant": bool(tolerant),
                "reason": result.get("reason") or "",
                "update_version": str(update_version),
                "updated_at": now_iso(),
                "entry_id": "",
                "published": "none",
                "has_poc": False,
                "poc": "",
                "disputed": classification == "disputed",
                "agent_task_path": task["task_path"] if task else "",
                "agent_result_path": task["output_path"] if task else "",
                "analysis_path": str(analysis_path),
                "agent_result": result,
            }
            if valid:
                action, entry_id, poc_rel, published_changed = _apply_valid_entry(
                    txn, repo_dir, catalog, alert, result, classification,
                    tolerant, update_version, published,
                )
                catalog_changed = True
                record["entry_id"] = entry_id
                record["published"] = action
                record["has_poc"] = bool(poc_rel)
                record["poc"] = poc_rel
                if action == "duplicate":
                    record["note"] = "already-in-catalog"
                record["published_changed"] = published_changed
            baseline_updates[alert["iid"]] = record

        if catalog_changed:
            txn.write_json(catalog_path, catalog)
        summary["published"]["entries_total"] = (
            published["entries_added"] + published["entries_updated"]
        )
        summary["valid_count"] = sum(
            1 for record in baseline_updates.values() if record["status"] == "valid"
        )
        summary["invalid_count"] = sum(
            1 for record in baseline_updates.values() if record["status"] == "invalid"
        )
        summary["baseline_updated"] = len(baseline_updates)
        summary["tolerant"] = bool(tolerant)

        # Persist agent analysis before verification so even a rollback/failure
        # keeps the per-alert classification and the explicit no-PoC reasons.
        analysis_records = _build_analysis_records(
            alerts, results, baseline_updates, repo_map, task
        )
        analysis_path, analysis_payload = _write_repo_analysis(
            version_dir, repo, update_version, analysis_records, "processing"
        )
        summary["analysis"] = {
            "path": str(analysis_path),
            "status": "processing",
            "summary": analysis_payload["counts"],
            "alerts": [_analysis_compact(record) for record in analysis_records],
        }
        _print_analysis(repo, analysis_records, analysis_path)

        summary["image"] = repository.repair_image(repo_dir, txn)
        summary["manifest_changed"] = repository.refresh_manifest(repo_dir, txn)

        triggered_published = sum(
            1 for record in baseline_updates.values()
            if record["status"] == "valid" and record["classification"] == "triggered"
            and record.get("published_changed")
        )
        if triggered_published:
            report_dir = Path(version_dir) / "_reports" / repo
            verification_result = verification.run_repo_verification(
                repo_dir, repo, report_dir,
                timeout=verify_timeout,
                build_timeout=image_build_timeout,
                update_version=update_version,
                build_args=docker_build_args,
            )
            summary["verification"] = verification_result
            if not verification_result["passed"]:
                details = []
                image_build = verification_result.get("image_build") or {}
                if image_build.get("status") not in (None, "pass"):
                    details.append(
                        f"image_build={image_build.get('status')}: "
                        f"{image_build.get('error') or ''}".strip()
                    )
                for key in ("verify_all", "verify_one_by_one"):
                    item = verification_result.get(key) or {}
                    if item.get("status") != "pass":
                        details.append(f"{key}={item.get('status')}: {item.get('error') or ''}".strip())
                raise BenchError(
                    f"{repo}: verification failed ({'; '.join(details)}); repository changes rolled back"
                )
            print(
                f"[{repo}] 镜像构建 + 容器内 verify-all / verify-one-by-one 通过 "
                f"({verification_result.get('image')})",
                flush=True,
            )
        else:
            summary["verification"] = {
                "status": "skipped",
                "reason": "no triggered PoC refreshed in this run",
            }

        # Mirror the refreshed repository to update_version only after verification.
        snapshot = Path(version_dir) / Path(repo_dir).name
        repository.sync_version_snapshot(repo_dir, snapshot)
        summary["version_snapshot"] = str(snapshot)
        txn.commit()

        # Merge baseline only after the whole repo refresh succeeded.
        repo_baseline = baseline["repos"].setdefault(repo, {})
        repo_baseline.update(baseline_updates)
        annotate_alerts_with_baseline(collection, baseline)
        final_path, final_payload = _write_repo_analysis(
            version_dir, repo, update_version, analysis_records, "ok"
        )
        summary["analysis"] = {
            "path": str(final_path),
            "status": "ok",
            "summary": final_payload["counts"],
            "alerts": [_analysis_compact(record) for record in analysis_records],
        }
        return summary
    except Exception as exc:
        txn.restore()
        failed_records = analysis_records
        if not failed_records and results:
            try:
                failed_records = _build_analysis_records(
                    alerts, results, baseline_updates, repo_map, task
                )
            except Exception:
                failed_records = []
        if failed_records:
            _write_repo_analysis(
                version_dir, repo, update_version, failed_records, "failed", str(exc)
            )
        raise


def _format_duration(seconds):
    seconds = max(0.0, float(seconds or 0.0))
    if seconds < 60:
        return f"{seconds:.2f}s"
    minutes, remainder = divmod(seconds, 60)
    if minutes < 60:
        return f"{int(minutes)}m {remainder:.1f}s"
    hours, minutes = divmod(int(minutes), 60)
    return f"{hours}h {minutes}m {remainder:.0f}s"


def _print_summary(report):
    print("=== 更新结果 ===", flush=True)
    for item in report.get("repos", []):
        timing = (
            f"完成时间 {item.get('finished_at', '-')} "
            f"耗时 {_format_duration(item.get('duration_seconds', 0))}"
        )
        if item.get("status") != "ok":
            print(
                f"{item.get('repo')}: FAILED - {item.get('error', '')} ({timing})",
                flush=True,
            )
            continue
        published = item.get("published") or {}
        verification_info = item.get("verification") or {}
        print(
            f"{item['repo']}: 总告警 {item['total_alerts']}，更新告警 {item['to_process']}"
            f"（有效 {item['valid_count']}，无效 {item['invalid_count']}），"
            f"刷新条目 {published.get('entries_total', 0)} "
            f"(新增 {published.get('entries_added', 0)}，更新 {published.get('entries_updated', 0)}，"
            f"争议标记 {published.get('disputed_entries', 0)})，"
            f"PoC {published.get('pocs_written', 0)}，"
            f"验证 {verification_info.get('status', 'unknown')}，"
            f"{timing}",
            flush=True,
        )
    for item in report.get("skipped_repos", []):
        print(
            f"{item['repo']}: 跳过（target latest_data 中没有对应漏洞仓）"
            f" 完成时间 {item.get('finished_at', '-')}"
            f" 耗时 {_format_duration(item.get('duration_seconds', 0))}",
            flush=True,
        )


def run_update(source_dir, update_version, target_dir, tolerant, agent="icode",
               mock_results=None, agent_profile="Code", agent_model=None,
               agent_timeout=3600, verify_timeout=7200, image_build_timeout=7200,
               docker_build_args=None):
    source_dir = Path(source_dir).resolve()
    target_dir = Path(target_dir).resolve()
    update_version = str(update_version)
    latest_root = target_dir / "latest_data"
    require(latest_root.is_dir(), f"Target latest_data directory not found: {latest_root}")
    version_dir = target_dir / update_version
    version_dir.mkdir(parents=True, exist_ok=True)
    require(
        agent in ("icode", "mock"),
        f"Unsupported agent {agent!r}; supported: icode, mock",
    )
    if agent == "mock":
        require(mock_results, "--mock-results is required when --agent mock is used")

    collections = collect_alerts(source_dir, update_version)
    baseline = load_baseline(target_dir)
    target_repos = repository.find_target_repos(latest_root)

    # Persist every repo's alert list as early as possible.
    for repo, collection in collections.items():
        annotate_alerts_with_baseline(collection, baseline)
        write_alert_list(version_dir, collection)

    report = {
        "schema_version": 1,
        "source_dir": str(source_dir),
        "update_version": update_version,
        "target_dir": str(target_dir),
        "tolerant": bool(tolerant),
        "agent": agent,
        "repos": [],
        "skipped_repos": [],
        "errors": [],
        "generated_at": now_iso(),
    }
    options = {
        "mock_results": str(Path(mock_results).resolve()) if mock_results else None,
        "agent_profile": agent_profile,
        "agent_model": agent_model,
        "agent_timeout": agent_timeout,
    }

    for repo in sorted(collections):
        collection = collections[repo]
        repo_dir = target_repos.get(repo)
        repo_started_at = now_iso()
        repo_started_monotonic = time.monotonic()
        if repo_dir is None:
            finished_at = now_iso()
            duration_seconds = round(time.monotonic() - repo_started_monotonic, 3)
            report["skipped_repos"].append({
                "repo": repo,
                "alerts": len(collection["alerts"]),
                "reason": "no matching *-vul repo under target_dir/latest_data",
                "started_at": repo_started_at,
                "finished_at": finished_at,
                "duration_seconds": duration_seconds,
            })
            print(
                f"跳过仓库 {repo}: 共 {len(collection['alerts'])} 条告警，"
                f"latest_data 中没有对应的漏洞仓 "
                f"完成时间={finished_at} 耗时={_format_duration(duration_seconds)}",
                flush=True,
            )
            continue
        try:
            summary = _process_repo(
                collection, baseline, repo_dir, target_dir, update_version,
                version_dir, tolerant, agent, options, verify_timeout,
                image_build_timeout, docker_build_args,
            )
            finished_at = now_iso()
            duration_seconds = round(time.monotonic() - repo_started_monotonic, 3)
            summary["started_at"] = repo_started_at
            summary["finished_at"] = finished_at
            summary["duration_seconds"] = duration_seconds
            report["repos"].append(summary)
            print(
                f"[{repo}] 处理完成 完成时间={finished_at} "
                f"耗时={_format_duration(duration_seconds)}",
                flush=True,
            )
        except Exception as exc:
            # Roll back local alert annotations too; baseline file was not changed.
            finished_at = now_iso()
            duration_seconds = round(time.monotonic() - repo_started_monotonic, 3)
            error_item = _default_repo_summary(repo, collection, baseline)
            error_item["status"] = "failed"
            error_item["error"] = str(exc)
            error_item["started_at"] = repo_started_at
            error_item["finished_at"] = finished_at
            error_item["duration_seconds"] = duration_seconds
            analysis_path = (
                version_dir / "_analysis" / f"{safe_id(repo, 'repo')}.json"
            )
            if analysis_path.is_file():
                data = read_json(analysis_path)
                error_item["analysis"] = {
                    "path": str(analysis_path),
                    "status": data.get("status") or "failed",
                    "summary": data.get("counts") or {},
                    "alerts": [
                        _analysis_compact(record)
                        for record in (data.get("alerts") or [])
                    ],
                }
            report["repos"].append(error_item)
            report["errors"].append({"repo": repo, "error": str(exc)})
            print(
                f"[{repo}] 处理失败 完成时间={finished_at} "
                f"耗时={_format_duration(duration_seconds)}: {exc}",
                flush=True,
            )
        # Rewrite alert list to reflect the final baseline state (or unchanged on failure).
        annotate_alerts_with_baseline(collection, baseline)
        write_alert_list(version_dir, collection)

    report["finished_at"] = now_iso()
    analysis_summary = _write_analysis_summary(version_dir, report)
    report["analysis_summary"] = str(analysis_summary) if analysis_summary else ""
    save_baseline(target_dir, baseline, version_dir)
    write_json(version_dir / "_update-report.json", report)
    _print_summary(report)
    if analysis_summary:
        print(f"分析汇总: {analysis_summary}", flush=True)
    return report
