"""Build the repository image and run verification inside that container."""

import json
import os
import re
import shlex
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from common import BenchError, digest, require


def find_docker():
    explicit = os.environ.get("BENCH_DOCKER")
    if explicit and Path(explicit).is_file():
        return str(explicit)
    which = shutil.which("docker")
    if not which:
        raise BenchError("docker not found; image-based verification requires Docker")
    return which


def _run_version():
    docker = find_docker()
    try:
        completed = subprocess.run(
            [docker, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except Exception as exc:
        raise BenchError(f"cannot run docker: {exc}") from exc
    require(
        completed.returncode == 0 and completed.stdout.strip(),
        f"docker daemon is not available: {(completed.stderr or completed.stdout).strip()[:500]}",
    )
    return docker, completed.stdout.strip()


def _tag_part(value):
    text = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value)).strip("-._")
    return text or "repo"


def _image_tag(repo_dir, repo, update_version):
    path_hash = digest(str(Path(repo_dir).resolve()))[:8]
    return (
        f"bench-data-evo-verify-{_tag_part(repo).lower()}:"
        f"{_tag_part(update_version)}-{path_hash}"
    )


def _format_command(command):
    if os.name == "nt":
        return subprocess.list2cmdline(command)
    return shlex.join(command)


def _write_log(log_path, command, returncode, duration, stdout, stderr):
    log_path.write_text(
        f"command: {_format_command(command)}\nreturncode: {returncode}\n"
        f"duration_sec: {duration}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n",
        encoding="utf-8",
        newline="\n",
    )


DOWNLOAD_FAILURE_MARKERS = (
    "curl: (6)",
    "curl: (7)",
    "curl: (18)",
    "curl: (28)",
    "curl: (35)",
    "curl: (52)",
    "curl: (56)",
    "curl: (92)",
    "ssl_read",
    "unexpected eof while reading",
    "ssl routines",
    "connection timed out",
    "connection reset",
    "connection refused",
    "could not resolve host",
    "temporary failure resolving",
    "failed to connect",
    "network is unreachable",
    "tls handshake timeout",
    "unable to fetch",
    "failed to fetch",
    "download failed",
)


def looks_like_download_failure(text):
    """Return True when docker build failed due to dependency network/download errors."""
    lowered = str(text or "").lower()
    return any(marker in lowered for marker in DOWNLOAD_FAILURE_MARKERS)


ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
CLEAN_CASE = re.compile(r"\bCLEAN\s+([A-Za-z0-9._-]+)\b")
FAIL_CASE = re.compile(r"\bFAIL\s+([A-Za-z0-9._-]+)\b")
ERROR_VERDICT = re.compile(r"^\s*ERROR\s+([A-Za-z0-9._-]+)\b", re.MULTILINE)


def _read_text(path):
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


def _report_rows(item):
    report = item.get("report") if isinstance(item, dict) else None
    if not isinstance(report, dict) or not report.get("path"):
        return []
    text = _read_text(report["path"])
    if not text:
        return []
    try:
        data = json.loads(text)
    except Exception:
        return []
    rows = data.get("results") if isinstance(data, dict) else None
    return rows if isinstance(rows, list) else []


def failed_case_ids(result):
    """Extract per-case failing local ids from verification logs/reports.

    verify-all: a ``CLEAN`` case means the PoC no longer triggers.
    verify-one-by-one: a ``FAIL`` case means the patch attribution failed.
    """
    if not isinstance(result, dict):
        return []
    failed = set()
    verify_all = result.get("verify_all") or {}
    one_by_one = result.get("verify_one_by_one") or {}
    image_build = result.get("image_build") or {}

    # JSON reports (verify.sh stores pass=true for CLEAN/no-crash cases;
    # verify-one-by-one.sh stores pass=false for failed patch attribution).
    for row in _report_rows(verify_all):
        if not isinstance(row, dict) or not row.get("poc"):
            continue
        if row.get("pass") is True or str(row.get("status") or "").upper() in (
            "CLEAN", "ERROR",
        ):
            failed.add(str(row["poc"]))
    for row in _report_rows(one_by_one):
        if not isinstance(row, dict) or not row.get("poc"):
            continue
        status = str(row.get("status") or "").upper()
        if row.get("pass") is False or status in ("CRASH", "ERROR"):
            failed.add(str(row["poc"]))

    # Container/build logs, which may exist even when the JSON report was not
    # written (e.g. verify.sh is executed inside a Dockerfile RUN step).
    for path in (image_build.get("log"), verify_all.get("log")):
        text = ANSI_ESCAPE.sub("", _read_text(path))
        for match in CLEAN_CASE.finditer(text):
            failed.add(match.group(1))
        for match in ERROR_VERDICT.finditer(text):
            failed.add(match.group(1))
    one_text = ANSI_ESCAPE.sub("", _read_text(one_by_one.get("log")))
    for match in FAIL_CASE.finditer(one_text):
        failed.add(match.group(1))
    for match in ERROR_VERDICT.finditer(one_text):
        failed.add(match.group(1))
    return sorted(failed)


def _docker_build(repo_dir, repo, report_dir, tag, timeout, build_args=None):
    dockerfile = repo_dir / "image" / "Dockerfile"
    require(
        dockerfile.is_file(),
        f"{repo}: missing image/Dockerfile for image-based verification",
    )
    docker = find_docker()
    command = [
        docker, "build",
        "-f", str(dockerfile),
        "-t", tag,
    ]
    for build_arg in build_args or []:
        command.extend(["--build-arg", str(build_arg)])
    command.append(str(repo_dir))
    log_path = report_dir / "docker-build.log"
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            cwd=repo_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        duration = round(time.monotonic() - started, 3)
        _write_log(
            log_path, command, f"TIMEOUT({timeout}s)", duration,
            exc.stdout or "", exc.stderr or "",
        )
        return {
            "status": "fail",
            "image": tag,
            "log": str(log_path),
            "duration_sec": duration,
            "error": f"docker build timeout after {timeout}s",
        }
    duration = round(time.monotonic() - started, 3)
    _write_log(
        log_path, command, completed.returncode, duration,
        completed.stdout, completed.stderr,
    )
    result = {
        "status": "pass" if completed.returncode == 0 else "fail",
        "image": tag,
        "log": str(log_path),
        "duration_sec": duration,
    }
    if completed.returncode != 0:
        combined_output = (completed.stderr or "") + "\n" + (completed.stdout or "")
        if looks_like_download_failure(combined_output):
            result["failure_kind"] = "download"
        else:
            result["failure_kind"] = "build"
        result["error"] = (
            (completed.stderr or completed.stdout or "docker build failed").strip()[-3000:]
        )
    return result


def _script_command(script_names, report_mount="/reports"):
    names = " ".join(script_names)
    return (
        "set -e; "
        f"for s in {names}; do "
        "  if command -v \"$s\" >/dev/null 2>&1; then "
        f"    exec bash \"$(command -v \"$s\")\" --report {report_mount}; "
        "  fi; "
        "  for d in /opt/ffdt /opt/imdt /opt/*; do "
        "    if [ -f \"$d/$s\" ]; then "
        f"      exec bash \"$d/$s\" --report {report_mount}; "
        "    fi; "
        "  done; "
        "done; "
        "echo 'missing verification script in image' >&2; exit 127"
    )


def _container_run(docker, image, repo_dir, report_dir, log_prefix, script_names,
                   timeout, run_args):
    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    container_name = f"bench-verify-{log_prefix}-{uuid.uuid4().hex[:8]}"
    command = [
        docker, "run", "--rm",
        "--name", container_name,
        *run_args,
        "-v", f"{report_dir.resolve()}:/reports",
        image,
        "bash", "-lc", _script_command(script_names),
    ]
    log_path = report_dir / f"{log_prefix}.log"
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        duration = round(time.monotonic() - started, 3)
        try:
            subprocess.run(
                [docker, "rm", "-f", container_name],
                capture_output=True, text=True, timeout=30,
            )
        except Exception:
            pass
        _write_log(
            log_path, command, f"TIMEOUT({timeout}s)", duration,
            exc.stdout or "", exc.stderr or "",
        )
        return {
            "status": "fail",
            "runner": "docker",
            "image": image,
            "script": script_names[0],
            "returncode": None,
            "log": str(log_path),
            "duration_sec": duration,
            "error": f"container timeout after {timeout}s",
        }
    duration = round(time.monotonic() - started, 3)
    _write_log(
        log_path, command, completed.returncode, duration,
        completed.stdout, completed.stderr,
    )
    result = {
        "status": "pass" if completed.returncode == 0 else "fail",
        "runner": "docker",
        "image": image,
        "script": script_names[0],
        "returncode": completed.returncode,
        "log": str(log_path),
        "duration_sec": duration,
    }
    if completed.returncode != 0:
        result["error"] = (
            (completed.stderr or completed.stdout or "container verification failed").strip()[-3000:]
        )
    return result


def _load_report_summary(path):
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"path": str(path), "error": f"invalid JSON: {exc}"}
    if not isinstance(data, dict):
        return {"path": str(path)}
    return {
        "path": str(path),
        "pass": data.get("pass"),
        "fail": data.get("fail"),
        "results": len(data.get("results") or []),
    }


def _run_args(repo_dir):
    dockerfile = Path(repo_dir) / "image" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8", errors="replace") if dockerfile.is_file() else ""
    args = []
    if re.search(r"seccomp[= ]unconfined", text):
        args.extend(["--security-opt", "seccomp=unconfined"])
    return args


def run_repo_verification(repo_dir, repo, report_dir, timeout=86400,
                          build_timeout=7200, update_version="current",
                          build_args=None):
    """Build image/Dockerfile and run verify-all + verify-one-by-one in it."""
    repo_dir = Path(repo_dir).resolve()
    report_dir = Path(report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    for stale in ("verify.json", "verify-one-by-one.json"):
        path = report_dir / stale
        if path.is_file():
            path.unlink()

    require(
        (repo_dir / "image" / "Dockerfile").is_file(),
        f"{repo}: missing image/Dockerfile for image-based verification",
    )

    docker, daemon_version = _run_version()
    tag = _image_tag(repo_dir, repo, update_version)
    image_result = _docker_build(
        repo_dir, repo, report_dir, tag, build_timeout, build_args=build_args
    )
    if image_result["status"] != "pass":
        skipped = {
            "status": "skipped",
            "runner": "docker",
            "image": tag,
            "error": "image build failed",
        }
        failure = {
            "status": "fail",
            "runner": "docker",
            "docker_version": daemon_version,
            "image_build": image_result,
            "verify_all": dict(skipped),
            "verify_one_by_one": dict(skipped),
            "passed": False,
        }
        failure["failure_kind"] = image_result.get("failure_kind") or "build"
        if failure["failure_kind"] == "download":
            failure["error"] = (
                "image build failed while downloading dependencies: "
                + str(image_result.get("error") or "")[-1000:]
            )
        return failure

    run_args = _run_args(repo_dir)
    verify_all = _container_run(
        docker, tag, repo_dir, report_dir, "verify-all",
        ["verify-all.sh", "verify.sh"], timeout, run_args,
    )
    one_by_one = _container_run(
        docker, tag, repo_dir, report_dir, "verify-one-by-one",
        ["verify-one-by-one.sh"], timeout, run_args,
    )
    verify_all["report"] = _load_report_summary(report_dir / "verify.json")
    one_by_one["report"] = _load_report_summary(report_dir / "verify-one-by-one.json")
    passed = verify_all["status"] == "pass" and one_by_one["status"] == "pass"
    return {
        "status": "pass" if passed else "fail",
        "runner": "docker",
        "docker_version": daemon_version,
        "image_build": image_result,
        "image": tag,
        "verify_all": verify_all,
        "verify_one_by_one": one_by_one,
        "passed": passed,
    }
