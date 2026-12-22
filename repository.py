"""Vulnerability repository mutations used by the version update pipeline."""

import json
import os
import re
import shutil
import stat
import uuid
from pathlib import Path

from common import BenchError, line_value, read_json, require, safe_id, file_sha256, digest, write_json

CWE_BY_TYPE = {
    "memoryleak": ("CWE-401", "Missing Release of Memory after Effective Lifetime", "base"),
    "integeroverflow": ("CWE-190", "Integer Overflow or Wraparound", "base"),
    "arrayindexoutofbounds": ("CWE-129", "Improper Validation of Array Index", "variant"),
    "destinationbufferaccesswithincorrectlengthvalue": (
        "CWE-805", "Buffer Access with Incorrect Length Value", "base"
    ),
    "memoryallocfreemismatch": ("CWE-762", "Mismatched Memory Management Routines", "base"),
    "accessofuninitializedpointer": ("CWE-824", "Access of Uninitialized Pointer", "base"),
    "unsafememfunc": ("CWE-120", "Buffer Copy without Checking Size of Input", "base"),
    "nullptrderef": ("CWE-476", "NULL Pointer Dereference", "base"),
    "uncheckedloopcondition": ("CWE-835", "Loop with Unreachable Exit Condition", "base"),
    "outofbounds": ("CWE-787", "Out-of-bounds Write", "base"),
    "bufferoverflow": ("CWE-120", "Buffer Copy without Checking Size of Input", "base"),
    "useafterfree": ("CWE-416", "Use After Free", "base"),
    "dividebyzero": ("CWE-369", "Divide By Zero", "base"),
    "整数溢出": ("CWE-190", "Integer Overflow or Wraparound", "base"),
    "除0错误": ("CWE-369", "Divide By Zero", "base"),
    "数组索引越界": ("CWE-129", "Improper Validation of Array Index", "variant"),
    "内存泄漏": ("CWE-401", "Missing Release of Memory after Effective Lifetime", "base"),
    "空指针解引用": ("CWE-476", "NULL Pointer Dereference", "base"),
    "内存操作函数的源缓冲区访问长度设置不正确": (
        "CWE-805", "Buffer Access with Incorrect Length Value", "base"
    ),
    "内存操作函数的目的缓冲区访问长度设置不正确": (
        "CWE-805", "Buffer Access with Incorrect Length Value", "base"
    ),
    "访问未初始化的指针": ("CWE-824", "Access of Uninitialized Pointer", "base"),
    "内存的申请和释放函数未配对": (
        "CWE-762", "Mismatched Memory Management Routines", "base"
    ),
    "未受认可的内存安全函数": (
        "CWE-120", "Buffer Copy without Checking Size of Input", "base"
    ),
    "未正确验证循环条件": ("CWE-835", "Loop with Unreachable Exit Condition", "base"),
    "访问已释放内存": ("CWE-416", "Use After Free", "base"),
    "释放未在缓冲区起始处的指针": (
        "CWE-761", "Free of Pointer not at Start of Buffer", "base"
    ),
    "指针偏移量超出范围": (
        "CWE-823", "Use of Out-of-range Pointer Offset", "base"
    ),
    "在多线程上下文中对共享数据的非同步访问": (
        "CWE-362", "Concurrent Execution using Shared Resource with Improper Synchronization", "base"
    ),
    "检查时间与使用时间(toctou)的竞争条件": (
        "CWE-367", "Time-of-check Time-of-use (TOCTOU) Race Condition", "base"
    ),
}
DEFAULT_CWE = ("CWE-20", "Improper Input Validation", "base")
MANIFEST_ROW = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*(\d+)\s*\|\s*`([0-9a-fA-F]{64})`\s*\|\s*$")
MANIFEST_TOTAL = re.compile(r"^\|\s*源码目录之外的现有文件\s*\|\s*(\d+)\s*个\s*\|\s*(\d+)\s*\|\s*$")


def cwe_for(defect_name=None, rule_id=None):
    for key in (defect_name, rule_id):
        text = str(key or "").strip()
        if not text:
            continue
        found = CWE_BY_TYPE.get(text.lower()) or CWE_BY_TYPE.get(text)
        if found:
            return {"id": found[0], "name": found[1], "type": found[2]}
    cwe_id, name, kind = DEFAULT_CWE
    return {"id": cwe_id, "name": name, "type": kind}


class FileTransaction:
    """Remember modified files so a failed repo refresh can be rolled back."""

    def __init__(self, root):
        self.root = Path(root)
        self._backup = {}
        self._dir_backups = {}

    def backup(self, path):
        path = Path(path)
        key = str(path)
        if key in self._backup:
            return
        self._backup[key] = path.read_bytes() if path.is_file() else None

    def backup_tree(self, directory):
        """Remember all files currently in a directory, including new-file cleanup."""
        directory = Path(directory)
        if not directory.is_dir():
            return
        key = str(directory)
        if key in self._dir_backups:
            return
        files = {}
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                files[str(path)] = True
                self.backup(path)
        self._dir_backups[key] = files

    def write_text(self, path, text):
        path = Path(path)
        self.backup(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    def write_json(self, path, value):
        self.write_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")

    def copy_file(self, source, path):
        source = Path(source)
        path = Path(path)
        self.backup(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, path)

    def restore(self):
        for key, data in self._backup.items():
            path = Path(key)
            if data is None:
                if path.is_file():
                    path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        for key, files in self._dir_backups.items():
            root = Path(key)
            if not root.is_dir():
                continue
            for path in sorted(root.rglob("*"), reverse=True):
                if path.is_file() and str(path) not in files:
                    path.unlink()
            for path in sorted(root.rglob("*"), reverse=True):
                if path.is_dir():
                    try:
                        path.rmdir()
                    except OSError:
                        pass
        self._backup = {}
        self._dir_backups = {}

    def commit(self):
        self._backup = {}
        self._dir_backups = {}


def repo_key_from_dir(path):
    name = Path(path).name
    return name[:-4] if name.endswith("-vul") else name


def find_target_repos(latest_root):
    latest_root = Path(latest_root)
    result = {}
    if not latest_root.is_dir():
        return result
    for child in sorted(latest_root.iterdir(), key=lambda p: p.name):
        if not child.is_dir():
            continue
        if (child / "payload" / "vulnerabilities.json").is_file():
            result[repo_key_from_dir(child)] = child
    return result


def _loc_key(location):
    if not isinstance(location, dict):
        return None
    return (
        str(location.get("file") or "").replace("\\", "/"),
        str(location.get("line") or ""),
        str(location.get("function") or ""),
    )


def _catalog_positions(catalog):
    positions = {}
    for entry in catalog.get("vulnerabilities", []):
        locations = entry.get("locations") or {}
        sink = locations.get("sink") or {}
        key = _loc_key(sink)
        if key:
            positions.setdefault(key, entry.get("id"))
        for loc in locations.get("flaws") or []:
            key = _loc_key(loc)
            if key:
                positions.setdefault(key, entry.get("id"))
    return positions


def build_entry(alert, result, classification, tolerant, update_version, local_id,
                poc_rel, patch_rel):
    meta = result.get("entry") if isinstance(result.get("entry"), dict) else {}
    case_meta = result.get("case") if isinstance(result.get("case"), dict) else {}

    def pick(key, default=None):
        if key in meta and meta[key] not in (None, ""):
            return meta[key]
        if key in case_meta and case_meta[key] not in (None, ""):
            return case_meta[key]
        if key in result and result[key] not in (None, ""):
            return result[key]
        return default

    crash_type = str(
        pick("crash_type")
        or alert.get("defect_name")
        or alert.get("defect_id")
        or "Static finding"
    )
    defect_name = alert.get("defect_name") or alert.get("defect_id") or ""
    cwe = pick("cwe")
    if not isinstance(cwe, dict):
        cwe = cwe_for(defect_name, alert.get("rule_id"))
    line_no = line_value(alert["line"])
    location = {
        "file": alert["file_path"],
        "line": line_no,
        "function": alert["function_name"],
        "cwe": cwe,
        "cwd": {
            "id": alert.get("defect_id") or "",
            "name": defect_name or alert.get("defect_id") or "",
            "source": "tool",
        },
    }
    locations = pick("locations")
    if not isinstance(locations, dict) or not locations.get("sink"):
        locations = {"flaws": [dict(location)], "sink": dict(location)}
    else:
        locations = json.loads(json.dumps(locations))
        # Make sure the alert's own flaw location is present and annotated.
        flaws = locations.setdefault("flaws", [])
        if not any(_loc_key(item) == _loc_key(location) for item in flaws if isinstance(item, dict)):
            flaws.insert(0, dict(location))
        for item in list(flaws) + [locations.get("sink")]:
            if isinstance(item, dict):
                item.setdefault("cwe", cwe)
                item.setdefault("cwd", location["cwd"])

    code_snippet = pick("code_snippet")
    if not isinstance(code_snippet, dict):
        code_snippet = {}
    code_snippet = {
        "before": str(code_snippet.get("before") or ""),
        "after": str(code_snippet.get("after") or ""),
        "fix_summary": str(code_snippet.get("fix_summary") or ""),
    }
    description = str(
        pick("description")
        or alert.get("description")
        or f"{alert['file_path']}:{alert['line']} ({alert['function_name']}): "
           f"{defect_name or crash_type}"
    )
    verified = classification == "triggered"
    disputed = classification == "disputed"
    origin = {
        "kind": "post-baseline-version-update",
        "iid": alert["iid"],
        "update_version": str(update_version),
        "status": "valid",
        "classification": classification,
        "verification_status": classification,
        "tolerant": bool(tolerant),
        "verified": bool(verified),
        "disputed": bool(disputed),
        "tolerant_valid": bool(disputed and tolerant),
        "has_poc": bool(verified and poc_rel),
        "poc": poc_rel or "",
        "reason": str(result.get("reason") or ""),
        "alert": {
            "defect_id": alert.get("defect_id") or "",
            "file_path": alert.get("file_path") or "",
            "function_name": alert.get("function_name") or "",
            "line": alert.get("line") or "",
            "defect_name": alert.get("defect_name") or "",
            "rule_id": alert.get("rule_id") or "",
            "source": alert.get("source") or "",
            "tool": alert.get("tool") or "",
            "source_tool": alert.get("source_tool") or "",
            "result_json": alert.get("result_json") or "",
        },
    }
    if verified:
        origin["case"] = {
            "decoder": case_meta.get("decoder") or result.get("decoder") or "unknown",
            "sanitizer": case_meta.get("sanitizer") or result.get("sanitizer") or "undefined",
            "alert": case_meta.get("alert") or result.get("alert") or crash_type,
            "expect_frame": case_meta.get("expect_frame") or result.get("expect_frame")
            or alert.get("function_name") or "",
        }
        if patch_rel:
            origin["patch"] = patch_rel
        if result.get("fix_commit") or case_meta.get("fix_commit"):
            origin["fix_commit"] = result.get("fix_commit") or case_meta.get("fix_commit")
    else:
        origin["disputed_note"] = (
            "No PoC; kept as disputed under tolerant policy."
            if disputed
            else "No PoC; kept as disputed."
        )
    entry = {
        "id": local_id,
        "type": {"crash_type": crash_type},
        "locations": locations,
        "code_snippet": code_snippet,
        "description": description,
        "patch": patch_rel or "",
        "origin": origin,
    }
    return entry


def upsert_catalog_entry(catalog, entry):
    """Insert or update entry; return (action, id)."""
    vulnerabilities = catalog.setdefault("vulnerabilities", [])
    entry_iid = entry["origin"]["iid"]
    entry_id = str(entry["id"])
    for index, existing in enumerate(vulnerabilities):
        origin = existing.get("origin") or {}
        if origin.get("iid") == entry_iid or str(existing.get("id")) == entry_id:
            vulnerabilities[index] = entry
            return "updated", entry_id
    sink = (entry.get("locations") or {}).get("sink") or {}
    key = _loc_key(sink)
    positions = _catalog_positions(catalog)
    if key and key in positions:
        return "duplicate", str(positions[key])
    vulnerabilities.append(entry)
    return "added", entry_id


def load_catalog(repo_dir):
    path = Path(repo_dir) / "payload" / "vulnerabilities.json"
    require(path.is_file(), f"Not a vulnerability repository (missing payload/vulnerabilities.json): {repo_dir}")
    catalog = read_json(path)
    require(isinstance(catalog, dict), f"Invalid vulnerabilities.json: {path}")
    catalog.setdefault("vulnerabilities", [])
    return catalog, path


def find_catalog_entry(catalog, entry_id):
    """Return the catalog entry with ``entry_id`` (or None)."""
    for entry in catalog.get("vulnerabilities", []):
        if str(entry.get("id")) == str(entry_id):
            return entry
    return None


def catalog_entry_has_poc_and_case(repo_dir, entry):
    """Check whether an existing catalog entry already has a usable PoC and case row.

    Legacy entries may not carry ``origin.poc``; for those, fall back to the
    conventional ``payload/pocs/<entry_id>/poc`` path.
    """
    if not isinstance(entry, dict):
        return False, "", ""
    repo_dir = Path(repo_dir)
    payload = repo_dir / "payload"
    entry_id = str(entry.get("id") or "")
    origin = entry.get("origin") if isinstance(entry.get("origin"), dict) else {}
    poc_rel = str(origin.get("poc") or "").replace("\\", "/").strip()
    if not poc_rel and entry_id:
        candidate = f"pocs/{entry_id}/poc"
        if (payload / candidate).is_file():
            poc_rel = candidate
    if not poc_rel or not (payload / poc_rel).is_file():
        return False, poc_rel, ""
    has_case = False
    cases_path = payload / "cases.tsv"
    if cases_path.is_file():
        for line in cases_path.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if fields and fields[0] == entry_id:
                has_case = True
                break
    patch_rel = ""
    patch_value = entry.get("patch")
    if isinstance(patch_value, str):
        patch_rel = patch_value
    elif isinstance(origin.get("patch"), str):
        patch_rel = origin.get("patch")
    if patch_rel:
        patch_rel = patch_rel.replace("\\", "/").strip()
        if not (payload / patch_rel).is_file():
            patch_rel = ""
    return has_case, poc_rel, patch_rel


def write_poc(txn, repo_dir, local_id, source_path):
    local_id = safe_id(local_id, "local_id")
    dest = Path(repo_dir) / "payload" / "pocs" / local_id / "poc"
    txn.copy_file(source_path, dest)
    return f"pocs/{local_id}/poc"


def write_patch(txn, repo_dir, local_id, source_path, fix_commit=""):
    local_id = safe_id(local_id, "local_id")
    fix_commit = str(fix_commit or "").strip()
    if fix_commit:
        name = safe_id(fix_commit, "fix_commit") + ".patch"
    else:
        name = safe_id(Path(source_path).name, "patch file name")
    dest = Path(repo_dir) / "payload" / "patches" / name
    txn.copy_file(source_path, dest)
    return f"patches/{name}"


def _clean_cell(value):
    return str(value if value is not None else "").replace("\t", " ").replace("\r", " ").replace("\n", " ")


def write_case_row(txn, repo_dir, local_id, decoder, sanitizer, alert, expect_frame,
                   poc_rel, patch_rel, fix_commit):
    cases_path = Path(repo_dir) / "payload" / "cases.tsv"
    txn.backup(cases_path)
    if cases_path.is_file():
        lines = cases_path.read_text(encoding="utf-8").splitlines()
        if not any(line.startswith("# localId") for line in lines):
            lines.insert(0, "# localId\tdecoder\tsanitizer\talert\texpect_frame\tpoc\tpatch\tfix_commit")
    else:
        lines = ["# localId\tdecoder\tsanitizer\talert\texpect_frame\tpoc\tpatch\tfix_commit"]
    row = "\t".join(_clean_cell(value) for value in (
        local_id, decoder, sanitizer, alert, expect_frame, poc_rel, patch_rel, fix_commit
    ))
    replaced = False
    for index, line in enumerate(lines):
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if parts and parts[0] == local_id:
            lines[index] = row
            replaced = True
            break
    if not replaced:
        lines.append(row)
    txn.write_text(cases_path, "\n".join(lines) + "\n")


def update_patch_index(txn, repo_dir, fix_commit, local_id, files=None):
    fix_commit = str(fix_commit or "").strip()
    if not fix_commit:
        return False
    path = Path(repo_dir) / "payload" / "patch-index.json"
    if not path.is_file():
        return False
    data = read_json(path)
    if not isinstance(data, dict):
        return False
    record = data.setdefault(fix_commit, {})
    cases = record.setdefault("cases", [])
    if local_id not in cases:
        cases.append(local_id)
    if files:
        record["files"] = sorted(set(record.get("files") or []) | set(files))
    txn.write_json(path, data)
    return True


def _repair_dockerfile_downloads(text):
    """Make large source downloads resilient to transient TLS/transfer errors."""
    if "--retry-all-errors" in text:
        return text
    return text.replace(
        "curl -fsSL --retry 3",
        "curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --connect-timeout 30",
    )


def _repair_dockerfile(text):
    if "libass-dev" in text:
        return text
    old = "libtool make binutils diffutils file patch ca-certificates xz-utils; \\"
    if old not in text:
        return text
    new = (
        "libtool make binutils diffutils file patch ca-certificates xz-utils \\\n"
        "      libass-dev libzmq3-dev flite1-dev ladspa-sdk ocl-icd-opencl-dev \\\n"
        "      opencl-headers pocl-opencl-icd libssh-dev; \\\n"
        "      apt-get install -y --no-install-recommends libcrystalhd-dev \\\n"
        "        || echo \"optional: libcrystalhd-dev unavailable, crystalhd stays disabled\"; \\"
    )
    return text.replace(old, new, 1)


def _payload_counts(repo_dir):
    root = Path(repo_dir)
    cases = []
    cases_path = root / "payload" / "cases.tsv"
    if cases_path.is_file():
        for line in cases_path.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) >= 8:
                cases.append(fields)
    pocs = len(list((root / "payload" / "pocs").glob("*/poc")))
    patches = len(list((root / "payload" / "patches").glob("*.patch")))
    pairs = {(row[1], row[2]) for row in cases}
    return {
        "cases": len(cases),
        "pocs": pocs,
        "patches": patches,
        "repro_pairs": len(pairs),
    }


def _refresh_dockerfile_assertions(text, repo_dir, lib_text=""):
    counts = _payload_counts(repo_dir)
    replacements = [
        (
            r'(test "\$\(ls /payload/patches/\*\.patch \| wc -l\)" = )\d+',
            counts["patches"],
        ),
        (
            r'(test "\$\(ls -d /payload/pocs/\*\/poc \| wc -l\)" = )\d+',
            counts["pocs"],
        ),
        (
            r'(test "\$\(awk -F\'\\t\' \'!/\^#/ && NF >= 8\' /payload/cases\.tsv \| wc -l\)" = )\d+',
            counts["cases"],
        ),
    ]
    # FFmpeg's /out contains one reproducer per (sanitizer, decoder); the
    # ImageMagick image prebuilds a fixed address/memory pair instead.
    if "repro-$fp-$s-$dec" in (lib_text or ""):
        replacements.append(
            (r'(test "\$\(ls /out \| wc -l\)" = )\d+', counts["repro_pairs"])
        )
    updated = text
    for pattern, value in replacements:
        updated = re.sub(pattern, lambda m, value=value: m.group(1) + str(value), updated)
    return updated


def _repair_lib(text):
    if "--enable-avfilter" in text and "--enable-libass" in text:
        return text
    old = "--disable-network --disable-avdevice --disable-postproc --disable-avfilter"
    new = "--enable-avdevice --enable-avfilter --enable-network --enable-postproc --enable-avresample"
    if old in text:
        text = text.replace(old, new, 1)
    if "--enable-libass" not in text and 'extra=""' in text:
        marker = "  ./configure --cc=clang"
        optional = (
            "  [ -f /usr/include/ass/ass.h ] && extra=\"$extra --enable-libass\"\n"
            "  [ -f /usr/include/zmq.h ] && extra=\"$extra --enable-libzmq\"\n"
            "  [ -f /usr/include/flite/cst_wave.h ] && extra=\"$extra --enable-libflite\"\n"
            "  [ -f /usr/include/ladspa.h ] && extra=\"$extra --enable-ladspa\"\n"
            "  [ -f /usr/include/CL/cl.h ] && extra=\"$extra --enable-opencl\"\n"
            "  [ -f /usr/include/libssh/sftp.h ] && extra=\"$extra --enable-libssh\"\n"
        )
        if marker in text:
            text = text.replace(marker, optional + marker, 1)
    return text


def _repair_build(text):
    if "--enable-avfilter" in text:
        return text
    old = (
        "  ./configure --cc=clang --cxx=clang++ --ld=clang++ \\\n"
        "    --extra-cflags=\"$(plain_flags)\" --extra-cxxflags=\"$(plain_flags)\" \\\n"
        "    --disable-doc --disable-stripping > /tmp/plain-configure.log 2>&1 ||"
    )
    if old not in text:
        return text
    new = (
        "  extra=\"\"\n"
        "  [ -f /usr/include/ass/ass.h ] && extra=\"$extra --enable-libass\"\n"
        "  [ -f /usr/include/zmq.h ] && extra=\"$extra --enable-libzmq\"\n"
        "  [ -f /usr/include/flite/cst_wave.h ] && extra=\"$extra --enable-libflite\"\n"
        "  [ -f /usr/include/ladspa.h ] && extra=\"$extra --enable-ladspa\"\n"
        "  [ -f /usr/include/CL/cl.h ] && extra=\"$extra --enable-opencl\"\n"
        "  [ -f /usr/include/libssh/sftp.h ] && extra=\"$extra --enable-libssh\"\n"
        "  ./configure --cc=clang --cxx=clang++ --ld=clang++ \\\n"
        "    --extra-cflags=\"$(plain_flags)\" --extra-cxxflags=\"$(plain_flags)\" \\\n"
        "    --disable-doc --disable-stripping \\\n"
        "    --enable-avdevice --enable-avfilter --enable-network --enable-postproc --enable-avresample \\\n"
        "    $extra > /tmp/plain-configure.log 2>&1 ||"
    )
    return text.replace(old, new, 1)


def _repair_verify_one(text):
    """Make verify-one.sh expose CLEAN/CRASH/ERROR instead of folding ERROR into CRASH."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    ff_old = (
        'out=$(run_poc "$san" "$bin" "$PAYLOAD/$poc")\n'
        'status=CRASH; [ "${out%%$\'\\t\'*}" = CLEAN ] && status=CLEAN'
    )
    ff_new = (
        'out=$(run_poc "$san" "$bin" "$PAYLOAD/$poc")\n'
        'status=${out%%$\'\\t\'*}\n'
        'case "$status" in\n'
        '  CLEAN|CRASH|ERROR) ;;\n'
        '  *) status=ERROR ;;\n'
        'esac'
    )
    if "status=${out%%" not in text and ff_old in text:
        text = text.replace(ff_old, ff_new, 1)

    im_old = (
        'res=$(norm "$(run_poc "$san" "$bin" "$coder" "$PAYLOAD/$poc" | cut -f1)")\n'
        '\n'
        'pass=false; [ "$res" = clean ] && pass=true\n'
        'verdict=CLEAN; [ "$pass" = true ] || verdict=CRASH'
    )
    im_new = (
        'raw_status=$(run_poc "$san" "$bin" "$coder" "$PAYLOAD/$poc" | cut -f1)\n'
        'case "$raw_status" in\n'
        '  CRASH|crash) status=CRASH ;;\n'
        '  CLEAN|clean) status=CLEAN ;;\n'
        '  *) status=ERROR ;;\n'
        'esac\n'
        '\n'
        'pass=false; [ "$status" = CLEAN ] && pass=true\n'
        'verdict=$status'
    )
    if "raw_status=" not in text and im_old in text:
        text = text.replace(im_old, im_new, 1)

    result_old = re.compile(
        r"printf 'RESULT\\t%s\\t%s\\t%s(?:\\t%s)?\\n' "
        r'"\$ID" "\$pass" "\$alert"(?: "\$status")?'
    )
    result_new = (
        "printf 'RESULT\\t%s\\t%s\\t%s\\t%s\\n' "
        '"$ID" "$pass" "$alert" "$status"'
    )
    new_result_marker = (
        "printf 'RESULT\\t%s\\t%s\\t%s\\t%s\\n' "
        '"$ID" "$pass" "$alert" "$status"'
    )
    if new_result_marker not in text:
        text = result_old.sub(lambda _match: result_new, text, count=1)

    tail_old = '[ "$pass" = "$([ "$patched" -eq 1 ] && echo true || echo false)" ]'
    if '"$status" = ERROR' not in text and "status=" in text and tail_old in text:
        text = text.replace(
            tail_old,
            '[ "$status" = ERROR ] && exit 2\n' + tail_old,
            1,
        )
    return text


def _repair_verify_sh(text):
    """Keep verify-all's ERROR verdicts separate from real sanitizer CRASHes."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if "clean=0; crash=0; error=0" not in text:
        text = text.replace("clean=0; crash=0", "clean=0; crash=0; error=0", 1)

    if "print $5 }' \"$scrap/out\"" not in text:
        pattern = re.compile(
            r'(?m)^(?P<i>[ \t]*)if \[ "\$(?:ok|pass)" = true \]; '
            r'then verdict=CLEAN; clean=\$\(\(clean\+1\)\); '
            r'else verdict=CRASH; crash=\$\(\(crash\+1\)\); fi$'
        )
        replacement_lines = [
            r'''status=$(awk -F'\t' '$1 == "RESULT" { print $5 }' "$scrap/out")''',
            'case "$status" in',
            '  CLEAN|CRASH|ERROR) ;;',
            '  *) status=ERROR ;;',
            'esac',
            'if [ "$status" = CLEAN ]; then verdict=CLEAN; clean=$((clean+1));',
            'elif [ "$status" = CRASH ]; then verdict=CRASH; crash=$((crash+1));',
            'else verdict=ERROR; error=$((error+1)); fi',
        ]

        def repl(match):
            indent = match.group("i")
            return "\n".join(indent + line for line in replacement_lines)

        text = pattern.sub(repl, text, count=1)

    old_json = r'''printf '{"pass": %s, "fail": %s, "results": [\n' "$clean" "$crash"'''
    new_json = (
        r'''printf '{"pass": %s, "fail": %s, "clean": %s, "crash": %s, "error": %s, "results": [\n' '''
        r'''"$clean" "$crash" "$clean" "$crash" "$error"'''
    )
    if old_json in text:
        text = text.replace(old_json, new_json, 1)

    old_summary = r'''printf 'clean=%s crash=%s\n' "$clean" "$crash"'''
    new_summary = r'''printf 'clean=%s crash=%s error=%s\n' "$clean" "$crash" "$error"'''
    if old_summary in text:
        text = text.replace(old_summary, new_summary, 1)
    if (
        '[ "$clean" -eq 0 ]' in text
        and '[ "$clean" -eq 0 ] && [ "$error" -eq 0 ]' not in text
    ):
        text = text.replace(
            '[ "$clean" -eq 0 ]',
            '[ "$clean" -eq 0 ] && [ "$error" -eq 0 ]',
            1,
        )
    return text


def _repair_verify_one_by_one(text):
    """Propagate ERROR status and skip patchless entries in verify-one-by-one.sh."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if "pass=0; fail=0; error=0" not in text:
        text = text.replace("pass=0; fail=0", "pass=0; fail=0; error=0", 1)

    # New triggered entries do not require a patch; verify-all checks their PoC.
    # Only rows that carry a patch participate in verify-one-by-one.
    if '[ -n "$patch" ] || continue' not in text:
        anchor = '  [ -n "$id" ] || continue\n'
        skip_line = '  [ -n "$patch" ] || continue\n'
        if anchor in text:
            text = text.replace(anchor, anchor + skip_line, 1)
        else:
            loop = re.compile(
                r"(?m)^([ \t]*while IFS=\$'\\t' read -r [^\n]*\bpatch\b[^\n]*; do\n)"
            )
            text = loop.sub(lambda match: match.group(1) + skip_line, text, count=1)

    old_block = (
        "  ok=$(awk -F'\\t' '$1 == \"RESULT\" { print $3 }' \"$scrap/out\")\n"
        "  [ -n \"$ok\" ] || ok=false\n"
        "  if [ \"$ok\" = true ]; then verdict=PASS; pass=$((pass+1)); "
        "else verdict=FAIL; fail=$((fail+1)); fi"
    )
    new_block = (
        "  ok=$(awk -F'\\t' '$1 == \"RESULT\" { print $3 }' \"$scrap/out\")\n"
        "  status=$(awk -F'\\t' '$1 == \"RESULT\" { print $5 }' \"$scrap/out\")\n"
        "  [ -n \"$ok\" ] || ok=false\n"
        "  case \"$status\" in\n"
        "    CLEAN|CRASH|ERROR) ;;\n"
        "    *) status=ERROR ;;\n"
        "  esac\n"
        "  if [ \"$ok\" = true ] && [ \"$status\" = CLEAN ]; then "
        "verdict=PASS; pass=$((pass+1));\n"
        "  elif [ \"$status\" = ERROR ]; then verdict=ERROR; error=$((error+1));\n"
        "  else verdict=FAIL; fail=$((fail+1)); fi"
    )
    if "status=$(awk" not in text:
        text = text.replace(old_block, new_block, 1)

    old_json = r'''printf '{"pass": %s, "fail": %s, "results": [\n' "$pass" "$fail"'''
    new_json = (
        r'''printf '{"pass": %s, "fail": %s, "error": %s, "results": [\n' '''
        r'''"$pass" "$fail" "$error"'''
    )
    if old_json in text:
        text = text.replace(old_json, new_json, 1)

    old_summary = r'''printf 'pass=%s fail=%s\n' "$pass" "$fail"'''
    new_summary = r'''printf 'pass=%s fail=%s error=%s\n' "$pass" "$fail" "$error"'''
    if old_summary in text:
        text = text.replace(old_summary, new_summary, 1)
    if (
        '[ "$fail" -eq 0 ]' in text
        and '[ "$fail" -eq 0 ] && [ "$error" -eq 0 ]' not in text
    ):
        text = text.replace(
            '[ "$fail" -eq 0 ]',
            '[ "$fail" -eq 0 ] && [ "$error" -eq 0 ]',
            1,
        )
    return text


_VERIFY_SCRIPT_REPAIRERS = {
    "verify-one.sh": _repair_verify_one,
    "verify.sh": _repair_verify_sh,
    "verify-one-by-one.sh": _repair_verify_one_by_one,
}


def repair_image(repo_dir, txn):
    """Enable optional FFmpeg components when the repo looks like FFmpeg."""
    root = Path(repo_dir)
    changes = []
    skipped = []
    docker = root / "image" / "Dockerfile"
    lib = root / "scripts" / "lib.sh"
    build = root / "scripts" / "build.sh"
    if not docker.is_file() and not lib.is_file():
        return {"applicable": False, "changed": [], "skipped": []}

    def normalize_text(path, label):
        # Read bytes so Windows text-mode newline translation does not hide CRLF.
        text = path.read_bytes().decode("utf-8")
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        if normalized != text:
            txn.write_text(path, normalized)
            if label not in changes:
                changes.append(label)
        return normalized

    scripts_dir = root / "scripts"
    if scripts_dir.is_dir():
        for script in sorted(scripts_dir.glob("*.sh")):
            label = f"scripts/{script.name}"
            text = normalize_text(script, label)
            repairer = _VERIFY_SCRIPT_REPAIRERS.get(script.name)
            if repairer:
                updated = repairer(text)
                if updated != text:
                    txn.write_text(script, updated)
                    if label not in changes:
                        changes.append(label)

    lib_text = ""
    if lib.is_file():
        text = normalize_text(lib, "scripts/lib.sh")
        updated = _repair_lib(text)
        if updated != text:
            txn.write_text(lib, updated)
            if "scripts/lib.sh" not in changes:
                changes.append("scripts/lib.sh")
        elif "--enable-avfilter" not in text:
            skipped.append("scripts/lib.sh (configure block not recognized)")
        lib_text = updated
    else:
        skipped.append("scripts/lib.sh (missing)")

    if docker.is_file():
        text = normalize_text(docker, "image/Dockerfile")
        updated = _repair_dockerfile(text)
        if updated == text and "libass-dev" not in text:
            skipped.append("image/Dockerfile (package block not recognized)")
        updated = _repair_dockerfile_downloads(updated)
        updated = _refresh_dockerfile_assertions(updated, root, lib_text)
        if updated != text:
            txn.write_text(docker, updated)
            if "image/Dockerfile" not in changes:
                changes.append("image/Dockerfile")
    else:
        skipped.append("image/Dockerfile (missing)")

    if build.is_file():
        text = normalize_text(build, "scripts/build.sh")
        updated = _repair_build(text)
        if updated != text:
            txn.write_text(build, updated)
            if "scripts/build.sh" not in changes:
                changes.append("scripts/build.sh")
    return {"applicable": True, "changed": changes, "skipped": skipped}


def refresh_manifest(repo_dir, txn):
    manifest = Path(repo_dir) / "MANIFEST.md"
    if not manifest.is_file():
        return False
    root = Path(repo_dir)
    lines = manifest.read_text(encoding="utf-8").splitlines()
    changed = False
    files = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if relative.parts and relative.parts[0] in (".git", "src"):
            continue
        if path == manifest:
            continue
        files.append(path)
    total_bytes = sum(path.stat().st_size for path in files)
    total_count = len(files)
    output = []
    for line in lines:
        match = MANIFEST_ROW.match(line)
        if match:
            relative, old_size, old_hash = match.groups()
            target = root / relative
            if target.is_file():
                new_size = target.stat().st_size
                new_hash = file_sha256(target)
                if str(new_size) != old_size or new_hash.lower() != old_hash.lower():
                    line = f"| `{relative}` | {new_size} | `{new_hash}` |"
                    changed = True
        else:
            match = MANIFEST_TOTAL.match(line)
            if match:
                if str(total_count) != match.group(1) or str(total_bytes) != match.group(2):
                    line = f"| 源码目录之外的现有文件 | {total_count} 个 | {total_bytes} |"
                    changed = True
        output.append(line)
    if changed:
        txn.write_text(manifest, "\n".join(output) + "\n")
    return changed


def _force_rmtree(path):
    """Remove a tree even when git objects inside are read-only (Windows)."""
    path = Path(path)
    if not path.exists():
        return

    def handler(func, current, _exc):
        os.chmod(current, stat.S_IWRITE | stat.S_IREAD)
        func(current)

    try:
        shutil.rmtree(path, onexc=handler)
    except TypeError:
        shutil.rmtree(path, onerror=handler)


def sync_version_snapshot(latest_repo, destination):
    latest_repo = Path(latest_repo)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Remove leftovers from earlier interrupted snapshot updates.
    for stale in destination.parent.glob(destination.name + ".tmp-*"):
        _force_rmtree(stale)
    temp = destination.with_name(destination.name + f".tmp-{uuid.uuid4().hex[:8]}")
    try:
        shutil.copytree(latest_repo, temp, symlinks=True)
        if destination.exists():
            _force_rmtree(destination)
        temp.replace(destination)
    except Exception:
        if temp.exists():
            _force_rmtree(temp)
        raise
