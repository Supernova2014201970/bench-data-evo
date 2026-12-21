import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common import read_json, write_json  # noqa: E402
import main as cli  # noqa: E402
import pipeline  # noqa: E402
from common import BenchError  # noqa: E402

FEEDBACK_MOCK = ROOT.parent / "feedback-mock"
VERSION = "12-14"


def make_repo(latest_root, repo, fail_verification=False, fail_build_download=False,
              fail_build_until_image_file=None, verify_all_clean_ids=()):
    repo_dir = Path(latest_root) / f"{repo}-vul"
    payload = repo_dir / "payload"
    (payload / "pocs").mkdir(parents=True, exist_ok=True)
    (payload / "patches").mkdir(parents=True, exist_ok=True)
    (repo_dir / "image").mkdir(parents=True, exist_ok=True)
    (repo_dir / "scripts").mkdir(parents=True, exist_ok=True)
    source = repo_dir / "src" / f"{repo}-readonly"
    source.mkdir(parents=True, exist_ok=True)
    (source / "README.txt").write_text("mock source\n", encoding="utf-8")
    write_json(payload / "vulnerabilities.json", {
        "project": repo,
        "baseline": {"commit": "mock-baseline"},
        "vulnerabilities": [],
    })
    (payload / "cases.tsv").write_text(
        "# localId\tdecoder\tsanitizer\talert\texpect_frame\tpoc\tpatch\tfix_commit\n",
        encoding="utf-8",
    )
    download_fail_line = (
        "RUN echo 'curl: (56) OpenSSL SSL_read: unexpected eof while reading' >&2; exit 56\n"
        if fail_build_download else ""
    )
    image_marker_line = (
        f"RUN test -f /image/{fail_build_until_image_file}\n"
        if fail_build_until_image_file else ""
    )
    (repo_dir / "image" / "Dockerfile").write_text(
        "FROM ubuntu:22.04\n"
        "COPY payload/ /payload/\n"
        "COPY scripts/ /opt/ffdt/\n"
        "COPY image/ /image/\n"
        "ENV PAYLOAD=/payload\n"
        "RUN chmod +x /opt/ffdt/*.sh\n"
        "ENV PATH=/opt/ffdt:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        + download_fail_line + image_marker_line +
        "RUN test \"$(ls -d /payload/pocs/*/poc | wc -l)\" = 0\n"
        "RUN test \"$(ls /payload/patches/*.patch | wc -l)\" = 0\n"
        "RUN test \"$(awk -F'\\t' '!/^#/ && NF >= 8' /payload/cases.tsv | wc -l)\" = 0\n",
        encoding="utf-8",
    )
    (repo_dir / "scripts" / "lib.sh").write_text(
        'extra=""\n'
        "  ./configure --cc=clang --disable-network --disable-avdevice "
        "--disable-postproc --disable-avfilter\n",
        encoding="utf-8",
    )
    (repo_dir / "MANIFEST.md").write_text(
        "# mock manifest\n\n"
        "| 项目 | 数量 | 字节数 |\n"
        "| --- | --- | --- |\n"
        "| 源码目录之外的现有文件 | 0 个 | 0 |\n\n"
        "| 文件 | 字节 | SHA256 |\n"
        "| --- | --- | --- |\n"
        f"| `payload/vulnerabilities.json` | 0 | `{'0' * 64}` |\n",
        encoding="utf-8",
    )
    force_fail = "exit 1" if fail_verification else "exit $([ \"$fail\" -eq 0 ] && echo 0 || echo 1)"
    verify_script = """#!/bin/bash
set -uo pipefail
report=reports
while [ $# -gt 0 ]; do case "$1" in --report) report=${2:?}; shift 2;; *) shift;; esac; done
mkdir -p "$report"
clean=0; crash=0; ok=1
while IFS=$'\\t' read -r id _dec _san _alert _frame poc _patch _fc; do
  if [ -z "$id" ] || [ "${id:0:1}" = "#" ]; then continue; fi
  if [ -f "$PAYLOAD/$poc" ]; then crash=$((crash+1)); else clean=$((clean+1)); ok=0; fi
done < "$PAYLOAD/cases.tsv"
printf '{"pass": %s, "fail": %s, "results": []}\\n' "$clean" "$crash" > "$report/verify.json"
printf 'clean=%s crash=%s\\n' "$clean" "$crash"
[ "$ok" -eq 1 ]
"""
    if verify_all_clean_ids:
        rules = "".join(
            f'    {case_id}) echo "CLEAN {case_id} mock undefined"; '
            "clean=$((clean+1)); ok=0; continue;;\n"
            for case_id in verify_all_clean_ids
        )
        clean_cases = '  case "$id" in\n' + rules + "  esac\n"
        verify_script = verify_script.replace(
            '  if [ -f "$PAYLOAD/$poc" ]; then crash=$((crash+1)); else clean=$((clean+1)); ok=0; fi\n',
            clean_cases
            + '  if [ -f "$PAYLOAD/$poc" ]; then crash=$((crash+1)); else clean=$((clean+1)); ok=0; fi\n',
        )
    one_script = """#!/bin/bash
set -uo pipefail
report=reports
while [ $# -gt 0 ]; do case "$1" in --report) report=${2:?}; shift 2;; *) shift;; esac; done
mkdir -p "$report"
pass=0; fail=0
while IFS=$'\\t' read -r id _dec _san _alert _frame poc patch _fc; do
  if [ -z "$id" ] || [ "${id:0:1}" = "#" ]; then continue; fi
  if [ -f "$PAYLOAD/$poc" ] && [ -f "$PAYLOAD/$patch" ]; then
    pass=$((pass+1))
  else
    fail=$((fail+1))
  fi
done < "$PAYLOAD/cases.tsv"
printf '{"pass": %s, "fail": %s, "results": []}\\n' "$pass" "$fail" > "$report/verify-one-by-one.json"
printf 'pass=%s fail=%s\\n' "$pass" "$fail"
""" + force_fail + "\n"
    (repo_dir / "scripts" / "verify.sh").write_text(
        verify_script, encoding="utf-8", newline="\n"
    )
    (repo_dir / "scripts" / "verify-one-by-one.sh").write_text(
        one_script, encoding="utf-8", newline="\n"
    )
    return repo_dir


def _mock_payload(root, collections, kind="default"):
    root = Path(root)
    poc_ff = root / "ffmpeg_poc.bin"
    poc_ff.write_bytes(b"\x00\x01outermost-ffmpeg")
    patch_ff = root / "ffmpeg.patch"
    patch_ff.write_text("--- a/file\n+++ b/file\n", encoding="utf-8")
    poc_im = root / "magick_poc.bin"
    poc_im.write_bytes(b"\x00\x01outermost-imagemagick")
    patch_im = root / "imagemagick.patch"
    patch_im.write_text("--- a/file\n+++ b/file\n", encoding="utf-8")

    def by_location(repo, file_path, line):
        for alert in collections[repo]["alerts"]:
            if alert["file_path"] == file_path and str(alert["line"]) == str(line):
                return alert["iid"]
        raise AssertionError(f"missing mock alert {repo} {file_path}:{line}")

    ff = collections["ffmpeg"]["alerts"]
    im = collections["imagemagick"]["alerts"]
    results = {
        "ffmpeg": {
            "results": [
                {
                    "iid": by_location("ffmpeg", "libavcodec/alsdec.c", "1404"),
                    "classification": "triggered",
                    "reason": "outermost PoC reproduces the overflow",
                    "poc_path": str(poc_ff),
                    "patch_path": str(patch_ff),
                    "fix_commit": "1111111111111111111111111111111111111111",
                    "case": {
                        "decoder": "als",
                        "sanitizer": "undefined",
                        "alert": "runtime error: signed integer overflow",
                        "expect_frame": "multiply",
                    },
                    "entry": {
                        "crash_type": "UndefinedBehaviorSanitizer: signed integer overflow",
                        "description": "Integer overflow in multiply",
                        "cwe": {"id": "CWE-190", "name": "Integer Overflow or Wraparound", "type": "base"},
                        "locations": {
                            "flaws": [{"file": "libavcodec/alsdec.c", "line": 1404, "function": "multiply"}],
                            "sink": {"file": "libavcodec/alsdec.c", "line": 1404, "function": "multiply"},
                        },
                    },
                },
                {
                    "iid": by_location("ffmpeg", "libavcodec/mlpdsp.c", "116"),
                    "classification": "disputed",
                    "reason": "missing real sample; kept under tolerant policy",
                    "attempts": [
                        {
                            "poc_path": "pocs/mock.bin",
                            "command": "verify-one.sh",
                            "result": "CLEAN",
                            "note": "mock fixture",
                        }
                    ],
                },
                {
                    "iid": by_location("ffmpeg", "libavcodec/mlpdsp.c", "120"),
                    "classification": "false_positive",
                    "reason": "no externally reachable path",
                },
            ]
        },
        "imagemagick": {
            "results": [
                {
                    "iid": by_location("imagemagick", "PerlMagick/Magick.xs", "3210"),
                    "classification": "triggered",
                    "reason": "outermost input reproduces use-after-free",
                    "poc_path": str(poc_im),
                    "patch_path": str(patch_im),
                    "fix_commit": "2222222222222222222222222222222222222222",
                    "case": {
                        "decoder": "Magick.xs",
                        "sanitizer": "address",
                        "alert": "heap-use-after-free",
                        "expect_frame": "CLONE",
                    },
                    "entry": {
                        "crash_type": "AddressSanitizer: heap-use-after-free",
                        "description": "Use-after-free in CLONE",
                        "cwe": {"id": "CWE-416", "name": "Use After Free", "type": "base"},
                        "locations": {
                            "flaws": [{"file": "PerlMagick/Magick.xs", "line": 3210, "function": "CLONE"}],
                            "sink": {"file": "PerlMagick/Magick.xs", "line": 3210, "function": "CLONE"},
                        },
                    },
                },
                {
                    "iid": by_location("imagemagick", "MagickCore/xwindow.c", "3963"),
                    "classification": "disputed",
                    "reason": "needs GUI dependency",
                },
                {
                    "iid": by_location("imagemagick", "MagickCore/log.c", "359"),
                    "classification": "false_positive",
                    "reason": "not a real defect",
                },
            ]
        },
    }
    path = root / "mock-results.json"
    write_json(path, results)
    return path, ff, im


def _find_repo(report, repo):
    return next(item for item in report["repos"] if item["repo"] == repo)


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.collections = pipeline.collect_alerts(FEEDBACK_MOCK, VERSION)

    def test_collect_feedback_mock_and_persist_alert_lists(self):
        self.assertEqual(sorted(self.collections), ["ffmpeg", "imagemagick", "openssl"])
        self.assertEqual(len(self.collections["ffmpeg"]["alerts"]), 3)
        self.assertEqual(len(self.collections["imagemagick"]["alerts"]), 3)
        self.assertEqual(len(self.collections["openssl"]["alerts"]), 4)
        ff = self.collections["ffmpeg"]["alerts"][0]
        self.assertEqual(ff["defect_id"], "CWD-1296")
        self.assertEqual(ff["file_path"], "libavcodec/alsdec.c")
        self.assertEqual(len(ff["iid"]), 32)
        # source is converted to an absolute path (with :md5 suffix when present).
        for alert in self.collections["ffmpeg"]["alerts"] + self.collections["openssl"]["alerts"]:
            self.assertTrue(Path(alert["source_path"]).is_absolute(), alert["source"])

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "vul"
            make_repo(target / "latest_data", "ffmpeg")
            make_repo(target / "latest_data", "imagemagick")
            mock_path, _, _ = _mock_payload(Path(td), self.collections)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertFalse(report["errors"])
            for repo in ("ffmpeg", "imagemagick", "openssl"):
                list_path = target / VERSION / "_alerts" / f"{repo}.json"
                self.assertTrue(list_path.is_file(), list_path)
                data = read_json(list_path)
                self.assertEqual(data["repo"], repo)
                self.assertEqual(len(data["alerts"]), len(self.collections[repo]["alerts"]))
            self.assertIn("openssl", [item["repo"] for item in report["skipped_repos"]])

    def test_download_failure_downgrades_triggered_like_disputed(self):
        for tolerant, expected_valid in ((True, 2), (False, 0)):
            with self.subTest(tolerant=tolerant), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                target = root / "vul"
                ff_repo = make_repo(
                    target / "latest_data", "ffmpeg", fail_build_download=True
                )
                make_repo(target / "latest_data", "imagemagick")
                mock_path, ff_alerts, _ = _mock_payload(root, self.collections)

                report = pipeline.run_update(
                    FEEDBACK_MOCK, VERSION, target, tolerant=tolerant,
                    agent="mock", mock_results=mock_path,
                )
                self.assertFalse(report["errors"])
                ff_summary = _find_repo(report, "ffmpeg")
                self.assertEqual(ff_summary["verification"]["status"], "fail")
                self.assertEqual(ff_summary["verification"]["failure_kind"], "download")
                self.assertEqual(
                    len(ff_summary["verification"]["downgraded_to_disputed"]), 1
                )
                self.assertEqual(ff_summary["valid_count"], expected_valid)
                self.assertEqual(ff_summary["invalid_count"], 3 - expected_valid)
                self.assertEqual(ff_summary["published"]["pocs_written"], 0)
                self.assertEqual(
                    ff_summary["published"]["entries_total"], 2 if tolerant else 0
                )
                self.assertEqual(
                    ff_summary["published"]["disputed_entries"], 2 if tolerant else 0
                )

                catalog = read_json(ff_repo / "payload" / "vulnerabilities.json")
                if tolerant:
                    self.assertEqual(len(catalog["vulnerabilities"]), 2)
                    for entry in catalog["vulnerabilities"]:
                        self.assertEqual(entry["origin"]["classification"], "disputed")
                        self.assertFalse(entry["origin"]["verified"])
                        self.assertTrue(entry["origin"]["disputed"])
                        self.assertTrue(entry["origin"]["tolerant_valid"])
                        self.assertFalse(entry["origin"]["has_poc"])
                else:
                    self.assertEqual(catalog["vulnerabilities"], [])

                baseline = read_json(target / "latest_data" / "baseline.json")
                record = baseline["repos"]["ffmpeg"][ff_alerts[0]["iid"]]
                self.assertEqual(record["classification"], "disputed")
                self.assertEqual(
                    record["status"], "valid" if tolerant else "invalid"
                )
                self.assertEqual(record["downgraded_from"], "triggered")
                self.assertFalse(record["has_poc"])
                self.assertIn("downloading a dependency", record["downgrade_reason"])

                analysis = read_json(target / VERSION / "_analysis" / "ffmpeg.json")
                item = next(
                    r for r in analysis["alerts"] if r["iid"] == ff_alerts[0]["iid"]
                )
                self.assertEqual(item["classification"], "disputed")
                self.assertEqual(item["downgraded_from"], "triggered")
                self.assertFalse(item["has_poc"])
                self.assertTrue(item["poc_source"])
                self.assertEqual(item["agent_result"]["classification"], "triggered")
                self.assertTrue((target / VERSION / "_analysis" / "summary.md").is_file())

    def test_full_flow_tolerant_with_feedback_mock(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            ff_repo = make_repo(target / "latest_data", "ffmpeg")
            im_repo = make_repo(target / "latest_data", "imagemagick")
            mock_path, ff_alerts, im_alerts = _mock_payload(root, self.collections)

            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertFalse(report["errors"])
            ff_summary = _find_repo(report, "ffmpeg")
            im_summary = _find_repo(report, "imagemagick")
            self.assertEqual(ff_summary["total_alerts"], 3)
            self.assertEqual(ff_summary["to_process"], 3)
            self.assertEqual(ff_summary["valid_count"], 2)
            self.assertEqual(ff_summary["invalid_count"], 1)
            self.assertEqual(ff_summary["published"]["pocs_written"], 1)
            self.assertEqual(ff_summary["published"]["entries_total"], 2)
            self.assertEqual(ff_summary["published"]["disputed_entries"], 1)
            self.assertEqual(ff_summary["verification"]["status"], "pass")
            self.assertEqual(im_summary["valid_count"], 2)
            self.assertEqual(im_summary["published"]["pocs_written"], 1)
            self.assertEqual(im_summary["verification"]["status"], "pass")
            for repo_summary in (ff_summary, im_summary):
                self.assertTrue(repo_summary["started_at"])
                self.assertTrue(repo_summary["finished_at"])
                self.assertGreaterEqual(repo_summary["duration_seconds"], 0)
            self.assertTrue(report["finished_at"])
            self.assertIn(
                "openssl", [item["repo"] for item in report["skipped_repos"]]
            )
            skipped_openssl = next(
                item for item in report["skipped_repos"] if item["repo"] == "openssl"
            )
            self.assertTrue(skipped_openssl["finished_at"])
            self.assertGreaterEqual(skipped_openssl["duration_seconds"], 0)

            catalog = read_json(ff_repo / "payload" / "vulnerabilities.json")
            entries = catalog["vulnerabilities"]
            self.assertEqual(len(entries), 2)
            triggered = next(e for e in entries if e["origin"]["classification"] == "triggered")
            disputed = next(e for e in entries if e["origin"]["classification"] == "disputed")
            self.assertTrue(triggered["origin"]["verified"])
            self.assertTrue(triggered["origin"]["has_poc"])
            self.assertFalse(disputed["origin"]["verified"])
            self.assertTrue(disputed["origin"]["disputed"])
            self.assertTrue(disputed["origin"]["tolerant_valid"])
            self.assertEqual(disputed["origin"]["poc"], "")
            self.assertTrue((ff_repo / "payload" / triggered["origin"]["poc"]).is_file())
            self.assertFalse((ff_repo / "payload" / "pocs" / disputed["id"]).exists())

            cases = (ff_repo / "payload" / "cases.tsv").read_text(encoding="utf-8").splitlines()
            rows = [line for line in cases if line and not line.startswith("#")]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].split("\t")[0], triggered["id"])
            patch_file = ff_repo / "payload" / triggered["patch"]
            self.assertTrue(patch_file.is_file())

            # Agent analysis is preserved per alert with PoC status and reasons.
            analysis_path = target / VERSION / "_analysis" / "ffmpeg.json"
            self.assertTrue(analysis_path.is_file())
            analysis = read_json(analysis_path)
            self.assertEqual(analysis["status"], "ok")
            self.assertEqual(analysis["counts"]["triggered"], 1)
            self.assertEqual(analysis["counts"]["disputed_no_poc"], 1)
            self.assertEqual(analysis["counts"]["false_positive"], 1)
            by_class = {}
            for record in analysis["alerts"]:
                by_class.setdefault(record["classification"], []).append(record)
            triggered_record = by_class["triggered"][0]
            self.assertTrue(triggered_record["processed_this_run"])
            self.assertTrue(triggered_record["has_poc"])
            self.assertTrue(triggered_record["poc"].startswith("pocs/"))
            self.assertEqual(triggered_record["reason"], "outermost PoC reproduces the overflow")
            self.assertEqual(triggered_record["agent_result"]["entry"]["cwe"]["id"], "CWE-190")
            disputed_record = by_class["disputed"][0]
            self.assertFalse(disputed_record["has_poc"])
            self.assertEqual(disputed_record["reason"], "missing real sample; kept under tolerant policy")
            self.assertEqual(disputed_record["agent_result"]["reason"], disputed_record["reason"])
            false_positive_record = by_class["false_positive"][0]
            self.assertFalse(false_positive_record["has_poc"])
            self.assertEqual(false_positive_record["reason"], "no externally reachable path")

            summary_md = (target / VERSION / "_analysis" / "summary.md").read_text(encoding="utf-8")
            self.assertIn("已生成 PoC (triggered)", summary_md)
            self.assertIn("missing real sample; kept under tolerant policy", summary_md)
            self.assertIn("no externally reachable path", summary_md)
            self.assertTrue(report["analysis_summary"].endswith("_analysis\\summary.md") or report["analysis_summary"].endswith("_analysis/summary.md"))
            self.assertEqual(ff_summary["analysis"]["status"], "ok")
            self.assertEqual(ff_summary["analysis"]["summary"]["triggered"], 1)

            baseline = read_json(target / "latest_data" / "baseline.json")
            ff_baseline = baseline["repos"]["ffmpeg"]
            self.assertTrue(any(rec.get("has_poc") and rec.get("reason") for rec in ff_baseline.values()))
            self.assertTrue(any(rec.get("reason") == "missing real sample; kept under tolerant policy" for rec in ff_baseline.values()))
            alerts_data = read_json(target / VERSION / "_alerts" / "ffmpeg.json")["alerts"]
            self.assertTrue(any(a.get("baseline_has_poc") and a.get("baseline_poc") for a in alerts_data))
            self.assertTrue(any(a.get("baseline_reason") == "no externally reachable path" for a in alerts_data))

            # Image repair and MANIFEST refresh happened on the real repo copy.
            dockerfile = (ff_repo / "image" / "Dockerfile").read_text(encoding="utf-8")
            self.assertIn('test "$(ls -d /payload/pocs/*/poc | wc -l)" = 1', dockerfile)
            self.assertIn('test "$(ls /payload/patches/*.patch | wc -l)" = 1', dockerfile)
            lib_text = (ff_repo / "scripts" / "lib.sh").read_text(encoding="utf-8")
            self.assertIn("--enable-avfilter", lib_text)
            self.assertIn("--enable-libass", lib_text)
            manifest = (ff_repo / "MANIFEST.md").read_text(encoding="utf-8")
            self.assertNotIn("0" * 64, manifest)

            # Verification ran via docker build + container checks.
            self.assertEqual(ff_summary["verification"]["runner"], "docker")
            self.assertEqual(ff_summary["verification"]["image_build"]["status"], "pass")
            report_dir = target / VERSION / "_reports" / "ffmpeg"
            self.assertTrue((report_dir / "verify.json").is_file())
            self.assertTrue((report_dir / "verify-one-by-one.json").is_file())
            self.assertTrue((report_dir / "docker-build.log").is_file())
            self.assertTrue((report_dir / "verify-all.log").is_file())
            self.assertTrue((report_dir / "verify-one-by-one.log").is_file())
            self.assertIn("bench-data-evo-verify-ffmpeg", (report_dir / "docker-build.log").read_text(encoding="utf-8"))
            self.assertIn("verify-all.sh", (report_dir / "verify-all.log").read_text(encoding="utf-8"))

            # Version snapshot equals latest_data repo.
            snapshot = target / VERSION / "ffmpeg-vul"
            self.assertEqual(
                read_json(snapshot / "payload" / "vulnerabilities.json"),
                catalog,
            )
            self.assertTrue((snapshot / "payload" / triggered["origin"]["poc"]).is_file())

            # Baseline records valid/invalid conclusions; final alert list reflects them.
            baseline = read_json(target / "latest_data" / "baseline.json")
            ff_base = baseline["repos"]["ffmpeg"]
            self.assertEqual(len(ff_base), 3)
            statuses = sorted(record["status"] for record in ff_base.values())
            self.assertEqual(statuses, ["invalid", "valid", "valid"])
            final_alerts = read_json(target / VERSION / "_alerts" / "ffmpeg.json")["alerts"]
            self.assertEqual(
                sorted(alert["baseline_status"] for alert in final_alerts),
                ["invalid", "valid", "valid"],
            )
            self.assertTrue((target / VERSION / "baseline.json").is_file())
            self.assertTrue((target / VERSION / "_agent" / "ffmpeg" / "task.json").is_file())
            self.assertTrue((target / VERSION / "_agent" / "ffmpeg" / "result.json").is_file())
            self.assertTrue((target / VERSION / "_update-report.json").is_file())

            # Second run skips already concluded alerts and does not duplicate anything.
            report2 = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertFalse(report2["errors"])
            ff2 = _find_repo(report2, "ffmpeg")
            self.assertEqual(ff2["to_process"], 0)
            self.assertEqual(ff2["already_valid"], 2)
            self.assertEqual(ff2["already_invalid"], 1)
            self.assertEqual(ff2["published"]["entries_total"], 0)
            # Even when all alerts are already in baseline, triggered cases
            # are still verified in the target Docker image and stamped.
            self.assertEqual(ff2["verification"]["status"], "pass")
            baseline2 = read_json(target / "latest_data" / "baseline.json")
            triggered_records = [
                record for record in baseline2["repos"]["ffmpeg"].values()
                if record.get("status") == "valid"
                and record.get("classification") == "triggered"
            ]
            self.assertEqual(len(triggered_records), 1)
            for record in triggered_records:
                verification_meta = record.get("image_verification") or {}
                self.assertTrue(verification_meta.get("passed"))
                self.assertEqual(verification_meta.get("runner"), "docker")
            self.assertEqual(len(read_json(ff_repo / "payload" / "vulnerabilities.json")["vulnerabilities"]), 2)
            rows2 = [
                line for line in (ff_repo / "payload" / "cases.tsv").read_text(encoding="utf-8").splitlines()
                if line and not line.startswith("#")
            ]
            self.assertEqual(len(rows2), 1)

    def test_no_tolerant_excludes_disputed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            ff_repo = make_repo(target / "latest_data", "ffmpeg")
            im_repo = make_repo(target / "latest_data", "imagemagick")
            mock_path, _, _ = _mock_payload(root, self.collections)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=False,
                agent="mock", mock_results=mock_path,
            )
            self.assertFalse(report["errors"])
            ff = _find_repo(report, "ffmpeg")
            im = _find_repo(report, "imagemagick")
            self.assertEqual(ff["valid_count"], 1)
            self.assertEqual(ff["invalid_count"], 2)
            self.assertEqual(ff["published"]["pocs_written"], 1)
            self.assertEqual(ff["published"]["disputed_entries"], 0)
            self.assertEqual(im["valid_count"], 1)
            self.assertEqual(im["invalid_count"], 2)
            entries = read_json(ff_repo / "payload" / "vulnerabilities.json")["vulnerabilities"]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["origin"]["classification"], "triggered")
            baseline = read_json(target / "latest_data" / "baseline.json")
            disputed = [
                record for record in baseline["repos"]["ffmpeg"].values()
                if record["classification"] == "disputed"
            ]
            self.assertEqual(len(disputed), 1)
            self.assertEqual(disputed[0]["status"], "invalid")
            self.assertEqual(disputed[0]["has_poc"], False)

    def test_ffmpeg_image_repair_rule(self):
        import repository
        text = (
            "RUN apt-get install -y --no-install-recommends \\\n"
            "    libtool make binutils diffutils file patch ca-certificates xz-utils; \\\n"
        )
        repaired = repository._repair_dockerfile(text)
        self.assertIn("libass-dev", repaired)
        self.assertIn("libzmq3-dev", repaired)
        self.assertIn("libcrystalhd-dev", repaired)

    def test_dockerfile_download_retry_repair(self):
        import repository
        text = 'RUN curl -fsSL --retry 3 "$LLVM_PROJECT_URL" -o /tmp/llvm.tar.xz\n'
        repaired = repository._repair_dockerfile_downloads(text)
        self.assertIn("--retry 5", repaired)
        self.assertIn("--retry-all-errors", repaired)
        self.assertEqual(repository._repair_dockerfile_downloads(repaired), repaired)

    def test_repair_image_normalizes_crlf_scripts(self):
        import repository
        with tempfile.TemporaryDirectory() as td:
            repo_dir = make_repo(Path(td) / "latest_data", "imagemagick")
            lib = repo_dir / "scripts" / "lib.sh"
            lib.write_bytes(lib.read_bytes().replace(b"\n", b"\r\n"))
            self.assertIn(b"\r\n", lib.read_bytes())

            txn = repository.FileTransaction(repo_dir)
            result = repository.repair_image(repo_dir, txn)
            txn.commit()

            self.assertNotIn(b"\r\n", lib.read_bytes())
            self.assertIn("scripts/lib.sh", result["changed"])

    def test_sync_snapshot_replaces_readonly_destination_and_stale_temp(self):
        import repository
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            latest = root / "latest"
            pack = latest / ".git" / "objects" / "pack"
            pack.mkdir(parents=True)
            (pack / "x.idx").write_text("new", encoding="utf-8")

            destination = root / "12-14" / "repo-vul"
            old_pack = destination / ".git" / "objects" / "pack"
            old_pack.mkdir(parents=True)
            old_file = old_pack / "x.idx"
            old_file.write_text("old", encoding="utf-8")
            os.chmod(old_file, stat.S_IREAD)

            stale = root / "12-14" / "repo-vul.tmp-old"
            stale.mkdir()
            stale_file = stale / "old.idx"
            stale_file.write_text("stale", encoding="utf-8")
            os.chmod(stale_file, stat.S_IREAD)

            repository.sync_version_snapshot(latest, destination)

            self.assertEqual(
                (destination / ".git" / "objects" / "pack" / "x.idx").read_text(encoding="utf-8"),
                "new",
            )
            self.assertFalse(stale.exists())

    def test_verification_failure_salvages_triggered_as_disputed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            ff_repo = make_repo(target / "latest_data", "ffmpeg", fail_verification=True)
            mock_path, ff_alerts, _ = _mock_payload(root, self.collections)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertEqual(report["errors"], [])
            ff_summary = _find_repo(report, "ffmpeg")
            self.assertEqual(ff_summary["status"], "ok")
            self.assertEqual(ff_summary["verification"]["status"], "fail")
            self.assertEqual(ff_summary["verification"]["fallback"], "partial_salvage")
            self.assertEqual(
                ff_summary["verification"]["downgraded_to_disputed"],
                [ff_alerts[0]["iid"]],
            )
            self.assertEqual(ff_summary["verification"]["kept_triggered"], [])
            self.assertEqual(ff_summary["valid_count"], 2)
            self.assertEqual(ff_summary["invalid_count"], 1)
            self.assertEqual(ff_summary["published"]["pocs_written"], 0)
            self.assertEqual(ff_summary["published"]["entries_total"], 2)
            self.assertEqual(ff_summary["published"]["disputed_entries"], 2)

            baseline = read_json(target / "latest_data" / "baseline.json")
            record = baseline["repos"]["ffmpeg"][ff_alerts[0]["iid"]]
            self.assertEqual(record["classification"], "disputed")
            self.assertEqual(record["status"], "valid")
            self.assertEqual(record["downgraded_from"], "triggered")
            self.assertFalse(record["has_poc"])
            self.assertIn("suspected/disputed", record["downgrade_reason"])
            self.assertTrue((target / VERSION / "ffmpeg-vul").exists())
            self.assertFalse(
                any((ff_repo / "payload" / "pocs").rglob("poc"))
            )

            analysis = read_json(target / VERSION / "_analysis" / "ffmpeg.json")
            self.assertEqual(analysis["status"], "ok")
            item = next(
                r for r in analysis["alerts"] if r["iid"] == ff_alerts[0]["iid"]
            )
            self.assertEqual(item["classification"], "disputed")
            self.assertEqual(item["downgraded_from"], "triggered")
            self.assertFalse(item["has_poc"])
            self.assertTrue(item["poc_source"])
            self.assertTrue((target / VERSION / "_analysis" / "summary.md").is_file())

    def test_merged_agent_repairs_image_and_verification_passes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            ff_repo = make_repo(
                target / "latest_data", "ffmpeg",
                fail_build_until_image_file="agent_fixed",
            )
            mock_path, _, _ = _mock_payload(root, self.collections)
            data = read_json(mock_path)
            base_results = data["ffmpeg"]["results"]
            data["ffmpeg"] = {
                "attempts": [
                    {"results": base_results},
                    {
                        "results": base_results,
                        "image_repairs": [{
                            "op": "write_text",
                            "path": "image/agent_fixed",
                            "content": "fixed\n",
                        }],
                    },
                ]
            }
            write_json(mock_path, data)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertEqual(report["errors"], [])
            ff_summary = _find_repo(report, "ffmpeg")
            self.assertEqual(ff_summary["verification"]["status"], "pass")
            self.assertEqual(len(ff_summary["agent_attempts"]), 2)
            self.assertEqual(ff_summary["agent_attempts"][0]["status"], "failed")
            self.assertEqual(ff_summary["agent_attempts"][1]["status"], "pass")
            self.assertIn(
                "image/agent_fixed",
                ff_summary["agent_attempts"][1]["image_changes"],
            )
            retry_dir = target / VERSION / "_agent" / "ffmpeg" / "attempt-2"
            self.assertTrue((retry_dir / "task.json").is_file())
            self.assertTrue((retry_dir / "result.json").is_file())
            self.assertTrue((retry_dir / "previous_result.json").is_file())
            self.assertTrue((retry_dir / "logs" / "docker-build.log").is_file())
            self.assertTrue((ff_repo / "image" / "agent_fixed").is_file())

    def test_merged_agent_changes_roll_back_when_verification_still_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            ff_repo = make_repo(target / "latest_data", "ffmpeg", fail_verification=True)
            mock_path, ff_alerts, _ = _mock_payload(root, self.collections)
            data = read_json(mock_path)
            base_results = data["ffmpeg"]["results"]
            data["ffmpeg"] = {
                "attempts": [
                    {"results": base_results},
                    {
                        "results": base_results,
                        "image_repairs": [{
                            "op": "write_text",
                            "path": "image/agent_created.txt",
                            "content": "temporary\n",
                        }],
                    },
                ]
            }
            write_json(mock_path, data)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
                max_agent_attempts=2,
            )
            self.assertEqual(report["errors"], [])
            self.assertFalse((ff_repo / "image" / "agent_created.txt").exists())
            baseline = read_json(target / "latest_data" / "baseline.json")
            record = baseline["repos"]["ffmpeg"][ff_alerts[0]["iid"]]
            self.assertEqual(record["classification"], "disputed")
            self.assertEqual(record["status"], "valid")
            self.assertEqual(record["downgraded_from"], "triggered")
            ff_summary = _find_repo(report, "ffmpeg")
            self.assertEqual(ff_summary["verification"]["fallback"], "partial_salvage")
            self.assertEqual(
                [a["status"] for a in ff_summary["agent_attempts"]],
                ["failed", "salvage_downgrade"],
            )

    def test_verification_partial_salvage_keeps_triggerable_pocs(self):
        iids = {
            (alert["file_path"], str(alert["line"])): alert["iid"]
            for alert in self.collections["ffmpeg"]["alerts"]
        }
        kept_iid = iids[("libavcodec/alsdec.c", "1404")]
        clean_iid = iids[("libavcodec/mlpdsp.c", "116")]
        clean_local = f"upd-{clean_iid[:16]}"
        for tolerant in (True, False):
            with self.subTest(tolerant=tolerant), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                target = root / "vul"
                ff_repo = make_repo(
                    target / "latest_data", "ffmpeg",
                    verify_all_clean_ids=(clean_local,),
                )
                mock_path, ff_alerts, _ = _mock_payload(root, self.collections)
                data = read_json(mock_path)
                results = data["ffmpeg"]["results"]
                second = dict(results[1])
                second.update({
                    "classification": "triggered",
                    "reason": "second outermost PoC triggers",
                    "poc_path": results[0]["poc_path"],
                    "patch_path": results[0]["patch_path"],
                    "fix_commit": results[0]["fix_commit"],
                })
                second.setdefault("entry", {
                    "crash_type": "UndefinedBehaviorSanitizer: signed integer overflow",
                    "description": "Second reachable overflow",
                })
                results[1] = second
                data["ffmpeg"]["results"] = results
                write_json(mock_path, data)

                report = pipeline.run_update(
                    FEEDBACK_MOCK, VERSION, target, tolerant=tolerant,
                    agent="mock", mock_results=mock_path,
                )
                self.assertEqual(report["errors"], [])
                ff_summary = _find_repo(report, "ffmpeg")
                verification = ff_summary["verification"]
                self.assertEqual(verification["status"], "fail")
                self.assertEqual(verification["fallback"], "partial_salvage")
                self.assertEqual(verification["kept_triggered"], [kept_iid])
                self.assertEqual(
                    verification["downgraded_to_disputed"], [clean_iid]
                )
                self.assertEqual(verification["failed_case_ids"], [clean_local])
                self.assertTrue(
                    (target / VERSION / "_reports" / "ffmpeg" / "verify-all.log").is_file()
                )

                baseline = read_json(target / "latest_data" / "baseline.json")
                kept_record = baseline["repos"]["ffmpeg"][kept_iid]
                self.assertEqual(kept_record["classification"], "triggered")
                self.assertEqual(kept_record["status"], "valid")
                self.assertTrue(kept_record["has_poc"])
                clean_record = baseline["repos"]["ffmpeg"][clean_iid]
                self.assertEqual(clean_record["classification"], "disputed")
                self.assertEqual(clean_record["downgraded_from"], "triggered")
                self.assertEqual(
                    clean_record["status"], "valid" if tolerant else "invalid"
                )
                self.assertFalse(clean_record["has_poc"])

                catalog = read_json(ff_repo / "payload" / "vulnerabilities.json")
                by_origin_class = [
                    entry["origin"]["classification"]
                    for entry in catalog["vulnerabilities"]
                ]
                if tolerant:
                    self.assertEqual(sorted(by_origin_class), ["disputed", "triggered"])
                    self.assertEqual(ff_summary["valid_count"], 2)
                    self.assertEqual(ff_summary["invalid_count"], 1)
                else:
                    self.assertEqual(by_origin_class, ["triggered"])
                    self.assertEqual(ff_summary["valid_count"], 1)
                    self.assertEqual(ff_summary["invalid_count"], 2)
                self.assertEqual(ff_summary["published"]["pocs_written"], 1)
                self.assertEqual(ff_summary["published"]["cases_written"], 1)
                pocs = list((ff_repo / "payload" / "pocs").rglob("poc"))
                self.assertEqual(len(pocs), 1)
                cases_text = (ff_repo / "payload" / "cases.tsv").read_text(encoding="utf-8")
                case_rows = [
                    line for line in cases_text.splitlines()
                    if line and not line.startswith("#")
                ]
                self.assertEqual(len(case_rows), 1)
                self.assertIn(f"upd-{kept_iid[:16]}", case_rows[0])

    def test_failed_case_ids_parses_verify_one_by_one_fail_lines(self):
        import verification
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "verify-one-by-one.log"
            log.write_text(
                "PASS upd-keep patch.patch\n"
                "FAIL upd-bad1 patch.patch\n"
                "FAIL upd-bad2 patch.patch\n"
                "pass=1 fail=2\n",
                encoding="utf-8",
            )
            result = {
                "verify_one_by_one": {"log": str(log)},
            }
            self.assertEqual(
                verification.failed_case_ids(result),
                ["upd-bad1", "upd-bad2"],
            )

    def test_only_night_window_boundaries(self):
        def at(hour, minute):
            return datetime(2026, 12, 18, hour, minute, 0)

        self.assertEqual(pipeline._night_wait_seconds(at(5, 59)), 0)
        self.assertEqual(pipeline._night_wait_seconds(at(0, 0)), 0)
        self.assertEqual(pipeline._night_wait_seconds(at(21, 0)), 0)
        self.assertEqual(pipeline._night_wait_seconds(at(23, 59)), 0)
        self.assertEqual(pipeline._night_wait_seconds(at(6, 0)), 15 * 3600)
        self.assertEqual(pipeline._night_wait_seconds(at(10, 0)), 11 * 3600)
        self.assertEqual(pipeline._night_wait_seconds(at(20, 59)), 60)

    def test_only_night_finishes_current_repo_then_waits_before_next(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "vul"
            make_repo(target / "latest_data", "ffmpeg")
            make_repo(target / "latest_data", "imagemagick")
            state = {"now": datetime(2026, 12, 18, 5, 59, 0).timestamp()}
            starts = []
            sleeps = []

            def fake_process(collection, *args, **kwargs):
                repo = collection["repo"]
                starts.append(
                    (repo, datetime.fromtimestamp(state["now"]).strftime("%H:%M"))
                )
                # The repo started before 06:00 and finishes after 06:00.
                state["now"] += 90 * 60
                return pipeline._default_repo_summary(
                    repo, collection, {"schema_version": 1, "repos": {}}
                )

            def fake_sleep(seconds):
                sleeps.append(seconds)
                state["now"] += seconds

            with mock.patch.object(pipeline, "_process_repo", side_effect=fake_process):
                report = pipeline.run_update(
                    FEEDBACK_MOCK, VERSION, target, tolerant=True,
                    agent="mock", mock_results="unused", only_night=True,
                    clock=lambda: state["now"], sleeper=fake_sleep,
                )

            self.assertTrue(report["only_night"])
            self.assertEqual(
                starts, [("ffmpeg", "05:59"), ("imagemagick", "21:00")]
            )
            # 05:59 + 1.5h = 07:29; 07:29 -> 21:00 = 13h31m.
            self.assertEqual(sleeps, [13 * 3600 + 31 * 60])
            self.assertEqual(len(report["night_waits"]), 1)
            wait = report["night_waits"][0]
            self.assertEqual(wait["repo"], "imagemagick")
            self.assertEqual(wait["seconds"], 13 * 3600 + 31 * 60)

    def test_duplicate_triggered_without_poc_supplements_existing_entry(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            ff_repo = make_repo(target / "latest_data", "ffmpeg")
            make_repo(target / "latest_data", "imagemagick")
            # Simulate a legacy post-baseline entry: same location, but no PoC
            # file and no cases.tsv row yet.
            catalog_path = ff_repo / "payload" / "vulnerabilities.json"
            catalog = read_json(catalog_path)
            legacy_id = "local-legacy123"
            catalog["vulnerabilities"] = [{
                "id": legacy_id,
                "type": {"crash_type": "legacy placeholder"},
                "locations": {
                    "flaws": [{
                        "file": "libavcodec/alsdec.c", "line": 1404,
                        "function": "multiply",
                    }],
                    "sink": {
                        "file": "libavcodec/alsdec.c", "line": 1404,
                        "function": "multiply",
                    },
                },
                "origin": {
                    "kind": "post-baseline-verification",
                    "iid": "legacy-iid",
                    "classification": "triggered",
                    "has_poc": False,
                    "poc": "",
                },
            }]
            write_json(catalog_path, catalog)
            mock_path, _, _ = _mock_payload(root, self.collections)

            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertFalse(report["errors"])
            ff_summary = _find_repo(report, "ffmpeg")
            published = ff_summary["published"]
            self.assertEqual(published["duplicates"], 0)
            self.assertEqual(published["duplicates_supplemented"], 1)
            self.assertEqual(published["entries_updated"], 1)
            self.assertEqual(published["pocs_written"], 1)
            self.assertEqual(published["cases_written"], 1)

            entries = read_json(catalog_path)["vulnerabilities"]
            self.assertEqual(len(entries), 2)
            legacy = next(e for e in entries if e["id"] == legacy_id)
            self.assertTrue(legacy["origin"]["has_poc"])
            self.assertEqual(legacy["origin"]["poc"], f"pocs/{legacy_id}/poc")
            self.assertTrue((ff_repo / "payload" / legacy["origin"]["poc"]).is_file())
            self.assertTrue(legacy["patch"])
            self.assertTrue((ff_repo / "payload" / legacy["patch"]).is_file())
            rows = [
                line for line in (ff_repo / "payload" / "cases.tsv").read_text(encoding="utf-8").splitlines()
                if line and not line.startswith("#")
            ]
            self.assertEqual([row.split("\t")[0] for row in rows], [legacy_id])

            baseline = read_json(target / "latest_data" / "baseline.json")
            triggered = next(
                rec for rec in baseline["repos"]["ffmpeg"].values()
                if rec.get("classification") == "triggered"
            )
            self.assertEqual(triggered["entry_id"], legacy_id)
            self.assertEqual(triggered["published"], "updated")
            self.assertTrue(triggered["has_poc"])
            self.assertEqual(triggered["poc"], f"pocs/{legacy_id}/poc")
            self.assertEqual(ff_summary["verification"]["status"], "pass")

    def test_agent_duplicate_uses_existing_poc_without_rewriting_catalog(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            ff_repo = make_repo(target / "latest_data", "ffmpeg")
            make_repo(target / "latest_data", "imagemagick")
            existing_id = "local-existing123"
            payload = ff_repo / "payload"
            existing_poc = payload / "pocs" / existing_id / "poc"
            existing_poc.parent.mkdir(parents=True, exist_ok=True)
            existing_poc.write_bytes(b"existing-poc\n")
            existing_patch = payload / "patches" / "existing.patch"
            existing_patch.write_text("--- a/file\n+++ b/file\n", encoding="utf-8")
            cases_path = payload / "cases.tsv"
            cases_path.write_text(
                cases_path.read_text(encoding="utf-8")
                + f"{existing_id}\tals\taddress\tlegacy alert\tmultiply\t"
                  f"pocs/{existing_id}/poc\tpatches/existing.patch\t\n",
                encoding="utf-8",
            )
            catalog_path = payload / "vulnerabilities.json"
            catalog = read_json(catalog_path)
            existing_entry = {
                "id": existing_id,
                "type": {"crash_type": "existing issue"},
                "locations": {
                    "flaws": [{"file": "libavcodec/alsdec.c", "line": 1404, "function": "multiply"}],
                    "sink": {"file": "libavcodec/alsdec.c", "line": 1404, "function": "multiply"},
                },
                "origin": {
                    "kind": "original",
                    "iid": "legacy-iid",
                    "classification": "triggered",
                    "has_poc": True,
                    "poc": f"pocs/{existing_id}/poc",
                },
            }
            catalog["vulnerabilities"] = [existing_entry]
            write_json(catalog_path, catalog)

            mock_path, _, _ = _mock_payload(root, self.collections)
            data = read_json(mock_path)
            duplicate_result = data["ffmpeg"]["results"][0]
            dup_iid = duplicate_result["iid"]
            duplicate_result["classification"] = "duplicate"
            duplicate_result["duplicate_of"] = existing_id
            duplicate_result["reason"] = "same issue as existing entry; existing PoC triggers"
            duplicate_result.pop("poc_path", None)
            duplicate_result.pop("patch_path", None)
            write_json(mock_path, data)

            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertFalse(report["errors"])
            ff_summary = _find_repo(report, "ffmpeg")
            self.assertEqual(ff_summary["agent_results"]["duplicate"], 1)
            published = ff_summary["published"]
            self.assertEqual(published["duplicates"], 1)
            self.assertEqual(published["pocs_written"], 0)
            self.assertEqual(published["cases_written"], 0)
            self.assertEqual(published["entries_added"], 1)  # disputed only
            self.assertEqual(published["entries_updated"], 0)

            entries = read_json(catalog_path)["vulnerabilities"]
            self.assertEqual(len(entries), 2)
            existing = next(e for e in entries if e["id"] == existing_id)
            self.assertEqual(existing["origin"]["classification"], "triggered")
            self.assertEqual(existing["origin"]["poc"], f"pocs/{existing_id}/poc")
            self.assertEqual(
                [line.split("\t")[0] for line in cases_path.read_text(encoding="utf-8").splitlines()
                 if line and not line.startswith("#")],
                [existing_id],
            )

            baseline = read_json(target / "latest_data" / "baseline.json")
            record = baseline["repos"]["ffmpeg"][dup_iid]
            self.assertEqual(record["classification"], "duplicate")
            self.assertEqual(record["status"], "valid")
            self.assertEqual(record["entry_id"], existing_id)
            self.assertEqual(record["duplicate_of"], existing_id)
            self.assertEqual(record["published"], "duplicate")
            self.assertTrue(record["has_poc"])
            self.assertEqual(record["poc"], f"pocs/{existing_id}/poc")
            self.assertEqual(ff_summary["verification"]["status"], "pass")

            analysis = read_json(target / VERSION / "_analysis" / "ffmpeg.json")
            self.assertEqual(analysis["counts"]["duplicate"], 1)
            item = next(r for r in analysis["alerts"] if r["iid"] == dup_iid)
            self.assertEqual(item["duplicate_of"], existing_id)
            self.assertTrue(item["has_poc"])
            summary_md = (target / VERSION / "_analysis" / "summary.md").read_text(encoding="utf-8")
            self.assertIn("已有重复问题 (duplicate)", summary_md)

    def test_baseline_is_versioned_under_latest_data_and_version_dir(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "vul"
            b14 = {"schema_version": 1, "repos": {"ffmpeg": {"a": {"status": "valid"}}}}
            pipeline.save_baseline(target, b14, target / "12-14")
            self.assertFalse((target / "baseline.json").exists())
            self.assertFalse((target / "12-14" / "_baseline.json").exists())
            self.assertEqual(read_json(target / "latest_data" / "baseline.json"), b14)
            self.assertEqual(read_json(target / "12-14" / "baseline.json"), b14)

            b15 = {"schema_version": 1, "repos": {"ffmpeg": {"b": {"status": "valid"}}}}
            pipeline.save_baseline(target, b15, target / "12-15")
            self.assertEqual(read_json(target / "12-14" / "baseline.json"), b14)
            self.assertEqual(read_json(target / "12-15" / "baseline.json"), b15)
            self.assertEqual(read_json(target / "latest_data" / "baseline.json"), b15)

    def test_load_baseline_reads_legacy_root_location(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "vul"
            target.mkdir(parents=True)
            legacy = {"schema_version": 1, "repos": {"ffmpeg": {"a": {"status": "valid"}}}}
            write_json(target / "baseline.json", legacy)
            self.assertEqual(pipeline.load_baseline(target), legacy)

    def test_agent_missing_iid_fails_repo_without_changes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            ff_repo = make_repo(target / "latest_data", "ffmpeg")
            mock_path, ff_alerts, _ = _mock_payload(root, self.collections)
            data = read_json(mock_path)
            data["ffmpeg"]["results"] = data["ffmpeg"]["results"][:2]
            write_json(mock_path, data)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertEqual(len(report["errors"]), 1)
            self.assertIn("missing alerts", report["errors"][0]["error"])
            self.assertEqual(read_json(ff_repo / "payload" / "vulnerabilities.json")["vulnerabilities"], [])

    def test_agent_no_poc_requires_reason(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            make_repo(target / "latest_data", "ffmpeg")
            mock_path, _, _ = _mock_payload(root, self.collections)
            data = read_json(mock_path)
            for item in data["ffmpeg"]["results"]:
                if item["classification"] == "disputed":
                    item["reason"] = ""
            write_json(mock_path, data)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertEqual(len(report["errors"]), 1)
            self.assertIn("must provide a non-empty reason", report["errors"][0]["error"])

    def test_agent_disputed_decoder_rejects_unattempted_reason(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            make_repo(target / "latest_data", "ffmpeg")
            mock_path, _, _ = _mock_payload(root, self.collections)
            data = read_json(mock_path)
            for item in data["ffmpeg"]["results"]:
                if item["classification"] == "disputed":
                    item["reason"] = "MLP 码流复杂，本次未构造出可触发输入"
                    item.pop("attempts", None)
            write_json(mock_path, data)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertEqual(len(report["errors"]), 1)
            self.assertIn("must actually attempt PoC construction", report["errors"][0]["error"])

    def test_agent_duplicate_requires_duplicate_of(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "vul"
            make_repo(target / "latest_data", "ffmpeg")
            mock_path, _, _ = _mock_payload(root, self.collections)
            data = read_json(mock_path)
            item = data["ffmpeg"]["results"][0]
            item["classification"] = "duplicate"
            item["reason"] = "same issue as existing entry"
            item.pop("duplicate_of", None)
            item.pop("poc_path", None)
            write_json(mock_path, data)
            report = pipeline.run_update(
                FEEDBACK_MOCK, VERSION, target, tolerant=True,
                agent="mock", mock_results=mock_path,
            )
            self.assertEqual(len(report["errors"]), 1)
            self.assertIn("must provide duplicate_of", report["errors"][0]["error"])

    def test_cli_parser_requires_policy_and_runs(self):
        parser = cli.build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args([
                "update", "--source-dir", "feedback-mock",
                "--update-version", VERSION, "--target-dir", "vul",
            ])
        args = parser.parse_args([
            "update", "--source-dir", "feedback-mock",
            "--update-version", VERSION, "--target-dir", "vul",
            "--no-tolerant", "--agent", "icode", "--only-night",
        ])
        self.assertFalse(args.tolerant)
        self.assertEqual(args.agent, "icode")
        self.assertTrue(args.only_night)


if __name__ == "__main__":
    unittest.main()
