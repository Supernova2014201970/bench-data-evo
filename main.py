#!/usr/bin/env python3
"""CLI for the version update pipeline.

Only the version update chain is kept:

    python main.py update \
        --source-dir feedback \
        --update-version 12-14 \
        --target-dir vul \
        --tolerant \
        --agent icode
"""

import argparse
import json
import sys
from pathlib import Path

from common import BenchError
from pipeline import run_update


def build_parser():
    parser = argparse.ArgumentParser(
        description="Update a vulnerability dataset from a tool feedback version."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    update = subparsers.add_parser(
        "update",
        help="collect alerts, verify unrecognized ones with an agent, refresh target repos and baseline",
    )
    update.add_argument("--source-dir", required=True, help="Feedback root directory")
    update.add_argument("--update-version", required=True, help="Version directory under source-dir")
    update.add_argument("--target-dir", required=True, help="Target vulnerability dataset root")
    policy = update.add_mutually_exclusive_group(required=True)
    policy.add_argument(
        "--tolerant", dest="tolerant", action="store_true",
        help="triggered and disputed alerts are both valid",
    )
    policy.add_argument(
        "--no-tolerant", dest="tolerant", action="store_false",
        help="only triggered alerts are valid; disputed alerts are invalid",
    )
    update.add_argument(
        "--agent", default="icode",
        help="Agent adapter to execute the per-repo PoC task (icode or mock; default: icode)",
    )
    update.add_argument(
        "--mock-results",
        help="JSON result mapping used by --agent mock (for deterministic validation)",
    )
    update.add_argument(
        "--max-agent-attempts", type=int, default=3,
        help="Maximum repo-agent attempts after failed image build/verify (default: 3)",
    )
    update.add_argument("--agent-profile", default="Code", help="iCode agent profile (default: Code)")
    update.add_argument("--agent-model", help="Optional iCode model override")
    update.add_argument("--agent-timeout", type=int, default=86400, help="Agent timeout in seconds")
    update.add_argument(
        "--verify-timeout", type=int, default=86400,
        help="Timeout in seconds for each verification script (default: 86400 / 24h)",
    )
    update.add_argument(
        "--image-build-timeout", type=int, default=7200,
        help="Timeout in seconds for docker build of each repository image",
    )
    update.add_argument(
        "--docker-build-arg", action="append", default=[],
        help="Extra docker build arg as KEY=VALUE (repeatable), e.g. "
             "LLVM_PROJECT_URL=http://host.docker.internal:8000/llvm-project-14.0.6.src.tar.xz",
    )
    update.add_argument(
        "--only-night", action="store_true",
        help="Only start a new repo during 21:00-06:00 local time; finish the running repo, then wait for the next 21:00",
    )
    update.add_argument("--output", help="Optional path to also write the update report JSON")
    return parser


def main(argv=None):
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    args = build_parser().parse_args(argv)
    try:
        report = run_update(
            source_dir=args.source_dir,
            update_version=args.update_version,
            target_dir=args.target_dir,
            tolerant=args.tolerant,
            agent=args.agent,
            mock_results=args.mock_results,
            max_agent_attempts=args.max_agent_attempts,
            agent_profile=args.agent_profile,
            agent_model=args.agent_model,
            agent_timeout=args.agent_timeout,
            verify_timeout=args.verify_timeout,
            image_build_timeout=args.image_build_timeout,
            docker_build_args=args.docker_build_arg,
            only_night=args.only_night,
        )
    except BenchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n",
        )
    return 1 if report.get("errors") else 0


if __name__ == "__main__":
    raise SystemExit(main())
