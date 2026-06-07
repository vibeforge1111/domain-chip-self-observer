import sys
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .runtime import build_failure_output, process_handoff_payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="domain-chip-self-observer")
    parser.add_argument("hook", choices=["packets"])
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    output_path = Path(args.output)

    try:
        payload = json.loads(input_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        result = build_failure_output("Input payload file is missing.", returncode=2)
    except json.JSONDecodeError as exc:
        result = build_failure_output(f"Input payload is not valid JSON: {exc}", returncode=2)
    else:
        result = process_handoff_payload(payload)

    try:
        output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"Error writing output to {output_path}: {exc}", file=sys.stderr)
        sys.exit(1)
    return int(result.get("returncode") or 0)
