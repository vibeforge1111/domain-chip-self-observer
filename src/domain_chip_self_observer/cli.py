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

    input_path = Path(args.input).resolve()
    output_path = Path(args.output).resolve()

    # Prevent path traversal: ensure paths are within current working directory
    cwd = Path.cwd().resolve()
    try:
        input_path.relative_to(cwd)
    except ValueError:
        result = build_failure_output("Input path must be within the working directory.", returncode=2)
        output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return 2
    try:
        output_path.relative_to(cwd)
    except ValueError:
        result = build_failure_output("Output path must be within the working directory.", returncode=2)
        output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return 2

    try:
        payload = json.loads(input_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        result = build_failure_output("Input payload file is missing.", returncode=2)
    except json.JSONDecodeError as exc:
        result = build_failure_output(f"Input payload is not valid JSON: {exc}", returncode=2)
    else:
        result = process_handoff_payload(payload)

    output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return int(result.get("returncode") or 0)
