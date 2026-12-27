#!/usr/bin/env python3
"""OSURP's target-specific command-line entry point."""
from pathlib import Path

from runtime_patcher.cli import main as generic_main

BASE_DIR = Path(__file__).resolve().parent


def main() -> int:
    return generic_main(
        app_name="OSURP",
        default_config=BASE_DIR / "osurp.toml",
        debug_output_name="osurp-debug.jsonl",
        debug_output_path=BASE_DIR / "osurp-debug.jsonl",
    )


if __name__ == "__main__":
    raise SystemExit(main())
