#!/usr/bin/env python3
"""Fetch the pinned .NET profiling SDK headers used to build OSURP's profiler."""

from __future__ import annotations

import hashlib
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / "sdk-cache"
REPOSITORY_COMMIT = "0548526c92d9ade7f272bf53fbd9c04fc2618688"

# Git blob SHA-1 values from the pinned dotnet/samples commit. These verify
# every downloaded file against the exact upstream Git object.
FILES = {
    "sdk/cor.h": "73d37a441174314ecaf1f1eb7f389df8c5fa75f5",
    "sdk/corerror.h": "6f0be602583ee1f53c427024006ccac260894f3e",
    "sdk/corhdr.h": "069648812a50649bc6d924a49d6a40d9b29a49d7",
    "sdk/corprof.h": "2bbc2ad421cbea3b40bd7debf51963a101c14789",
    "guids.cpp": "ca585f5116a68ef0cc53d5f9d1848fcadb6c8f31",
    "profilercommon.h": "f34d0702976832b3dfeda0477d0f9b43e9e03c26",
    "profilerstring.h": "077ea45c61602a90546f4ce6290f88e2a90ad0b8",
    "unix/ole2.h": "58d7b684513686d508d287b6751f4c32b8c7e739",
    "unix/poppack.h": "0c79f66667eb78602d6805592653d17690566152",
    "unix/profiler_defines.h": "2cc54afbddb3fe74e87d0940dc78542324db6e7e",
    "unix/pshpack1.h": "85028d0c6f17756d2e289d3bf35a61009cea6e85",
    "unix/rpc.h": "e3c6f5400dddc59691d21725d5c0a848f8109d43",
    "unix/rpcndr.h": "7402c296595d640d4ade122b988c02681fa9959a",
    "unix/specstrings.h": "36517ac814ef5b9a46592f90f5742d68624cec39",
    "unix/unknwn.h": "970766889944bccb25a4748a4f11fd85de12efa1",
    "unix/windows.h": "c3a9c215bae8b11e02575066fbd837e37f2e3d8f",
    "unix/winerror.h": "554825f43f7da296b7f13046ccea994635285c40",
}


def git_blob_sha1(content: bytes) -> str:
    header = f"blob {len(content)}\0".encode("ascii")
    return hashlib.sha1(header + content).hexdigest()


def download_pinned_file(url: str, attempts: int = 5) -> bytes:
    """Download a pinned source file with bounded retry for transient failures."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "OSURP-profiler-sdk/1"},
    )
    retryable_statuses = {408, 425, 429, 500, 502, 503, 504}

    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code not in retryable_statuses or attempt + 1 == attempts:
                raise
            delay = min(2 ** attempt, 16)
            print(
                f"[profiler-sdk] HTTP {exc.code}; retrying in {delay}s "
                f"({attempt + 1}/{attempts - 1})",
                file=sys.stderr,
            )
            time.sleep(delay)
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            if attempt + 1 == attempts:
                raise
            delay = min(2 ** attempt, 16)
            print(
                f"[profiler-sdk] transient download error ({exc}); retrying in {delay}s "
                f"({attempt + 1}/{attempts - 1})",
                file=sys.stderr,
            )
            time.sleep(delay)

    raise RuntimeError("download retry loop exhausted")


def patch_unix_header(relative_path: str, content: bytes) -> bytes:
    """Apply the Unix calling-convention compatibility fix to the SDK header."""
    if relative_path != "unix/profiler_defines.h":
        return content

    definition = b"#define __cdecl\n"
    if definition in content:
        return content

    anchor = b"#define __stdcall\n"
    if anchor not in content:
        raise ValueError("Could not find __stdcall in unix/profiler_defines.h")

    return content.replace(anchor, anchor + definition, 1)


def main() -> int:
    for relative_path, expected_sha in FILES.items():
        destination = CACHE / relative_path
        if destination.is_file():
            content = destination.read_bytes()

            # Accept our locally patched Unix header while still validating
            # its unmodified contents against the pinned upstream Git blob.
            upstream_content = content
            if relative_path == "unix/profiler_defines.h":
                upstream_content = content.replace(b"#define __cdecl\n", b"", 1)

            if git_blob_sha1(upstream_content) == expected_sha:
                patched = patch_unix_header(relative_path, content)
                if patched != content:
                    destination.write_bytes(patched)
                continue

        url = (
            "https://raw.githubusercontent.com/dotnet/samples/"
            f"{REPOSITORY_COMMIT}/core/profiling/common/{relative_path}"
        )
        print(f"[profiler-sdk] Fetching {relative_path}")
        try:
            content = download_pinned_file(url)
        except (OSError, urllib.error.URLError) as exc:
            print(f"error: failed to download {relative_path}: {exc}", file=sys.stderr)
            return 1

        actual_sha = git_blob_sha1(content)
        if actual_sha != expected_sha:
            print(
                f"error: integrity check failed for {relative_path}: "
                f"expected {expected_sha}, got {actual_sha}",
                file=sys.stderr,
            )
            return 1

        content = patch_unix_header(relative_path, content)

        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)

    print(f"[profiler-sdk] Verified {len(FILES)} pinned headers.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
