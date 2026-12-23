#!/usr/bin/env python3
"""Attach a natively tested Apple Silicon artifact to its exact-commit release.

Run only after the locked release-profile test suite has passed on macOS arm64.
The base Linux/Windows release must exist. Never overwrite release assets.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import urllib.request
import re
import subprocess
import tempfile
import time
from pathlib import Path

from artifact_privacy import scan_binary

REPO = "PlutoPlan/velka-core"
ASSET = "vault-cli-macos-arm64"
BASE = {
    "vault-cli-linux-x86_64",
    "vault-cli-windows-x86_64.exe",
    "vault-cli-linux-x86_64.sha256",
    "vault-cli-windows-x86_64.exe.sha256",
    "SHA256SUMS-linux-windows.txt",
}


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def checksum(path: Path, sidecar: Path) -> None:
    if path.name != ASSET or sidecar.name != ASSET + ".sha256":
        raise ValueError("Unexpected Apple Silicon binary or checksum name")
    if sidecar.read_text(encoding="utf-8").strip() != f"{digest(path)}  {ASSET}":
        raise ValueError("Apple Silicon binary checksum mismatch")


def gh(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["gh", *args], check=check, capture_output=True, text=True)


def state(tag: str, commit: str) -> dict | None:
    result = gh("release", "view", tag, "--repo", REPO, "--json", "isDraft,tagName,assets,body", check=False)
    if result.returncode != 0:
        # A missing base release is recoverable while Linux/Windows build.
        # Other failures are surfaced, not treated as authorization.
        if "release not found" in result.stderr.lower() or "not found" in result.stderr.lower():
            return None
        raise RuntimeError("Could not inspect the public release")
    release = json.loads(result.stdout)
    if release["isDraft"]:
        return None
    ref = json.loads(gh("api", f"repos/{REPO}/git/ref/tags/{tag}").stdout)["object"]
    if release["tagName"] != tag or ref.get("sha") != commit or ref.get("type") != "commit":
        raise ValueError("Release tag does not point to the tested public commit")
    names = {a["name"] for a in release["assets"]}
    if not BASE <= names:
        raise ValueError("Base release assets are incomplete")
    return release


def download(tag: str, name: str, folder: Path) -> Path:
    gh("release", "download", tag, "--repo", REPO, "--pattern", name, "--dir", str(folder))
    return folder / name


def notes(commit: str) -> str:
    return (
        f"Native CLI binaries from public commit {commit}.\n\n"
        "Available: Linux x86-64, Windows x86-64 and macOS Apple silicon "
        "(native tests and checksums passed).\n"
        "macOS Intel: not provided; source build not verified on Intel.\n\n"
        "Each executable has its own .sha256 checksum. "
        "SHA256SUMS-linux-windows.txt covers the base pair. "
        "See the README for verification and source-build fallback. "
        "Binaries are unsigned and not notarized."
    )


def authorize_public_attachment() -> None:
    try:
        with urllib.request.urlopen("https://api.github.com/repos/PlutoPlan/velka-core", timeout=10) as response:
            data = json.load(response)
    except (OSError, ValueError):
        raise ValueError("Cannot verify public Core visibility; no upload permitted") from None
    if data.get("full_name") != REPO or data.get("private") is not False or data.get("visibility") != "public":
        raise ValueError("Core is not public; no upload permitted")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        if os.environ.get("GITHUB_REPOSITORY") != REPO or os.environ.get("GITHUB_REF") != "refs/heads/main":
            raise ValueError("Refusing attachment outside the approved public release workflow")
    else:
        if os.environ.get("VELKA_CORE_PUBLICATION_APPROVED") != "true":
            raise ValueError("Local public artifact attachment requires new owner privacy approval")
        user = json.loads(gh("api", "user").stdout)
        if user.get("login", "").casefold() != "plutoplan" or user.get("id") != 367803608:
            raise ValueError("Local uploader is not the approved brand account")


def attach(commit: str, asset: Path, wait_seconds: int = 0) -> str:
    authorize_public_attachment()
    scan_binary(asset)
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("Use the full tested public commit SHA")
    sidecar = asset.with_name(ASSET + ".sha256")
    checksum(asset, sidecar)
    tag = f"cli-{commit}"
    deadline = time.monotonic() + wait_seconds
    while (release := state(tag, commit)) is None:
        if time.monotonic() >= deadline:
            raise RuntimeError("Base Linux/Windows release is not yet published; retry attachment after it passes")
        time.sleep(min(10, max(0, deadline - time.monotonic())))
    with tempfile.TemporaryDirectory(prefix="velka-mac-release-verify-") as tmp:
        folder = Path(tmp)
        names = {a["name"] for a in release["assets"]}
        # Publish the checksum first; don't leave a visible binary without a
        # checksum, even if an upload is interrupted. Never use --clobber.
        if ASSET in names and sidecar.name not in names:
            raise ValueError("Existing binary is missing its checksum; manual verification required")
        if sidecar.name not in names:
            result = gh("release", "upload", tag, str(sidecar), "--repo", REPO, check=False)
            if result.returncode != 0:
                # Concurrent trusted CI or local fallback may have uploaded it.
                current = state(tag, commit)
                if current is None or sidecar.name not in {a["name"] for a in current["assets"]}:
                    raise RuntimeError("Checksum upload did not complete")
        existing_checksum = download(tag, sidecar.name, folder)
        current = state(tag, commit)
        if current is None:
            raise RuntimeError("Published release disappeared")
        if ASSET not in {a["name"] for a in current["assets"]}:
            if existing_checksum.read_text(encoding="utf-8").strip() != sidecar.read_text(encoding="utf-8").strip():
                # A different native build has reserved the checksum. Let that
                # build finish; never overwrite or pair unlike binaries.
                raise ValueError("Another build reserved a different checksum; wait for its matching binary")
            result = gh("release", "upload", tag, str(asset), "--repo", REPO, check=False)
            if result.returncode != 0:
                current = state(tag, commit)
                if current is None or ASSET not in {a["name"] for a in current["assets"]}:
                    raise RuntimeError("Binary upload did not complete")
        # Verify the actual bytes served by GitHub, even when a concurrent
        # native build won the race. No existing binary or checksum overwritten.
        existing_binary = download(tag, ASSET, folder)
        checksum(existing_binary, existing_checksum)
        scan_binary(existing_binary)
    # Both native builders set the same deterministic notes, so concurrent
    # updates are harmless. This never changes the release's Latest status.
    gh("release", "edit", tag, "--repo", REPO, "--notes", notes(commit))
    return f"https://github.com/{REPO}/releases/tag/{tag}"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--commit", required=True)
    p.add_argument("--asset", type=Path, required=True)
    p.add_argument("--wait-seconds", type=int, default=0)
    a = p.parse_args()
    if not 0 <= a.wait_seconds <= 900:
        p.error("wait-seconds must be between 0 and 900")
    print(attach(a.commit, a.asset, a.wait_seconds))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
