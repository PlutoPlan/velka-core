#!/usr/bin/env python3
"""Build and validate native desktop binaries without publishing personal metadata.

Rust/C path remapping is best effort; final byte scanning is mandatory for a
release. This tool never uploads any artifact.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import platform
import shlex
import subprocess
from pathlib import Path

TARGETS = {
    "x86_64-unknown-linux-gnu": ("Linux", {"x86_64", "amd64"}, "vault-cli-linux-x86_64"),
    "x86_64-pc-windows-msvc": ("Windows", {"x86_64", "amd64"}, "vault-cli-windows-x86_64.exe"),
    "aarch64-apple-darwin": ("Darwin", {"arm64", "aarch64"}, "vault-cli-macos-arm64"),
}


def variants(path: str) -> set[str]:
    return {path, path.replace("\\", "/"), path.replace("/", "\\")}


def personal_markers() -> dict[str, set[str]]:
    """Host values stay in memory and are never printed or committed."""
    home = Path.home()
    markers = {"host-home-path": variants(str(home)) | variants(str(home.resolve()))}
    user = getpass.getuser()
    if len(user) >= 4 and user.casefold() not in {"runner", "runneradmin", "root", "ubuntu", "build"}:
        markers["host-account"] = {user}
    for field, label in (("user.name", "global-git-name"), ("user.email", "global-git-email")):
        result = subprocess.run(["git", "config", "--global", field], capture_output=True, text=True)
        value = result.stdout.strip()
        v = value.casefold()
        if len(value) >= 4 and "plutoplan" not in v and "github-actions" not in v and v not in {"runner", "runneradmin"}:
            markers[label] = {value}
    return markers


def marker_hits(blob: bytes, markers: dict[str, set[str]]) -> list[str]:
    lower = blob.lower()
    found = []
    for label, values in markers.items():
        if any(text and any(text.casefold().encode(enc) in lower for enc in ("utf-8", "utf-16le", "utf-16be"))
               for text in values):
            found.append(label)
    return sorted(found)


def scan_binary(asset: Path, markers: dict[str, set[str]] | None = None) -> None:
    values = dict(personal_markers() if markers is None else markers)
    values["unremapped-developer-path"] = {"/Users/", "/home/", "\\Users\\", "/c/Users/", "/d/Users/"}
    hits = marker_hits(asset.read_bytes(), values)
    if hits:
        raise ValueError("Artifact privacy scan blocked release; matched categories: " + ", ".join(hits))


def remapped_environment(source: Path) -> dict[str, str]:
    env = os.environ.copy()
    home = Path.home()
    mapping: dict[str, str] = {}
    for path, alias in (
        (home, "/velka/build-home"),
        (Path(os.environ.get("CARGO_HOME", home / ".cargo")), "/velka/cargo"),
        (Path(os.environ.get("RUSTUP_HOME", home / ".rustup")), "/velka/rustup"),
        (source, "/velka/source"),
    ):
        for value in variants(str(path.absolute())) | variants(str(path.resolve())):
            mapping[value] = alias
    args = []
    for path, alias in sorted(mapping.items(), key=lambda p: len(p[0])):
        args += ["--remap-path-prefix", f"{path}={alias}"]
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_BUILD_TARGET_DIR", None)
    env["CARGO_TARGET_DIR"] = str((source / "rust" / "target").resolve())
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(args)
    if os.name != "nt":
        # C dependency __FILE__ and debug paths may be independent of rustc.
        flags = []
        for path, alias in sorted(mapping.items(), key=lambda p: len(p[0])):
            if path.startswith("/"):
                flags += [f"-ffile-prefix-map={path}={alias}", f"-fdebug-prefix-map={path}={alias}"]
        env["CC_SHELL_ESCAPED_FLAGS"] = "1"
        env["CFLAGS"] = shlex.join(flags)
        env["CXXFLAGS"] = shlex.join(flags)
    return env


def checked(command: list[str], env: dict[str, str], markers: dict[str, set[str]]) -> None:
    result = subprocess.run(command, env=env, capture_output=True, text=True)
    # Never emit raw build diagnostics containing host usernames or paths.
    text = result.stdout + result.stderr
    for values in markers.values():
        for value in sorted(values, key=len, reverse=True):
            if value:
                import re
                text = re.sub(re.escape(value), "[redacted]", text, flags=re.IGNORECASE)
    print(text, end="")
    if result.returncode:
        raise RuntimeError("Native build/test command failed; see redacted diagnostics")


def build(target: str, asset_name: str, dist: Path, offline: bool) -> None:
    os_name, machines, expected = TARGETS[target]
    if platform.system() != os_name or platform.machine().casefold() not in machines or asset_name != expected:
        raise ValueError("Release build must execute and test on the declared native platform")
    if dist.exists() and any(dist.iterdir()):
        raise ValueError("Release output directory must be new or empty")
    source = Path.cwd()
    env = remapped_environment(source)
    compiler = subprocess.run(["rustc", "--version"], capture_output=True, text=True, check=True).stdout.split()
    if len(compiler) < 2 or compiler[1] != "1.98.1":
        raise ValueError("Use the pinned Rust release toolchain")
    markers = personal_markers()
    common = ["--manifest-path", "rust/Cargo.toml", "--locked"] + (["--offline"] if offline else [])
    checked(["cargo", "test", *common, "--release", "--target", target], env, markers)
    if os_name == "Linux":
        checked(["cargo", "clippy", *common, "--all-targets", "--", "-D", "warnings"], env, markers)
    checked(["cargo", "build", *common, "--release", "-p", "vault-cli", "--target", target], env, markers)
    binary_name = "vault-cli.exe" if os_name == "Windows" else "vault-cli"
    source_asset = Path(env["CARGO_TARGET_DIR"]) / target / "release" / binary_name
    dist.mkdir(parents=True, exist_ok=True)
    asset = dist / asset_name
    import shutil
    shutil.copy2(source_asset, asset)
    scan_binary(asset, markers)
    checked([str(asset.resolve()), "--version"], env, markers)
    checked([str(asset.resolve()), "--help"], env, markers)
    with asset.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    asset.with_name(asset.name + ".sha256").write_text(f"{digest}  {asset.name}\n", encoding="utf-8")
    print("Native tests, metadata privacy scan and SHA-256 passed.")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("asset", type=Path)
    b = sub.add_parser("build")
    b.add_argument("--target", choices=sorted(TARGETS), required=True)
    b.add_argument("--asset", required=True)
    b.add_argument("--dist", type=Path, default=Path("dist"))
    b.add_argument("--offline", action="store_true")
    a = p.parse_args()
    if a.command == "scan":
        scan_binary(a.asset)
        print("Artifact metadata privacy scan passed.")
    else:
        build(a.target, a.asset, a.dist, a.offline)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
