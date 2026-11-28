#!/usr/bin/env python3
"""Verify official PyPI wheel metadata and prepare a hash-locked offline wheelhouse."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "requirements" / "semgrep-py312-linux-x86_64.lock"
RECORD = ROOT / "requirements" / "semgrep-py312-linux-x86_64.lock.json"
PYPI = "https://pypi.org/pypi/{name}/{version}/json"
USER_AGENT = "covil-inspect-dependency-lock/1.0"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def pypi_release(name: str, version: str) -> dict:
    url = PYPI.format(name=name, version=version)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200 or response.geturl() != url:
                raise RuntimeError(f"PyPI response URL/status mismatch for {name}=={version}")
            return json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Could not verify official PyPI metadata for {name}=={version}: {error}") from error


def declared_license(info: dict) -> str:
    expression = info.get("license_expression")
    if isinstance(expression, str) and expression.strip():
        return expression.strip()
    value = info.get("license")
    if isinstance(value, str) and value.strip() and value.strip().lower() not in {"unknown", "license :: other/proprietary license"}:
        return value.strip().replace("\n", " ")[:256]
    classifiers = [entry.split("::", 1)[1].strip() for entry in info.get("classifiers", [])
                   if entry.startswith("License ::")]
    return "; ".join(classifiers) if classifiers else "UNDECLARED_BY_PYPI"


def wheel_license(path: Path) -> str | None:
    try:
        with ZipFile(path) as archive:
            candidates = [name for name in archive.namelist()
                          if ".dist-info/licenses/" in name.lower() and not name.endswith("/")]
            text = "\n".join(archive.read(name).decode("utf-8", errors="replace")[:64_000]
                             for name in candidates).lower()
    except (OSError, BadZipFile):
        return None
    if "permission is hereby granted, free of charge" in text and "the software is provided" in text and "as is" in text:
        return "MIT (wheel license text; PyPI project field undeclared)"
    if "redistribution and use in source and binary forms" in text and (
        "neither the name" in text or "may not be used to endorse" in text
    ):
        return "BSD-3-Clause (wheel license text; PyPI project field undeclared)"
    if "redistribution and use in source and binary forms" in text:
        return "BSD-style (wheel license text; exact SPDX identifier not declared by PyPI)"
    return None


def verify_official(package: dict) -> dict:
    if not re.fullmatch(r"[a-f0-9]{64}", package.get("sha256", "")):
        raise RuntimeError(f"Invalid SHA-256 in lock for {package.get('name')}")
    release = pypi_release(package["name"], package["version"])
    matching = [item for item in release.get("urls", []) if item.get("filename") == package["filename"]]
    if len(matching) != 1:
        raise RuntimeError(f"PyPI does not publish the locked artifact {package['filename']}")
    artifact = matching[0]
    if artifact.get("digests", {}).get("sha256") != package["sha256"]:
        raise RuntimeError(f"PyPI SHA-256 does not match lock for {package['filename']}")
    if not artifact.get("url", "").startswith("https://files.pythonhosted.org/"):
        raise RuntimeError(f"Unexpected PyPI artifact origin for {package['filename']}")
    return {**package, "url": artifact["url"], "license": declared_license(release["info"])}


def generate(wheelhouse: Path) -> None:
    if sys.version_info[:2] != (3, 12) or platform.system() != "Linux" or platform.machine() not in {"x86_64", "amd64"}:
        raise RuntimeError("Lock target is Python 3.12 on Linux x86_64 only")
    wheels = sorted(wheelhouse.glob("*.whl"))
    if not wheels:
        raise RuntimeError(f"No wheels found in {wheelhouse}")
    packages: list[dict] = []
    seen: set[str] = set()
    for wheel in wheels:
        name, version, _, _ = parse_wheel_filename(wheel.name)
        canonical = canonicalize_name(str(name))
        if canonical in seen:
            raise RuntimeError(f"More than one wheel for {canonical}; use a single target-platform wheelhouse")
        seen.add(canonical)
        item = {"name": canonical, "version": str(version), "filename": wheel.name, "sha256": sha256(wheel)}
        official = verify_official(item)
        if official["license"] == "UNDECLARED_BY_PYPI":
            official["license"] = wheel_license(wheel) or "UNDECLARED_BY_PYPI_AND_WHEEL"
        packages.append(official)
    semgrep = next((item for item in packages if item["name"] == "semgrep"), None)
    if semgrep is None or semgrep["version"] != "1.187.0":
        raise RuntimeError("Wheelhouse must include semgrep==1.187.0")
    packages.sort(key=lambda item: item["name"])
    record = {
        "schema": "covil-semgrep-wheel-lock-v1",
        "target": {"python": "3.12", "platform": "linux-x86_64", "distribution": "Ubuntu 24.04"},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "metadata_source": "https://pypi.org/pypi/{normalized-name}/{exact-version}/json",
        "packages": packages,
    }
    RECORD.parent.mkdir(parents=True, exist_ok=True)
    RECORD.write_text(json.dumps(record, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    lines = ["# Semgrep CE 1.187.0 dependency closure; Linux x86_64 / Python 3.12.",
             "# SHA-256 values verified against each exact release's official PyPI JSON metadata."]
    for item in packages:
        lines.append(f"{item['name']}=={item['version']} \\")
        lines.append(f"    --hash=sha256:{item['sha256']}")
    LOCK.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"PyPI hashes verified for {len(packages)} wheels; lock written to {LOCK.relative_to(ROOT)}")


def verify(wheelhouse: Path, check_pypi: bool) -> dict:
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    if record.get("schema") != "covil-semgrep-wheel-lock-v1" or record.get("target") != {
        "python": "3.12", "platform": "linux-x86_64", "distribution": "Ubuntu 24.04"
    }:
        raise RuntimeError("Unsupported or malformed Semgrep lock record")
    lock_entries = {canonicalize_name(str(parse_wheel_filename(item["filename"])[0])): item for item in record["packages"]}
    if not lock_entries or len(lock_entries) != len(record["packages"]):
        raise RuntimeError("Duplicate or empty package set in lock record")
    if not any(name == "semgrep" and item["version"] == "1.187.0" for name, item in lock_entries.items()):
        raise RuntimeError("Semgrep 1.187.0 is missing from the lock")
    files = {path.name: path for path in wheelhouse.glob("*.whl")}
    expected_names = {item["filename"] for item in lock_entries.values()}
    if set(files) != expected_names:
        raise RuntimeError("Wheelhouse does not contain exactly the locked wheel artifacts")
    for item in lock_entries.values():
        if sha256(files[item["filename"]]) != item["sha256"]:
            raise RuntimeError(f"Local wheel SHA-256 mismatch: {item['filename']}")
        if check_pypi:
            verify_official(item)
    lines = ["# Semgrep CE 1.187.0 dependency closure; Linux x86_64 / Python 3.12.",
             "# SHA-256 values verified against each exact release's official PyPI JSON metadata."]
    for name in sorted(lock_entries):
        item = lock_entries[name]
        lines.extend([f"{name}=={item['version']} \\", f"    --hash=sha256:{item['sha256']}"])
    if LOCK.read_text(encoding="utf-8") != "\n".join(lines) + "\n":
        raise RuntimeError("Requirements lock and provenance JSON do not match")
    print(f"Verified {len(lock_entries)} locked wheels" + (" against PyPI" if check_pypi else " locally"))
    return record


def download(wheelhouse: Path) -> None:
    verify_lock_metadata()
    wheelhouse.mkdir(parents=True, exist_ok=True, mode=0o700)
    cmd = [sys.executable, "-m", "pip", "download", "--only-binary=:all:", "--no-deps",
           "--require-hashes", "--dest", str(wheelhouse), "-r", str(LOCK)]
    subprocess.run(cmd, check=True)
    verify(wheelhouse, check_pypi=True)


def verify_lock_metadata() -> None:
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    for package in record["packages"]:
        verify_official(package)
    print(f"Verified official PyPI metadata for {len(record['packages'])} lock entries")


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="action", required=True)
    gen = subparsers.add_parser("generate", help="Generate the committed lock from verified target wheels")
    gen.add_argument("--wheelhouse", type=Path, required=True)
    dl = subparsers.add_parser("download", help="Download only hash-locked official wheels as the current user")
    dl.add_argument("--wheelhouse", type=Path, required=True)
    check = subparsers.add_parser("verify", help="Verify local wheels and, optionally, official PyPI hashes")
    check.add_argument("--wheelhouse", type=Path, required=True)
    check.add_argument("--pypi", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "generate":
            generate(args.wheelhouse)
        elif args.action == "download":
            download(args.wheelhouse)
        else:
            verify(args.wheelhouse, check_pypi=args.pypi)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Erro: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
