"""Small, testable Colab helpers for a local Ollama runtime."""

from __future__ import annotations

import ipaddress
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, Iterable


REQUIRED_INSTALLER_COMMANDS = ("curl", "tar", "zstd")
APT_PACKAGES = {
    "curl": "curl",
    "tar": "tar",
    "zstd": "zstd",
}
LISTEN_STATE = "0A"
OLLAMA_RELEASE_TAG = "v0.40.19"
OLLAMA_RELEASE_MANIFEST_SHA256 = "9f41f175fc86149112000b8d02c94beb2cb967cfb535880034dd2597ab8e96aa"
OLLAMA_RELEASE_ASSET = "ollama-linux-amd64.tar.zst"
OLLAMA_RELEASE_ASSET_SHA256 = "8eb99f9dd91c82f4c51a2c891415bfbdf07bd43f627d82514c47dfd613d2070f"


class RuntimeSetupError(RuntimeError):
    """A safe setup failure with an operator-facing diagnostic."""


def verify_release_checksum_manifest(
    manifest: bytes,
    *,
    asset_name: str = OLLAMA_RELEASE_ASSET,
    expected_manifest_sha256: str = OLLAMA_RELEASE_MANIFEST_SHA256,
    expected_asset_sha256: str = OLLAMA_RELEASE_ASSET_SHA256,
) -> str:
    actual_manifest_sha256 = hashlib.sha256(manifest).hexdigest()
    if actual_manifest_sha256 != expected_manifest_sha256:
        raise RuntimeSetupError(f"Official Ollama checksum manifest SHA-256 mismatch: {actual_manifest_sha256}")
    matches = []
    for line in manifest.decode("ascii", errors="strict").splitlines():
        fields = line.split()
        if len(fields) != 2:
            continue
        if fields[1].lstrip("*") in (asset_name, f"./{asset_name}"):
            matches.append(fields[0].lower())
    if len(matches) != 1 or matches[0] != expected_asset_sha256:
        raise RuntimeSetupError(f"Official checksum manifest has no unique expected digest for {asset_name}")
    return matches[0]


def sha256_file(path: str | Path, *, chunk_size: int = 8 * 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        while chunk := source.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def extract_verified_ollama_archive(
    archive: str | Path,
    destination: str | Path,
    *,
    expected_sha256: str = OLLAMA_RELEASE_ASSET_SHA256,
    log_path: str | Path,
    popen: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
) -> None:
    archive_path = Path(archive)
    target = Path(destination)
    actual = sha256_file(archive_path)
    if actual != expected_sha256:
        raise RuntimeSetupError(f"Ollama release asset SHA-256 mismatch: expected {expected_sha256}, received {actual}; archive was not extracted")
    if target.exists() and any(target.iterdir()):
        raise RuntimeSetupError(f"Ollama extraction destination is not empty: {target}")
    target.mkdir(parents=True, exist_ok=True)
    log = Path(log_path)
    log.parent.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryFile() as zstd_errors, tempfile.TemporaryFile() as tar_errors:
            decoder = popen(["zstd", "-dc", str(archive_path)], stdout=subprocess.PIPE, stderr=zstd_errors)
            assert decoder.stdout is not None
            try:
                extractor = popen(["tar", "-xf", "-", "-C", str(target)], stdin=decoder.stdout,
                                  stdout=subprocess.DEVNULL, stderr=tar_errors)
            except OSError:
                decoder.kill()
                decoder.wait()
                raise
            decoder.stdout.close()
            tar_code = extractor.wait()
            zstd_code = decoder.wait()
            zstd_errors.seek(0); tar_errors.seek(0)
            zstd_text = zstd_errors.read().decode("utf-8", errors="replace")[-4000:]
            tar_text = tar_errors.read().decode("utf-8", errors="replace")[-4000:]
        log.write_text(f"asset={archive_path.name}\nsha256={actual}\nzstd_exit={zstd_code}\ntar_exit={tar_code}\n--- zstd stderr ---\n{zstd_text}\n--- tar stderr ---\n{tar_text}\n", encoding="utf-8")
        log.chmod(0o600)
    except OSError as error:
        raise RuntimeSetupError(f"Could not extract verified Ollama archive ({type(error).__name__}): {error}; details: {log}") from error
    if zstd_code != 0 or tar_code != 0:
        raise RuntimeSetupError(f"Ollama archive extraction failed (zstd={zstd_code}, tar={tar_code}); details: {log}")
    binary = target / "bin/ollama"
    libraries = target / "lib/ollama"
    if not binary.is_file() or not os.access(binary, os.X_OK) or not libraries.is_dir():
        raise RuntimeSetupError("Verified Ollama archive did not contain executable bin/ollama and lib/ollama")


def publish_ollama_installation(staging: str | Path, install_root: str | Path = "/usr/local") -> Path:
    stage = Path(staging)
    root = Path(install_root)
    source_binary = stage / "bin/ollama"
    source_libraries = stage / "lib/ollama"
    target_binary = root / "bin/ollama"
    target_libraries = root / "lib/ollama"
    if target_binary.exists() or target_binary.is_symlink() or target_libraries.exists() or target_libraries.is_symlink():
        raise RuntimeSetupError("Refusing to replace a pre-existing or partial Ollama installation")
    if not source_binary.is_file() or not os.access(source_binary, os.X_OK) or not source_libraries.is_dir():
        raise RuntimeSetupError("Staged Ollama installation is incomplete")
    (root / "bin").mkdir(parents=True, exist_ok=True)
    (root / "lib").mkdir(parents=True, exist_ok=True)
    os.replace(source_libraries, target_libraries)
    try:
        os.replace(source_binary, target_binary)
    except OSError:
        os.replace(target_libraries, source_libraries)
        raise
    return target_binary


def missing_installer_commands(which: Callable[[str], str | None] = shutil.which) -> list[str]:
    return [name for name in REQUIRED_INSTALLER_COMMANDS if which(name) is None]


def _log_command(path: Path, args: Iterable[str], result: subprocess.CompletedProcess[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as log:
        log.write(f"$ {' '.join(args)}\n")
        log.write(f"exit_code={result.returncode}\n--- stdout ---\n{result.stdout or ''}\n--- stderr ---\n{result.stderr or ''}\n")
    path.chmod(0o600)


def run_logged_command(
    args: list[str],
    *,
    log_path: str | Path,
    env: dict[str, str] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    log = Path(log_path)
    try:
        result = runner(args, text=True, capture_output=True, check=False, env=env)
    except OSError as error:
        failed = subprocess.CompletedProcess(args, 127, "", f"{type(error).__name__}: {error}")
        _log_command(log, args, failed)
        raise RuntimeSetupError(f"Could not start {args[0]} ({type(error).__name__}); details saved to {log}") from error
    _log_command(log, args, result)
    if result.returncode != 0:
        stderr = (result.stderr or "").strip().splitlines()[-8:]
        detail = " | ".join(line[:240] for line in stderr) or "no stderr"
        raise RuntimeSetupError(f"{args[0]} exited with code {result.returncode}: {detail}; full stdout/stderr saved to {log}")
    return result


def prepare_installer_dependencies(
    *,
    log_path: str | Path,
    which: Callable[[str], str | None] = shutil.which,
    geteuid: Callable[[], int] = os.geteuid,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    missing = missing_installer_commands(which)
    if not missing:
        return {"missing": [], "installed": [], "logPath": None}
    if geteuid() != 0:
        raise RuntimeSetupError(f"Missing installer dependencies {', '.join(missing)}; installation requires the authorized Colab root runtime. No package-manager command was run.")
    packages = list(dict.fromkeys(APT_PACKAGES[name] for name in missing))
    log = Path(log_path)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("Colab Ollama installer dependency preparation\n", encoding="utf-8")
    log.chmod(0o600)
    run_logged_command(["apt-get", "update", "-qq"], log_path=log, runner=runner)
    run_logged_command(["apt-get", "install", "-y", "--no-install-recommends", *packages], log_path=log, runner=runner)
    still_missing = missing_installer_commands(which)
    if still_missing:
        raise RuntimeSetupError(f"Dependency installation completed but commands are still missing: {', '.join(still_missing)}; stdout/stderr saved to {log}")
    return {"missing": missing, "installed": packages, "logPath": str(log)}


def _decode_proc_address(raw: str, family: str) -> str:
    if family == "ipv4":
        if len(raw) != 8:
            raise ValueError("invalid IPv4 proc address width")
        packed = struct.pack("<I", int(raw, 16))
    elif family == "ipv6":
        if len(raw) != 32:
            raise ValueError("invalid IPv6 proc address width")
        source = bytes.fromhex(raw)
        packed = b"".join(source[offset:offset + 4][::-1] for offset in range(0, 16, 4))
    else:
        raise ValueError("unsupported address family")
    return str(ipaddress.ip_address(packed))


def _is_loopback(address: str) -> bool:
    parsed = ipaddress.ip_address(address)
    if parsed.is_loopback:
        return True
    return bool(isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped and parsed.ipv4_mapped.is_loopback)


def inspect_listeners(proc_net: str | Path = "/proc/net", port: int = 11434) -> dict[str, object]:
    """Inspect every LISTEN socket on port for both Linux TCP address families."""
    root = Path(proc_net)
    paths = [("ipv4", root / "tcp"), ("ipv6", root / "tcp6")]
    listeners: list[dict[str, object]] = []
    available = 0
    diagnostics: list[str] = []
    for family, path in paths:
        try:
            lines = path.read_text(encoding="ascii").splitlines()
            available += 1
        except FileNotFoundError:
            diagnostics.append(f"{path.name}: absent")
            continue
        except OSError as error:
            return {"state": "inconclusive", "listeners": listeners, "host": None,
                    "reason": f"cannot read {path.name}: {type(error).__name__}"}
        for line_number, line in enumerate(lines[1:], start=2):
            fields = line.split()
            if len(fields) < 4:
                return {"state": "inconclusive", "listeners": listeners, "host": None,
                        "reason": f"malformed {path.name} row {line_number}"}
            try:
                raw_ip, raw_port = fields[1].rsplit(":", 1)
                local_port = int(raw_port, 16)
            except (ValueError, IndexError):
                return {"state": "inconclusive", "listeners": listeners, "host": None,
                        "reason": f"malformed local endpoint in {path.name} row {line_number}"}
            if local_port != port or fields[3] != LISTEN_STATE:
                continue
            try:
                address = _decode_proc_address(raw_ip, family)
            except (ValueError, OverflowError):
                return {"state": "inconclusive", "listeners": listeners, "host": None,
                        "reason": f"invalid {family} listener address in {path.name} row {line_number}"}
            listeners.append({"family": family, "address": address, "port": local_port, "loopback": _is_loopback(address)})
    if available == 0:
        return {"state": "inconclusive", "listeners": [], "host": None, "reason": "no TCP proc table is available", "diagnostics": diagnostics}
    if not listeners:
        return {"state": "absent", "listeners": [], "host": None, "reason": "no listener found on configured port", "diagnostics": diagnostics}
    public = [entry for entry in listeners if not entry["loopback"]]
    if public:
        return {"state": "unsafe", "listeners": listeners, "host": None,
                "reason": "one or more listeners are wildcard-bound or non-loopback", "diagnostics": diagnostics}
    ipv4 = next((entry for entry in listeners if entry["family"] == "ipv4"), None)
    host = "http://127.0.0.1:11434" if ipv4 else "http://[::1]:11434"
    return {"state": "safe", "listeners": listeners, "host": host, "reason": "all discovered listeners are loopback", "diagnostics": diagnostics}


def ensure_loopback_server(
    *,
    inspect: Callable[[], dict[str, object]],
    health_check: Callable[[str], bool],
    start_process: Callable[[str], object],
    process: object | None = None,
    attempts: int = 90,
    interval_seconds: float = 1,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, object]:
    """Reuse an API only after socket-table proof; start at most one child per call."""
    current_process = process
    started_here = False
    for attempt in range(attempts):
        result = inspect()
        state = result.get("state")
        if state == "unsafe":
            raise RuntimeSetupError(f"Ollama port is exposed outside loopback: {result.get('listeners')}")
        if state == "inconclusive":
            raise RuntimeSetupError(f"Cannot verify Ollama bind address: {result.get('reason')}")
        if state == "safe":
            host = str(result["host"])
            if health_check(host):
                return {"process": current_process, "host": host, "reused": not started_here, "listeners": result["listeners"]}
            if current_process is None:
                raise RuntimeSetupError("A porta 11434 já possui listener loopback, mas a API não respondeu; não iniciarei um segundo servidor sobre um listener existente.")
            poll = getattr(current_process, "poll", None)
            if callable(poll) and poll() is not None and not started_here:
                raise RuntimeSetupError(f"O listener loopback existente não respondeu à API e o processo Ollama anterior encerrou com código {poll()}; não iniciarei outro servidor.")
        elif state != "absent":
            raise RuntimeSetupError(f"Unexpected listener inspection state: {state}")
        if current_process is not None:
            poll = getattr(current_process, "poll", None)
            if callable(poll) and poll() is not None:
                if started_here:
                    raise RuntimeSetupError(f"Ollama child exited with code {poll()} before a safe API was ready")
                current_process = None
        if current_process is None and not started_here:
            try:
                current_process = start_process("127.0.0.1")
            except OSError as error:
                raise RuntimeSetupError(f"Could not start Ollama subprocess ({type(error).__name__}): {error}") from error
            started_here = True
        if attempt + 1 < attempts:
            sleeper(interval_seconds)
    raise RuntimeSetupError(f"Timeout waiting for a loopback-bound Ollama API after {attempts} checks")
