"""Small, testable Colab helpers for a local Ollama runtime."""

from __future__ import annotations

import ipaddress
import os
import shutil
import struct
import subprocess
import time
from pathlib import Path
from typing import Callable, Iterable


REQUIRED_INSTALLER_COMMANDS = ("curl", "awk", "grep", "sed", "tee", "xargs", "tar", "zstd")
APT_PACKAGES = {
    "curl": "curl",
    "awk": "mawk",
    "grep": "grep",
    "sed": "sed",
    "tee": "coreutils",
    "xargs": "findutils",
    "tar": "tar",
    "zstd": "zstd",
}
LISTEN_STATE = "0A"


class RuntimeSetupError(RuntimeError):
    """A safe setup failure with an operator-facing diagnostic."""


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
