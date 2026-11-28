#!/usr/bin/env python3
"""Validation and provenance helpers for operator-local scanner data."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from zipfile import BadZipFile, ZipFile

MAX_YARA_FILES = 20_000
MAX_YARA_BYTES = 512 * 1024 * 1024
MAX_YARA_INCLUDE_DEPTH = 32


def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def regular_files(root: Path) -> list[Path]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"diretório de dados inválido: {root}")
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"symlink não permitido nos dados preparados: {path.relative_to(root)}")
        if path.is_file():
            files.append(path)
        elif not path.is_dir():
            raise ValueError(f"tipo de arquivo não permitido: {path.relative_to(root)}")
    return files


def make_record(root: Path, output: Path, component: str, source: str, version: str, license_name: str) -> None:
    root = root.resolve(strict=True)
    files = regular_files(root)
    entries = {
        path.relative_to(root).as_posix(): {"bytes": path.stat().st_size, "sha256": digest(path)}
        for path in files
    }
    encoded = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()
    record = {
        "schema": "covil-scanner-data-v1",
        "component": component,
        "source": source,
        "version": version,
        "license": license_name,
        "preparedAt": datetime.now(timezone.utc).isoformat(),
        "files": entries,
        "dataSha256": hashlib.sha256(encoded).hexdigest(),
    }
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = output.with_name(f".{output.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(record, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(output)


def verify_record(root: Path, record_path: Path, component: str, full_hash: bool) -> None:
    record = json.loads(record_path.read_text(encoding="utf-8"))
    if record.get("schema") != "covil-scanner-data-v1" or record.get("component") != component:
        raise ValueError("proveniência ausente ou incompatível")
    root = root.resolve(strict=True)
    entries = record.get("files")
    if not isinstance(entries, dict):
        raise ValueError("manifesto de hashes inválido")
    observed: set[str] = set()
    for relative, expected in entries.items():
        if not isinstance(relative, str) or relative.startswith("/") or ".." in Path(relative).parts:
            raise ValueError("caminho inválido no manifesto")
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"arquivo ausente/inseguro: {relative}")
        observed.add(relative)
        if path.stat().st_size != expected.get("bytes"):
            raise ValueError(f"tamanho divergente: {relative}")
        if full_hash and digest(path) != expected.get("sha256"):
            raise ValueError(f"SHA-256 divergente: {relative}")
    if {path.relative_to(root).as_posix() for path in regular_files(root)} != observed:
        raise ValueError("conjunto de arquivos difere da proveniência")
    if full_hash:
        encoded = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()
        if hashlib.sha256(encoded).hexdigest() != record.get("dataSha256"):
            raise ValueError("hash agregado de dados inválido")


def include_yara(root: Path, path: Path, active: set[Path], done: set[Path], depth: int) -> str:
    path = path.resolve(strict=True)
    if root not in path.parents and path != root:
        raise ValueError("include YARA aponta para fora do snapshot")
    if path in active:
        raise ValueError(f"ciclo de include YARA em {path.relative_to(root)}")
    if path in done:
        return ""
    if depth > MAX_YARA_INCLUDE_DEPTH:
        raise ValueError("profundidade de include YARA excedida")
    active.add(path)
    text = path.read_text(encoding="utf-8")
    chunks = [f"\n// COVIL source: {path.relative_to(root).as_posix()}\n"]
    include_re = re.compile(r'^\s*include\s+["\']([^"\']+)["\']\s*(?:\\r?\n)?$', re.MULTILINE)
    cursor = 0
    for match in include_re.finditer(text):
        chunks.append(text[cursor:match.start()])
        child = (path.parent / match.group(1)).resolve(strict=True)
        chunks.append(include_yara(root, child, active, done, depth + 1))
        cursor = match.end()
    chunks.append(text[cursor:])
    active.remove(path)
    done.add(path)
    return "".join(chunks)


def bundle_yara(source: Path, output: Path, source_manifest: Path) -> None:
    root = source.resolve(strict=True)
    rules = [p for p in root.rglob("*") if p.suffix.lower() in {".yar", ".yara"}]
    if not rules or len(rules) > MAX_YARA_FILES:
        raise ValueError("quantidade de arquivos de regras YARA inválida")
    if any(p.is_symlink() for p in root.rglob("*")):
        raise ValueError("snapshot YARA contém symlink")
    total = sum(p.stat().st_size for p in rules)
    if total > MAX_YARA_BYTES:
        raise ValueError("snapshot YARA excede o limite local de tamanho")
    active: set[Path] = set()
    done: set[Path] = set()
    contents = [include_yara(root, path, active, done, 0) for path in sorted(rules)]
    output.write_text("\n".join(contents), encoding="utf-8")
    manifest = {
        "repository": "https://github.com/reversinglabs/reversinglabs-yara-rules",
        "commit": "e0a0be54aa1e11ccfd6854e4f19e9476f328fd84",
        "files": {p.relative_to(root).as_posix(): digest(p) for p in sorted(done)},
    }
    source_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def validate_retire(path: Path) -> None:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or len(value) < 1:
        raise ValueError("base Retire.js deve ser um objeto JSON não vazio")
    for name, entry in value.items():
        if not isinstance(name, str) or not isinstance(entry, dict):
            raise ValueError("estrutura inválida na base Retire.js")
        if not isinstance(entry.get("vulnerabilities"), list) or not isinstance(entry.get("extractors"), dict):
            raise ValueError(f"registro incompatível com jsrepository-v5: {name}")


def validate_osv(root: Path) -> int:
    tree = root / "osv-scalibr"
    if tree.is_symlink() or not tree.is_dir():
        raise ValueError("cache OSV não contém diretório osv-scalibr")
    archives = sorted(tree.rglob("*.zip"))
    if not archives:
        raise ValueError("cache OSV não contém bases ZIP")
    for archive_path in archives:
        with ZipFile(archive_path) as archive:
            bad = archive.testzip()
            if bad is not None:
                raise ValueError(f"entrada ZIP OSV corrompida: {archive_path.relative_to(root)}")
            if not archive.namelist():
                raise ValueError(f"base ZIP OSV vazia: {archive_path.relative_to(root)}")
    return len(archives)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    record = sub.add_parser("record")
    record.add_argument("--root", type=Path, required=True)
    record.add_argument("--output", type=Path, required=True)
    record.add_argument("--component", required=True)
    record.add_argument("--source", required=True)
    record.add_argument("--version", required=True)
    record.add_argument("--license", dest="license_name", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--root", type=Path, required=True)
    verify.add_argument("--record", type=Path, required=True)
    verify.add_argument("--component", required=True)
    verify.add_argument("--full-hash", action="store_true")
    retire = sub.add_parser("validate-retire")
    retire.add_argument("path", type=Path)
    osv = sub.add_parser("validate-osv")
    osv.add_argument("path", type=Path)
    yara = sub.add_parser("bundle-yara")
    yara.add_argument("--source", type=Path, required=True)
    yara.add_argument("--output", type=Path, required=True)
    yara.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "record":
            make_record(args.root, args.output, args.component, args.source, args.version, args.license_name)
        elif args.command == "verify":
            verify_record(args.root, args.record, args.component, args.full_hash)
            print(f"{args.component}: proveniência e arquivos válidos" + (" (SHA-256 completo)" if args.full_hash else ""))
        elif args.command == "validate-retire":
            validate_retire(args.path)
        elif args.command == "validate-osv":
            print(f"Bases OSV ZIP válidas: {validate_osv(args.path)}")
        else:
            bundle_yara(args.source, args.output, args.manifest)
    except (OSError, ValueError, BadZipFile, json.JSONDecodeError) as error:
        print(f"Erro: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
