#!/usr/bin/env python3
"""Собирает dist/update.json для автообновления Vela.

Запуск после сборки APK/exe:
    python tools/make-update-json.py

`built_at` берётся из mtime файла, чтобы не зависеть от часов при сборке.

Необязательные файлы рядом:
  dist/update-meta.json  — {"mandatory": false, "min_version": "0.1.0",
                            "changelog": ["пункт", "пункт"]}
  dist/update-notes.txt  — если changelog не задан, строки notes станут списком.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
BASE = "https://github.com/MrDuckAPR/proxy-client/releases/download/v0.1.0-test"

APK = DIST / "app-universal-debug.apk"
EXE = DIST / "vela-windows-x64.exe"
NOTES = DIST / "update-notes.txt"
META = DIST / "update-meta.json"
OUT = DIST / "update.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    if not APK.exists():
        raise SystemExit(f"Нет APK: {APK}")

    notes = NOTES.read_text(encoding="utf-8").strip() if NOTES.exists() else "Новая сборка Vela."
    meta: dict[str, object] = {}
    if META.exists():
        meta = json.loads(META.read_text(encoding="utf-8"))
    changelog = meta.get("changelog")
    if not isinstance(changelog, list):
        changelog = [
            re.sub(r"^[\s\-•*·]+", "", line).strip()
            for line in notes.splitlines()
            if re.sub(r"^[\s\-•*·]+", "", line).strip()
        ]
    data: dict[str, object] = {
        "built_at": int(APK.stat().st_mtime * 1000),
        "version": str(meta.get("version", "0.1.0")),
        "notes": notes,
        "mandatory": bool(meta.get("mandatory", False)),
        "min_version": str(meta.get("min_version", "")),
        "changelog": changelog,
        "apk": f"{BASE}/app-universal-debug.apk",
        "sha256": sha256(APK),
        "size": APK.stat().st_size,
    }

    if EXE.exists():
        data.update(
            {
                "windows": f"{BASE}/vela-windows-x64.exe",
                "windows_sha256": sha256(EXE),
                "windows_size": EXE.stat().st_size,
                "windows_built_at": int(EXE.stat().st_mtime * 1000),
            }
        )

    DIST.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"update.json: {OUT}")
    print(f"apk: {data['size']} bytes, {data['sha256']}")
    if EXE.exists():
        print(f"exe: {data['windows_size']} bytes, {data['windows_sha256']}")


if __name__ == "__main__":
    main()
