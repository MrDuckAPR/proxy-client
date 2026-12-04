#!/usr/bin/env python3
"""Проверяет, что в артефактах нет значений из пользовательского data.json.

Печатает только имена полей и факт совпадения, никогда не выводит сами
секреты. Запуск:

    python tools/check-secrets.py dist/app-universal-debug.apk dist/vela-windows-x64.exe
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# Поля, значения которых являются адресами/учётными данными/токенами.
SENSITIVE = {
    "host", "address", "server", "url", "login", "user", "username",
    "pass", "password", "uuid", "token", "secret", "key", "psk",
    "method", "path", "sni", "peer", "obfs", "private_key", "public_key",
}


def data_path() -> Path:
    appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    return appdata / "dev.apostol.proxyclient" / "data.json"


def collect(node, path: str = "") -> list[tuple[str, str]]:
    values: list[tuple[str, str]] = []
    if isinstance(node, dict):
        for key, child in node.items():
            child_path = f"{path}.{key}" if path else key
            values.extend(collect(child, child_path))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            values.extend(collect(child, f"{path}[{index}]"))
    elif isinstance(node, str):
        text = node.strip()
        leaf = path.rsplit(".", 1)[-1].split("[", 1)[0].lower()
        if len(text) >= 5 and leaf in SENSITIVE:
            values.append((path, text))
    return values


def main() -> int:
    source = data_path()
    if not source.exists():
        print(f"data.json не найден: {source}")
        return 2
    if len(sys.argv) < 2:
        print("Укажи файлы для проверки")
        return 2

    data = json.loads(source.read_text(encoding="utf-8"))
    values = collect(data)
    # Значения, которые пользователь передавал в чате и которые точно нельзя публиковать.
    for extra in ("y9uZ6b", "185.73.181.82"):
        if not any(value == extra for _, value in values):
            values.append(("explicit", extra))

    bad = 0
    for name in sys.argv[1:]:
        path = Path(name)
        if not path.exists():
            print(f"{path}: нет файла")
            bad = 1
            continue
        blob = path.read_bytes()
        hits = sorted({field for field, value in values if value.encode("utf-8") in blob})
        if hits:
            bad = 1
            print(f"{path}: НАЙДЕНЫ секреты в полях: {', '.join(hits)}")
        else:
            print(f"{path}: секретов не найдено ({len(values)} значений проверено)")
    return bad


if __name__ == "__main__":
    raise SystemExit(main())
