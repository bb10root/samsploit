#!/usr/bin/env python3

# Copyright (c) 2026 Oleksandr
#
# This source code is licensed under the terms found in the LICENSE file
# in the root directory of this source tree.
"""
patch_asm.py — замінює movw+blx патерни на виклики іменованих функцій
і вставляє пролог зі стабами після першого .text у .s файлі.

Використання:
    python patch_asm.py <input.s> -t <funcs.toml> [options]

Опції:
    -t, --toml PATH     TOML файл з таблицею функцій (можна декілька: -t v1.toml -t v2.toml)
    -o, --output PATH   Вихідний файл (default: перезаписує вхідний з .bak)
    --dry-run           Показати що буде замінено, не змінювати файл
    --no-prologue       Не вставляти пролог
    --show-crc          Вивести CRC16 для всіх функцій у таблиці та вийти

Формат TOML:
    [version]
    name       = "v1"
    code_start = "0x15000"   # .org в кінці прологу

    [functions]
    sdio_alloc = "0x140e1"   # непарна → Thumb, парна → ARM
    sdio_free  = "0x140eb"
    memcpy     = "0x136f0"
"""

import re
import sys
import os
import argparse
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None


# ---------------------------------------------------------------------------
# CRC16-CCITT (poly=0x1021, init=0xFFFF, no reflect)
# ---------------------------------------------------------------------------


def crc16_ccitt(data: bytes, init: int = 0xFFFF) -> int:
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = (crc << 1) ^ 0x1021
            else:
                crc <<= 1
            crc &= 0xFFFF
    return crc


def func_crc16(name: str) -> int:
    return crc16_ccitt(name.encode("ascii"))


# ---------------------------------------------------------------------------
# Завантаження TOML
# ---------------------------------------------------------------------------


def _parse_toml_fallback(path: str) -> dict:
    """Мінімальний парсер для нашого конкретного формату без зовнішніх залежностей."""
    result = {}
    section = None
    with open(path, "r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^\[(\w+)\]$", line)
            if m:
                section = m.group(1)
                result.setdefault(section, {})
                continue
            if section is None:
                continue
            m = re.match(r'^(\w+)\s*=\s*"([^"]*)"$', line)
            if m:
                result[section][m.group(1)] = m.group(2)
                continue
            m = re.match(r"^(\w+)\s*=\s*(.+)$", line)
            if m:
                result[section][m.group(1)] = m.group(2).strip()
                continue
            print(f"  [WARN] {path}:{lineno}: не вдалось розібрати: {raw.rstrip()}")
    return result


def load_toml(path: str) -> dict:
    if tomllib is not None:
        with open(path, "rb") as f:
            return tomllib.load(f)
    return _parse_toml_fallback(path)


def load_all_tables(toml_paths: list) -> tuple:
    """
    Повертає:
        funcs : dict  name -> {"addr": int, "crc16": int, "source": str}
        meta  : dict  {"name", "code_start"}  — з першого TOML що має [version]
    """
    funcs = {}
    meta = {"name": "unknown", "code_start": None}
    meta_loaded = False

    for path in toml_paths:
        data = load_toml(path)

        if not meta_loaded and "version" in data:
            v = data["version"]
            meta["name"] = v.get("name", "unknown")
            cs = v.get("code_start")
            if cs is not None:
                s = str(cs).strip()
                meta["code_start"] = int(s, 16) if s.startswith("0x") else int(s)
            meta_loaded = True

        for name, addr_raw in data.get("functions", {}).items():
            if name in funcs:
                print(
                    f"  [WARN] '{name}' вже є з {funcs[name]['source']}, ігнорується з {path}"
                )
                continue
            s = str(addr_raw).strip()
            addr = int(s, 16) if s.startswith("0x") else int(s)
            funcs[name] = {
                "addr": addr,
                "crc16": func_crc16(name),
                "source": path,
            }

    return funcs, meta


def build_lookup(funcs: dict) -> dict:
    """crc16 -> func_info. Репортить колізії."""
    lookup = {}
    for name, info in funcs.items():
        key = info["crc16"]
        if key in lookup:
            other = lookup[key]["name"]
            print(
                f"  [COLLISION] CRC16={hex(key)}: '{other}' vs '{name}' — залишається '{other}'"
            )
        else:
            lookup[key] = {"name": name, "addr": info["addr"]}
    return lookup


# ---------------------------------------------------------------------------
# Патчинг
# ---------------------------------------------------------------------------

RE_MOVW = re.compile(
    r"^(\s*)movw\s+(r\d+|lr|ip),\s*#(\d+|0[xX][0-9a-fA-F]+)\s*(?:@.*)?$"
)
RE_BLX = re.compile(r"^(\s*)blx\s+(r\d+|lr|ip)\s*(?:@.*)?$")
RE_WRITE_REG = re.compile(
    r"^\s*(?:movw|movt|mov|ldr|add|sub|eor|orr|and|lsl|lsr)\s+(r\d+|lr|ip)\b"
)


def parse_imm(s: str) -> int:
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def patch_lines(lines: list, lookup: dict, dry_run: bool) -> tuple:
    """
    Шукає патерн:
        movw  rX, #CRC16
        [0..MAX_GAP довільних рядків, що не перезаписують rX]
        blx   rX

    Замінює на: копія проміжних рядків + blx func_name
    """
    MAX_GAP = 8
    used_names = set()
    stats = {"replaced": 0, "unknown": 0}
    result = []
    skip = set()
    i = 0

    while i < len(lines):
        if i in skip:
            i += 1
            continue

        line = lines[i]
        m_w = RE_MOVW.match(line)

        if m_w:
            reg = m_w.group(2)
            crc = parse_imm(m_w.group(3))
            blx_idx = None

            for j in range(i + 1, min(i + 1 + MAX_GAP, len(lines))):
                m_b = RE_BLX.match(lines[j])
                if m_b and m_b.group(2) == reg:
                    blx_idx = j
                    break
                # регістр перезаписано — патерн розірваний
                m_wr = RE_WRITE_REG.match(lines[j])
                if m_wr and m_wr.group(1) == reg:
                    break

            if blx_idx is not None:
                if crc in lookup:
                    info = lookup[crc]
                    func_name = info["name"]
                    indent = RE_BLX.match(lines[blx_idx]).group(1)
                    new_blx = f"{indent}blx\t{func_name}\t@ {reg}, crc16={hex(crc)}\n"

                    print(
                        f"  [REPLACE] line {i+1}: crc16={hex(crc)}  →  blx {func_name}"
                    )
                    stats["replaced"] += 1
                    used_names.add(func_name)

                    if not dry_run:
                        # movw прибираємо, проміжні рядки зберігаємо, blx замінюємо
                        for k in range(i + 1, blx_idx):
                            result.append(lines[k])
                            skip.add(k)
                        result.append(new_blx)
                    else:
                        result.append(line)
                        for k in range(i + 1, blx_idx + 1):
                            result.append(lines[k])

                    skip.add(blx_idx)
                    i += 1
                    continue
                else:
                    print(f"  [UNKNOWN] line {i+1}: crc16={hex(crc)} не в таблиці")
                    stats["unknown"] += 1

        result.append(line)
        i += 1

    return result, used_names, stats


# ---------------------------------------------------------------------------
# Пролог
# ---------------------------------------------------------------------------


def is_thumb(addr: int) -> bool:
    return bool(addr & 1)


def real_addr(addr: int) -> int:
    return addr & ~1


def generate_prologue(funcs: dict, used_names: set, code_start) -> str:
    used = {n: i for n, i in funcs.items() if n in used_names}
    if not used:
        return ""

    lines = []
    lines.append("@ ---- START OF STUBS ----\n")

    for name, info in sorted(used.items(), key=lambda kv: real_addr(kv[1]["addr"])):
        addr = info["addr"]
        raddr = real_addr(addr)
        if is_thumb(addr):
            lines.append(f"\t.thumb\n")
            lines.append(f"\t.thumb_func\n")
            lines.append(f"\t.align  1\n")
            lines.append(f"\t.global {name}\n")
            lines.append(f"\t.type   {name}, %function\n")
            lines.append(f"\t.org    {hex(raddr)}\n")
            lines.append(f"{name} = . + 1\n")
        else:
            lines.append(f"\t.arm\n")
            lines.append(f"\t.align  2\n")
            lines.append(f"\t.global {name}\n")
            lines.append(f"\t.type   {name}, %function\n")
            lines.append(f"\t.org    {hex(raddr)}\n")
            lines.append(f"{name} = .\n")

        lines.append("\n")

    lines.append("@ ---- END OF STUBS ----\n")
    return "".join(lines)


def insert_prologue(lines: list, prologue: str) -> list:
    """Вставляє пролог одразу після першого рядка що містить .text"""
    for i, line in enumerate(lines):
        if re.search(r"\.text\b", line):
            return lines[: i + 1] + [prologue] + lines[i + 1 :]
    print("  [WARN] .text не знайдено — пролог вставлено на початок файлу")
    return [prologue] + lines


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(
        description="Patch ARM asm: replace CRC16-based blx calls with named functions",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("input", help="Вхідний .s файл")
    ap.add_argument(
        "-t",
        "--toml",
        action="append",
        default=[],
        metavar="PATH",
        help="TOML файл з таблицею (можна кілька -t)",
    )
    ap.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Вихідний файл (default: перезаписати вхідний з .bak)",
    )
    ap.add_argument("--dry-run", action="store_true", help="Не змінювати файл")
    ap.add_argument("--no-prologue", action="store_true", help="Не вставляти пролог")
    ap.add_argument(
        "--show-crc", action="store_true", help="Вивести CRC16 таблицю і вийти"
    )
    args = ap.parse_args()

    if not args.toml:
        ap.error("потрібен хоча б один -t <funcs.toml>")

    print(f"Завантаження: {', '.join(args.toml)}")
    funcs, meta = load_all_tables(args.toml)
    print(f"  Версія    : {meta['name']}")
    cs_str = hex(meta["code_start"]) if meta["code_start"] is not None else "не задано"
    print(f"  code_start: {cs_str}")
    print(f"  Функцій   : {len(funcs)}")

    if args.show_crc:
        print("\nCRC16-CCITT таблиця:")
        for name, info in sorted(funcs.items(), key=lambda kv: kv[1]["crc16"]):
            t = "THUMB" if is_thumb(info["addr"]) else "ARM  "
            print(f"  {hex(info['crc16']):<8s}  {t}  {hex(info['addr']):<12s}  {name}")
        return

    lookup = build_lookup(funcs)

    with open(args.input, "r", encoding="utf-8") as f:
        lines = f.readlines()

    print(f"\nОбробка: {args.input}")
    new_lines, used_names, stats = patch_lines(lines, lookup, args.dry_run)
    print(f"\nРезультат: замінено={stats['replaced']}, невідомих={stats['unknown']}")

    if args.dry_run:
        print("(dry-run: файл не змінено)")
        return

    if not args.no_prologue and used_names:
        cs = meta["code_start"]
        prologue = generate_prologue(funcs, used_names, cs)
        # prologue починається з .org code_start — витягуємо окремо
        org_line = ""
        if cs is not None:
            lines = []
            name = "_start"
            lines.append(f"\t.org    {hex(cs)}\n")
            lines.append(f"\t.global {name}\n")
            lines.append(f"\t.type   {name}, %function\n")
            lines.append(f"{name}:\n")
            org_line = "".join(lines)

        if cs is not None and cs < min(
            real_addr(i["addr"]) for n, i in funcs.items() if n in used_names
        ):
            # code_start < адреси функцій: .org після .text, стаби в кінець
            tmp = insert_prologue(new_lines, org_line)
            final = tmp + [prologue]
            print(
                f"  Пролог: {len(used_names)} стабів (в кінець, .org {hex(cs)} після .text)"
            )
        else:
            final = insert_prologue(new_lines, prologue + org_line)
            print(f"  Пролог: {len(used_names)} стабів (після .text)")
    else:
        final = new_lines

    if args.output is None:
        backup = args.input + ".bak"
        os.replace(args.input, backup)
        print(f"  Бекап  : {backup}")
        args.output = args.input

    with open(args.output, "w", encoding="utf-8") as f:
        f.writelines(final)
    print(f"  Записано: {args.output}")


if __name__ == "__main__":
    main()
