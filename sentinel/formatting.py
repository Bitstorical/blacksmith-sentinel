"""File purpose: Lightweight terminal-safe colors, tables and confirmations.
Version/date: v0.1.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  Used by interactive and CLI output without third-party libraries.
"""

from __future__ import annotations

import os
import sys
import textwrap

ORANGE = "\033[38;5;215m"
GREEN = "\033[38;5;114m"
YELLOW = "\033[38;5;221m"
RED = "\033[38;5;203m"
DIM = "\033[2m"
RESET = "\033[0m"


def color(value: object, code: str) -> str:
    if os.environ.get("NO_COLOR") is not None or not sys.stdout.isatty():
        return str(value)
    return f"{code}{value}{RESET}"


def header(title: str, subtitle: str = "Software Security & Code Quality Assurance") -> None:
    print("\n" + color("═" * 66, ORANGE))
    print("  " + color(title, ORANGE))
    print("  " + subtitle)
    print(color("═" * 66, ORANGE))


def section(title: str) -> None:
    print("\n" + color(f"── {title} " + "─" * max(1, 57 - len(title)), ORANGE))


def status(value: str) -> str:
    value = str(value)
    lower = value.lower()
    if lower in {"ready", "completed", "success", "passed", "up to date", "verified"}:
        return color(value, GREEN)
    if lower in {"failed", "error", "scanner_error", "configuration_error", "cancelled", "timeout"}:
        return color(value, RED)
    return color(value, YELLOW)


def table(headers: list[str], rows: list[list[object]], widths: list[int] | None = None) -> None:
    if not rows:
        print("  (none)")
        return
    n = len(headers)
    if widths is None:
        widths = [min(42, max(len(str(h)), *(len(str(row[i])) for row in rows))) for i, h in enumerate(headers)]
    render = lambda cells: "  " + "  ".join(textwrap.shorten(str(cells[i]).replace("\n", " "), width=widths[i], placeholder="…").ljust(widths[i]) for i in range(n))
    print(render(headers))
    print("  " + "  ".join("─" * w for w in widths))
    for row in rows:
        print(render(row))


def confirm(prompt: str, *, default: bool = False) -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        choice = input(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if not choice:
        return default
    return choice in {"y", "yes"}


def pause() -> None:
    if sys.stdin.isatty():
        try:
            input("\nPress Enter to continue…")
        except (EOFError, KeyboardInterrupt):
            print()
