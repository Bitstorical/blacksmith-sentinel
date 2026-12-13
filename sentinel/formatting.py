"""File purpose: Lightweight terminal-safe colors, tables and confirmations.
Version/date: SENT-UX.1.3A / 2026-12-13
Company: BLACK< SMITH Labs
Owner: Habip.D

How to use this script:
  Used by interactive and CLI output without third-party libraries.
"""

from __future__ import annotations

import os
import sys
import textwrap
import shutil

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
    if sys.stdin.isatty() and sys.stdout.isatty():
        try:
            input("\nPress Enter to return to the menu...")
        except (EOFError, KeyboardInterrupt):
            print()


COMPANY_WORDMARK = "BLACK< SMITH Labs"
BRAND_ORANGE = "\033[38;5;208m"

def terminal_width() -> int:
    return max(20, min(100, shutil.get_terminal_size(fallback=(80, 24)).columns))

def clear_screen() -> bool:
    """Clear only the visible interactive screen, never terminal scrollback.

    The supported hosts (macOS/Linux, including WSL2) use VT-compatible
    terminals. Plain, redirected and CI output must remain append-only.
    NO_COLOR affects color, not screen navigation.
    """
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    if os.environ.get("TERM", "").lower() in {"", "dumb", "unknown"}:
        return False
    if any(os.environ.get(key, "").strip().lower() not in {"", "0", "false", "no"}
           for key in ("CI", "GITHUB_ACTIONS")):
        return False
    # ED 2 clears the visible display; CUP homes the cursor. Never use ED 3
    # (scrollback erase), a terminal reset, or an external clear command.
    sys.stdout.write("\x1b[2J\x1b[H")
    sys.stdout.flush()
    return True


def console_header(title: str, *, version: str | None = None, assessment: bool = False) -> None:
    """Begin a new interactive view; leave ordinary CLI headers untouched."""
    cleared = clear_screen()
    width = terminal_width()
    accent = assessment_color if assessment else lambda value, role: color(value, BRAND_ORANGE)
    print(("" if cleared else "\n") + accent("=" * width, "brand"))
    # Compute alignment from unstyled text: ANSI color escapes occupy no
    # terminal columns. Long lines keep their content on narrow terminals.
    def leading_space(text: str) -> str:
        return " " * max(0, (width - len(text)) // 2)

    wordmark = COMPANY_WORDMARK.replace("<", accent("<", "brand"), 1)
    product = "SENTINEL" + (f"  v{version}" if version else "")
    print(leading_space(COMPANY_WORDMARK) + wordmark)
    print(leading_space(product) + product)
    print(leading_space(title) + title)
    print(accent("=" * width, "brand"))

def console_group(title: str) -> None:
    print("\n" + color(title, BRAND_ORANGE) + " " + "." * max(0, terminal_width() - len(title) - 1))

def console_footer(label: str = "Back to main menu") -> None:
    print("-" * terminal_width())
    print(f"  0. {label}")

def display_text(value: object) -> str:
    """Do not let new overview fields inject terminal controls."""
    return "".join(c if c.isprintable() else "?" for c in str(value))


# Assessment-only palette; unknown backgrounds retain the configured foreground.
_ASSESSMENT_PALETTES = {
    "light": {"brand": "130", "success": "28", "warning": "94", "high": "130", "critical": "124"},
    "dark": {"brand": "215", "success": "114", "warning": "221", "high": "215", "critical": "203"},
}


def assessment_theme() -> str:
    requested = os.environ.get("SENTINEL_TERMINAL_THEME", "auto").strip().lower()
    if requested in ("light", "dark"):
        return requested
    value = os.environ.get("COLORFGBG", "").split(";")
    if len(value) >= 2:
        if value[-1] == "0":
            return "dark"
        if value[-1] in ("7", "15"):
            return "light"
    return "neutral"


def assessment_color(value: object, role: str) -> str:
    index = _ASSESSMENT_PALETTES.get(assessment_theme(), {}).get(role)
    if index is None and role == "brand":
        index = "130"
    code = f"\033[38;5;{index}m" if index else "\033[1m"
    return color(value, code)


def assessment_group(title: str) -> None:
    width = terminal_width()
    print()
    for part in textwrap.wrap(title, width=width):
        print(assessment_color(part, "brand") + (" " + "-" * (width-len(part)-1) if len(part) < width-1 else ""))
