"""Command line entry point."""

from __future__ import annotations

import argparse
import io
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rich.console import Console

from . import __version__
from .loader import NotAProgram, clean, load
from .report import as_dict, compare, show

EPILOG = """examples:
  patchspy old.exe new.exe             what changed, and the most telling function
  patchspy old.dll new.dll --all       every changed function
  patchspy old.dll new.dll -f 180031360   one function in full
  patchspy old.exe new.exe --html report.html   a page to share

show programs in "git diff":
  git config --global diff.patchspy.command "patchspy --git"
  echo "*.exe diff=patchspy" >> .gitattributes
"""


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="patchspy",
        description="See what an update really changed inside a program.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("old", help="the version you had")
    p.add_argument("new", help="the version you have now")
    p.add_argument("-a", "--all", action="store_true", help="show every changed function in full")
    p.add_argument("-n", "--top", type=int, default=1, metavar="N",
                   help="how many changed functions to show (default 1)")
    p.add_argument("-f", "--function", metavar="ADDR", help="show one function, by address or name")
    p.add_argument("-U", "--context", type=int, default=3, metavar="N",
                   help="unchanged lines around each change (default 3)")
    p.add_argument("-x", "--exact", action="store_true",
                   help="also show lines where only registers or stack positions differ")
    p.add_argument("--no-code", action="store_true", help="skip the code, for very big files")
    p.add_argument("--json", action="store_true", help="print everything as JSON")
    p.add_argument("--exit-code", action="store_true",
                   help="exit 1 when the two files differ, 0 when identical (2 on errors)")
    p.add_argument("--html", metavar="FILE", help="also save the report as a web page")
    p.add_argument("--version", action="version", version=f"patchspy {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    shown_name = None
    if argv[:1] == ["--git"]:
        argv = _from_git(argv[1:])
        if argv is None:
            return 0
        shown_name = argv.pop()
    args = parser().parse_args(argv)
    if args.html and Path(args.html).resolve() in (
            Path(args.old).resolve(), Path(args.new).resolve()):
        parser().error("--html would overwrite one of the programs being compared")
    if args.top < 0 or args.context < 0:
        parser().error("--top and --context cannot be negative")
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper) and (stream.encoding or "").lower() != "utf-8":
            stream.reconfigure(encoding="utf-8")  # older Windows consoles
    err = Console(stderr=True)
    try:
        with err.status("Reading both files..."):
            with ThreadPoolExecutor(2) as pool:
                old, new = pool.map(lambda p: load(p, not args.no_code), (args.old, args.new))
        if shown_name:
            old.name = new.name = clean(shown_name)
        with err.status("Comparing..."):
            rep = compare(old, new, not args.no_code, args.exact)
    except (OSError, NotAProgram) as e:
        err.print(f"patchspy: {e}", style="red", highlight=False, markup=False)
        return 2
    if args.json:
        json.dump(as_dict(rep), sys.stdout, indent=2)
        print()
        if args.html and not _save_html(rep, args, err):
            return 2
        return 1 if args.exit_code and not rep.identical else 0
    everything = args.all or bool(args.function)
    options = {
        "top": 10**6 if args.all else args.top,
        "context": args.context,
        "limit": 10**9 if everything else 24,
        "only": args.function,
        "items": 10**6 if args.all else 8,
    }
    show(rep, Console(), **options)
    if args.html and not _save_html(rep, args, err, options):
        return 2
    return 1 if args.exit_code and not rep.identical else 0


def _save_html(rep, args, err: Console, options: dict | None = None) -> bool:
    if options is None:
        everything = args.all or bool(args.function)
        options = {
            "top": 10**6 if args.all else args.top,
            "context": args.context,
            "limit": 10**9 if everything else 24,
            "only": args.function,
            "items": 10**6 if args.all else 8,
        }
    page = Console(record=True, file=io.StringIO(), width=120, force_terminal=True)
    show(rep, page, **options)
    try:
        Path(args.html).write_text(page.export_html(theme=_theme()), encoding="utf-8")
    except OSError as e:
        err.print(f"patchspy: cannot save {args.html}: {e.strerror or e}",
                  style="red", highlight=False, markup=False)
        return False
    err.print(f"Saved {args.html}", highlight=False, markup=False)
    return True


_NOTHING = ("/dev/null", "nul", "NUL")


def _from_git(argv: list[str]) -> list[str] | None:
    """git passes: path old-file old-hex old-mode new-file new-hex new-mode"""
    if len(argv) < 7:
        print("patchspy: --git is for git itself, see patchspy --help", file=sys.stderr)
        return None
    name, old, new = argv[0], argv[1], argv[4]
    if old in _NOTHING or new in _NOTHING:
        print(f"{name}: {'added' if old in _NOTHING else 'removed'}")
        return None
    return [old, new, name]


def _theme():
    from rich.terminal_theme import MONOKAI

    return MONOKAI
