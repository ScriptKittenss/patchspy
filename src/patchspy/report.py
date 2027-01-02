"""Put two programs side by side and print what is different."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from rich.console import Console
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from .code import Line, is_frame
from .loader import Function, Program
from .match import Change, CodeDiff, compare_code
from .powers import gained

ADD, DEL, DIM = "green", "red", "bright_black"
_LINKS = re.compile(r"(?i)^(https?|wss?|ftp)://|^\\\\|^(HK(LM|CU|EY)_?|SOFTWARE\\)|\b\d{1,3}(\.\d{1,3}){3}\b|\.onion\b")
_WORDY = re.compile(r"[A-Za-z]{4,}")
_SECTION_NAME = re.compile(r"\.(CRT|rdata|xdata|idata|edata|tls|00cfg|text|data|bss|rsrc|gfids|pdata)\b")


@dataclass
class Report:
    old: Program
    new: Program
    code: CodeDiff | None = None
    imports: tuple[list[str], list[str]] = ([], [])
    libraries: tuple[list[str], list[str]] = ([], [])
    exports: tuple[list[str], list[str]] = ([], [])
    strings: tuple[list[str], list[str]] = ([], [])
    sections: list[tuple[str, int, int]] = field(default_factory=list)
    gained: dict[str, list[str]] = field(default_factory=dict)

    @property
    def identical(self) -> bool:
        return self.old.sha256 == self.new.sha256

    def code_lines(self, c: Change) -> tuple[list[Line], list[Line]]:
        return self.code.old.body(c.old).lines, self.code.new.body(c.new).lines


    def uses(self, f: Function) -> list[str]:
        """A few names and texts that hint at what a function is for."""
        body = self.code.new.body(f)
        calls = [x.key for x in body.lines if x.key.startswith("call ") and "!" in x.key]
        names = [key.split("!")[-1].rstrip("]") for key in calls]
        texts = [repr(t if len(t) <= 40 else t[:37] + "...") for t in body.texts]
        return list(dict.fromkeys([*texts, *names]))[:4]


def _delta(a: set[str], b: set[str]) -> tuple[list[str], list[str]]:
    return sorted(b - a), sorted(a - b)


def _text_delta(old, new) -> tuple[list[str], list[str]]:
    def missing(here, there) -> list[str]:
        known = there[0] | there[1]
        starts = {s[:10] for s in known}
        out = [s for s in here[0] if s not in known]
        # a loose run only counts when nothing on the other side begins like it
        out += [s for s in here[1] if len(s) >= 12 and s not in known and s[:10] not in starts]
        return sorted(out)

    return missing(new, old), missing(old, new)


def compare(old: Program, new: Program, code: bool = True, exact: bool = False) -> Report:
    rep = Report(old, new)
    rep.imports = _delta(old.imports, new.imports)
    rep.libraries = _delta(old.libraries, new.libraries)
    rep.exports = _delta(old.exports, new.exports)
    added, removed = _text_delta(old.strings(), new.strings())
    rep.strings = (_worth_reading(added, new), _worth_reading(removed, old))
    sizes_a: dict[str, int] = {}
    sizes_b: dict[str, int] = {}
    for s in old.sections:  # duplicate names (two .text) add up, not overwrite
        sizes_a[s.name] = sizes_a.get(s.name, 0) + s.size
    for s in new.sections:
        sizes_b[s.name] = sizes_b.get(s.name, 0) + s.size
    for name in dict.fromkeys([*sizes_a, *sizes_b]):
        if sizes_a.get(name, 0) != sizes_b.get(name, 0):
            rep.sections.append((name, sizes_a.get(name, 0), sizes_b.get(name, 0)))
    rep.gained = gained(old.imports, new.imports)
    if code and old.kind == new.kind and old.arch == new.arch and not (old.note or new.note):
        rep.code = compare_code(old, new, exact)
    return rep


def _worth_reading(strings: list[str], prog: Program) -> list[str]:
    names = {i.split("!")[-1] for i in prog.imports} | prog.exports
    kept = [s for s in strings if _WORDY.search(s) and not _SECTION_NAME.match(s) and s not in names
            and s.lower() not in prog.libraries and _letters(s) > 0.6]
    return sorted(kept, key=lambda s: (not _LINKS.search(s), s.lower()))


def _letters(s: str) -> float:
    return sum(c.isalnum() or c in " ._-/\\:" for c in s) / len(s)


def size_text(n: int) -> str:
    if abs(n) < 1024:
        return f"{n} B"
    if abs(n) < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / 1024 / 1024:.1f} MB"


def label(f: Function) -> str:
    return f.name or f"sub_{f.addr:x}"


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def show(rep: Report, out: Console, top: int = 3, context: int = 3, limit: int = 60,
         only: str | None = None, items: int = 8) -> None:
    old, new = rep.old, rep.new
    title = Text.assemble((old.name, DEL), "  →  ", (new.name, ADD))
    if old.name == new.name:
        title = Text(new.name, "bold")
    facts = f"{new.kind} {new.arch}   {size_text(old.size)} → {size_text(new.size)}"
    if old.version != new.version:
        facts += f"   version {old.version or '?'} → {new.version or '?'}"
    out.print()
    out.print(title)
    out.print(facts, style=DIM, highlight=False)
    if rep.identical:
        out.print("\nThe two files are exactly the same.", style="bold")
        return
    if old.kind != new.kind:
        out.print(f"\nThese are different kinds of program ({old.kind} and {new.kind}), "
                  "so the code is not compared.", style="yellow")
    elif old.arch != new.arch:
        out.print(f"\nThese are builds for different chips ({old.arch} and {new.arch}), "
                  "so the code is not compared.", style="yellow")
    elif old.note or new.note:
        out.print(f"\n{new.note or old.note}", style="yellow", highlight=False)
    if only is None:
        _facts(rep, out, items)
    if rep.code is not None:
        _code(rep, out, top, context, limit, only)
    out.print()


def _facts(rep: Report, out: Console, items: int) -> None:
    if rep.old.signed and rep.new.signed is False:
        out.print("\n[bold yellow]! The old file was signed, the new one is not.[/]")
    if rep.old.overlay != rep.new.overlay:
        out.print(f"\n[bold yellow]! Data glued on after the program: "
                  f"{size_text(rep.old.overlay)} -> {size_text(rep.new.overlay)}.[/]",
                  highlight=False)
    if rep.sections:
        out.print("\n[bold]Sections[/]", highlight=False)
        for name, a, b in rep.sections[:items]:
            out.print(Text(f"  {name}  {size_text(a)} -> {size_text(b)}", DIM),
                      highlight=False, no_wrap=True, overflow="ellipsis")
    if rep.gained:
        out.print("\n[bold]It can now[/]")
        for what, how in rep.gained.items():
            line = Text.assemble(("  + ", ADD), (what, f"bold {ADD}"), "  ")
            line.append(", ".join(how[:4]) + (" ..." if len(how) > 4 else ""), DIM)
            out.print(line, highlight=False)
    for name, (added, removed) in (
        ("Libraries", rep.libraries),
        ("Imports", rep.imports),
        ("Exports", rep.exports),
        ("Text inside", rep.strings),
    ):
        if added or removed:
            out.print(f"\n[bold]{name}[/]  [green]+{len(added)}[/] [red]-{len(removed)}[/]",
                      highlight=False)
            _items(out, "-", removed, items)
            _items(out, "+", added, items)


def _items(out: Console, sign: str, values: list[str], limit: int) -> None:
    color = ADD if sign == "+" else DEL
    for v in values[:limit]:
        out.print(Text(f"  {sign} {v}", color), highlight=False, no_wrap=True, overflow="ellipsis")
    if len(values) > limit:
        out.print(f"    and {len(values) - limit} more", style=DIM, highlight=False)


def _code(rep: Report, out: Console, top: int, context: int, limit: int, only: str | None) -> None:
    code = rep.code
    changed = code.changed
    if only:
        wanted = only.lower().removeprefix("sub_").removeprefix("0x")
        # A new function can sit at an address a changed function used to
        # have; the new side wins, so -f never shows the wrong function.
        if any(wanted == f"{f.addr:x}" or only == f.name for f in code.added):
            changed = []
        else:
            by_new = [c for c in changed
                      if wanted == f"{c.new.addr:x}" or only == c.new.name]
            changed = by_new or [
                c for c in changed
                if wanted == f"{c.old.addr:x}" or only == c.old.name
            ]
        if not changed:
            _only_other(rep, out, only)
            return
    else:
        line = Text.assemble(
            "\n", ("Functions", "bold"), "  ",
            (f"{len(changed)} changed", "yellow"), ", ",
            (f"{len(code.added)} added", ADD), ", ",
            (f"{len(code.removed)} removed", DEL), ", ",
            (f"{code.same:,} the same", DIM),
        )
        out.print(line)
        if top and (changed or code.added or code.removed):
            _table(rep, out, max(top, 10))
    for c in changed[: None if only else top]:
        _diff(rep, out, c, context, limit)
    hidden = len(changed) - top
    if not only and top and hidden > 0:
        out.print(f"\n{_plural(hidden, 'more changed function')}. "
                  "Use --all to see every one, or -f ADDRESS for one.", style=DIM, highlight=False)


def _only_other(rep: Report, out: Console, only: str) -> None:
    """-f for a function that is new, gone, or unchanged: say which."""
    code = rep.code
    wanted = only.lower().removeprefix("sub_").removeprefix("0x")

    def hit(f: Function) -> bool:
        return wanted == f"{f.addr:x}" or only == f.name

    for group, words in ((code.added, "is new in this version"),
                         (code.removed, "was removed in this version")):
        for f in group:
            if hit(f):
                uses = rep.uses(f) if group is code.added else []
                line = f"\n{label(f)} {words} ({size_text(f.size)})."
                if uses:
                    line += " Uses " + ", ".join(uses) + "."
                out.print(line, style="yellow", highlight=False)
                return
    for f in (*rep.new.functions, *rep.old.functions):
        if hit(f):
            out.print(f"\n{label(f)} did not change.", style="yellow", highlight=False)
            return
    out.print(f"\nNo function matches {only}.", style="yellow", highlight=False)


def _what(c: Change) -> Text:
    if c.kind == "text":
        return Text("only its text changed", DIM)
    if c.kind == "numbers":
        return Text("same steps, other numbers", DIM)
    if c.kind == "registers":
        return Text("same steps, other registers", DIM)
    if c.new_checks:
        return Text(_plural(c.new_checks, "new check"), "bold yellow")
    return Text("logic changed")


def _table(rep: Report, out: Console, rows: int) -> None:
    code = rep.code
    t = Table(box=None, padding=(0, 2, 0, 0), header_style=DIM, expand=True)
    t.add_column("", min_width=2)
    names = [label(f) for f in [*(c.new for c in code.changed[:rows]), *code.added[:5], *code.removed[:5]]]
    t.add_column("function", no_wrap=True, overflow="ellipsis",
                 min_width=min(max(map(len, names)), 40), max_width=60)
    t.add_column("lines", no_wrap=True, min_width=9)
    t.add_column("what", no_wrap=True, overflow="ellipsis", ratio=1)
    for c in code.changed[:rows]:
        count = Text.assemble((f"+{len(c.added)}", ADD), " ", (f"-{len(c.removed)}", DEL))
        t.add_row(Text(" ~", "yellow"), label(c.new), count, _what(c))
    if len(code.changed) > rows:
        t.add_row("", Text(f"and {len(code.changed) - rows} more", DIM), "", "")
    for sign, color, group in (("+", ADD, code.added), ("-", DEL, code.removed)):
        for f in group[:5]:
            what = Text("new function" if sign == "+" else "gone", color)
            uses = rep.uses(f) if sign == "+" else []
            if uses:
                what.append(", uses " + ", ".join(uses), DIM)
            t.add_row(Text(f" {sign}", color), Text(label(f), color), Text(size_text(f.size), DIM), what)
        if len(group) > 5:
            t.add_row("", Text(f"and {len(group) - 5} more", DIM), "", "")
    out.print(t)


def _diff(rep: Report, out: Console, c: Change, context: int, limit: int) -> None:
    out.print()
    head = Text.assemble((label(c.new), "bold"), "  ", _what(c))
    if label(c.old) != label(c.new):
        head.append(f"   (was {label(c.old)})", DIM)
    out.print(Rule(head, align="left", style=DIM, characters="─"))
    uses = rep.uses(c.new)
    if uses:
        out.print(Text("  uses " + ", ".join(uses), DIM), no_wrap=True, overflow="ellipsis")
    if not c.added and not c.removed:
        out.print("  Only register names or stack positions differ. Use --exact to see them.",
                  style=DIM)
        return
    old, new = rep.code_lines(c)
    quiet = not rep.code.exact and rep.new.bits == 64
    shown = 0
    blocks = c.blocks
    for n, (tag, i1, i2, j1, j2) in enumerate(blocks):
        if shown >= limit:
            break
        if tag == "equal":
            lines = new[j1:j2]
            head_n = context if n else 0
            tail_n = context if n < len(blocks) - 1 else 0
            if len(lines) > head_n + tail_n:
                for line in lines[:head_n]:
                    _line(out, " ", line)
                if tail_n or shown < len(c.added) + len(c.removed):
                    out.print(f"{'':14}...", style=DIM, highlight=False)
                lines = lines[len(lines) - tail_n :] if tail_n else []
            for line in lines:
                _line(out, " ", line)
            continue
        edits = [("-", x) for x in old[i1:i2]] + [("+", x) for x in new[j1:j2]]
        for sign, line in edits:
            if shown < limit and not (quiet and is_frame(line)):
                _line(out, sign, line)
                shown += 1
    total = len(c.added) + len(c.removed)
    if shown < total:
        out.print(f"{'':14}{total - shown} more changed lines, see them with "
                  f"-f {c.new.addr:x}", style=DIM, highlight=False)


def _line(out: Console, sign: str, line: Line) -> None:
    color = {"+": ADD, "-": DEL}.get(sign, "")
    text = Text(f"{sign} ", color)
    text.append(f"{line.addr:>10x}  ", DIM)
    text.append(line.text, color)
    out.print(text, highlight=False, no_wrap=True, overflow="ellipsis")


def as_dict(rep: Report) -> dict:
    """The whole comparison as plain data, for scripts."""

    def program(p: Program) -> dict:
        return {"file": p.name, "sha256": p.sha256, "size": p.size, "kind": p.kind,
                "arch": p.arch, "version": p.version, "signed": p.signed,
                "overlay": p.overlay, "note": p.note}

    def pair(d: tuple[list[str], list[str]]) -> dict:
        return {"added": d[0], "removed": d[1]}

    def func(f: Function) -> dict:
        return {"address": hex(f.addr), "name": f.name, "size": f.size}

    out = {
        "old": program(rep.old),
        "new": program(rep.new),
        "identical": rep.identical,
        "can_now": rep.gained,
        "libraries": pair(rep.libraries),
        "imports": pair(rep.imports),
        "exports": pair(rep.exports),
        "text": pair(rep.strings),
        "sections": [{"name": n, "old": a, "new": b} for n, a, b in rep.sections],
        "functions": None,
    }
    if rep.code is not None:
        out["functions"] = {
            "same": rep.code.same,
            "added": [func(f) for f in rep.code.added],
            "removed": [func(f) for f in rep.code.removed],
            "changed": [
                {"old": func(c.old), "new": func(c.new), "kind": c.kind,
                 "likeness": round(c.likeness, 3), "new_checks": c.new_checks,
                 "lines_removed": [x.text for x in c.removed],
                 "lines_added": [x.text for x in c.added]}
                for c in rep.code.changed
            ],
        }
    return out
