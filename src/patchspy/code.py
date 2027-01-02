"""Turn functions into lines that stay the same when only addresses move."""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property, lru_cache

import capstone

from .loader import Function, Program

_RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
_ABS = re.compile(r"0x[0-9a-f]{4,}")
_INDEXED = re.compile(r"(\[[^\]]*\*[^\]]*) \+ 0x[0-9a-f]{4,}\]")
_PAD = re.compile(rb"(?:\xcc|\x90|\x00)+")
_LONG_NOP = ("nop", "int3", "endbr64", "endbr32")
_AFTER_END = (b"\xc3", b"\xcc", b"\x90")
_CHECK = ("cmp", "test", "bt")


_REG = re.compile(
    r"\b(?:(r[abcd]x|r[sd]i|rbp|r(?:8|9|1[0-5]))|(e[abcd]x|e[sd]i|ebp|r(?:8|9|1[0-5])d)"
    r"|([abcd]x|[sd]i|bp|r(?:8|9|1[0-5])w)|([abcd][lh]|[sd]il|bpl|r(?:8|9|1[0-5])b)|([xy]mm\d+))\b"
)
_STACK = re.compile(r"\[[re](?:sp|bp)(?: [+-] (?:0x[0-9a-f]+|\d+))?\]")
_STACK_INDEXED = re.compile(r"(\[[re](?:sp|bp) \+ [^\]]*) [+-] (?:0x[0-9a-f]+|\d+)\]")
_KINDS = ("", "reg64", "reg32", "reg16", "reg8", "vec")


@lru_cache(maxsize=200_000)
def _loosen(key: str) -> str:
    if "'" in key or '"' in key:  # leave quoted text alone
        return key
    key = _STACK_INDEXED.sub(r"\1 + stack]", _STACK.sub("[stack]", key))
    if key.startswith(("sub rsp,", "add rsp,", "sub esp,")):
        return key[:7]
    return _REG.sub(lambda m: _KINDS[m.lastindex], key)


@dataclass
class Line:
    addr: int
    text: str  # what people read
    key: str  # what is compared: addresses are gone

    @cached_property
    def loose(self) -> str:
        """The same without register names and stack positions."""
        return _loosen(self.key)


@dataclass
class Body:
    """The disassembled form of one function."""

    lines: list[Line] = field(default_factory=list)
    calls: list[int] = field(default_factory=list)
    texts: list[str] = field(default_factory=list)

    @property
    def loose(self) -> tuple[str, ...]:
        return tuple(line.loose for line in self.lines)

    @property
    def keys(self) -> tuple[str, ...]:
        return tuple(line.key for line in self.lines)


def _engine(prog: Program) -> capstone.Cs:
    mode = capstone.CS_MODE_64 if prog.bits == 64 else capstone.CS_MODE_32
    return capstone.Cs(capstone.CS_ARCH_X86, mode)


def fill_gaps(prog: Program) -> None:
    """Find functions that the file does not list, by following calls."""
    md = _engine(prog)
    md.skipdata = True
    targets: set[int] = set()
    code = [s for s in prog.sections if s.code and not s.name.startswith(".plt")]
    for s in code:
        # E8 is "call": read every candidate and keep the ones that land in code.
        # A crafted section can hold a million of them, so keep this loop lean.
        data, base, end, add = s.data, s.addr, s.end, targets.add
        find, from_bytes = data.find, int.from_bytes
        at = find(b"\xe8")
        while at != -1 and at + 5 <= len(data):
            to = base + at + 5 + from_bytes(data[at + 1 : at + 5], "little", signed=True)
            if base <= to < end:
                add(to)
            at = find(b"\xe8", at + 1)
    known = set(prog.names)
    ordered = sorted(targets | known)
    covered = sorted(c for f in prog.functions for c in f.chunks)
    for s in code:
        cursor = s.addr
        inside = [c for c in covered if s.addr <= c[0] < s.end]
        for start, end in [*inside, (s.end, s.end)]:
            if start - cursor >= 2:
                _split_gap(prog, md, s, cursor, start, ordered, targets, known)
            cursor = max(cursor, end)


def _split_gap(prog, md, sec, start, end, ordered, targets, known) -> None:
    """Cut an unlisted stretch of code at call targets and after padding."""
    data = sec.data[start - sec.addr : end - sec.addr]
    if not data.strip(b"\xcc\x90\x00"):
        return
    cuts = {start}
    for m in re.finditer(rb"\xcc+|\x90{2,}", data):
        if (start + m.end()) % 16 == 0:
            cuts.add(start + m.end())
    for t in ordered[bisect.bisect_left(ordered, start) : bisect.bisect_left(ordered, end)]:
        if t in known or t % 16 == 0 or data[t - start - 1 : t - start] in _AFTER_END:
            cuts.add(t)
    edges = sorted(c for c in cuts if c < end) + [end]
    for a, b in zip(edges, edges[1:]):
        body = data[a - start : b - start].rstrip(b"\xcc\x90")
        if len(body) < 2 or a not in targets and a not in known and not _looks_like_code(md, body, a):
            continue
        prog.functions.append(Function(a, [(a, a + len(body))], prog.names.get(a)))


def _looks_like_code(md, body: bytes, addr: int) -> bool:
    last = ""
    for _, _, mnemonic, _ in md.disasm_lite(body, addr):
        if mnemonic == ".byte":
            return False
        if mnemonic not in _LONG_NOP:
            last = mnemonic
    return last in ("ret", "jmp", "call", "ud2", "hlt")


class Reader:
    """Disassembles functions of one program on demand."""

    def __init__(self, prog: Program):
        self.prog = prog
        self.md = _engine(prog)
        self.md.skipdata = True
        self._bodies: dict[int, Body] = {}
        self._outlines: dict[int, tuple[int, list[int]]] = {}
        self._starts = [f.addr for f in prog.functions]
        self._labels: dict[int, str | None] = {}

    def body(self, f: Function) -> Body:
        if f.addr not in self._bodies:
            body = Body()
            body.lines = [Line(*row) for row in self._rows(f, body.calls, body.texts)]
            self._bodies[f.addr] = body
        return self._bodies[f.addr]

    def outline(self, f: Function) -> tuple[int, list[int]]:
        """A fingerprint and the calls of a function, without keeping its lines."""
        if f.addr not in self._outlines:
            calls: list[int] = []
            keys = tuple(row[2] for row in self._rows(f, calls, []))
            self._outlines[f.addr] = (hash(keys), calls)
        return self._outlines[f.addr]

    def function_at(self, addr: int) -> Function | None:
        i = bisect.bisect_left(self._starts, addr)
        if i < len(self._starts) and self._starts[i] == addr:
            return self.prog.functions[i]
        return None

    def import_via(self, addr: int) -> str | None:
        """The import that a small jump stub at this address leads to."""
        if addr in self._labels:
            return self._labels[addr]
        raw = self.prog.read(addr, 16)
        if raw[:3] == b"\xf3\x0f\x1e":
            raw, skip = raw[4:], 4
        else:
            skip = 0
        if raw[:1] in (b"\xf2", b"\x48"):
            raw, skip = raw[1:], skip + 1
        found = None
        if raw[:2] == b"\xff\x25" and len(raw) >= 6:
            disp = int.from_bytes(raw[2:6], "little", signed=True)
            slot = addr + skip + 6 + disp if self.prog.bits == 64 else disp & 0xFFFFFFFF
            found = self.prog.slots.get(slot)
        self._labels[addr] = found
        return found

    def _rows(self, f: Function, calls: list, texts: list) -> Iterator[tuple[int, str, str]]:
        """(address, readable text, comparable key) for each instruction."""
        prog = self.prog
        base = prog.base
        is64, uses_base = prog.bits == 64, False
        absolute = not is64 or base < 0x80000000
        for start, end in f.chunks:
            for addr, size, op, args in self.md.disasm_lite(prog.read(start, end - start), start):
                if op in _LONG_NOP:
                    continue
                text = key = args
                if args.startswith("0x") and (op[0] == "j" or op in ("call", "loop") or op[:4] == "bnd "):
                    text, key = self._branch(f, int(args, 16), op, calls)
                    yield addr, f"{op:<8}{text}", f"{op} {key}"
                    continue
                m = _RIP.search(args) if is64 and "[rip" in args else None
                if m:
                    delta = int(m.group(2), 0)
                    to = addr + size + (delta if m.group(1) == "+" else -delta)
                    uses_base = uses_base or to == base
                    name, same = self._data(to, calls, texts)
                    text = args[: m.start()] + f"[{name}]" + args[m.end() :]
                    key = args[: m.start()] + f"[{same}]" + args[m.end() :]
                elif absolute and "0x" in args:
                    text, key = self._absolute(args, calls, texts)
                if uses_base and "*" in key:
                    key = _INDEXED.sub(r"\1 + table]", key)
                yield addr, f"{op:<8}{text}", f"{op} {key}"

    def _branch(self, f: Function, to: int, op: str, calls: list) -> tuple[str, str]:
        if op != "call" and any(a <= to < b for a, b in f.chunks):
            return hex(to), "here"
        name = self.import_via(to)
        if name:
            return name, name
        calls.append(to)
        name = self.prog.names.get(to)
        return name or f"sub_{to:x}", name or "sub"

    def _data(self, to: int, calls: list, texts: list) -> tuple[str, str]:
        name = self.prog.slots.get(to)
        if name:
            return name, name
        text = self.prog.text_at(to)
        if text:
            texts.append(text)
            short = text if len(text) <= 60 else text[:57] + "..."
            return repr(short), repr(text)
        if to == self.prog.base:
            return "image_base", "image_base"
        target = self.prog.section_at(to)
        if target is not None and target.code:
            calls.append(to)
            return self.prog.names.get(to) or f"sub_{to:x}", "sub"
        return f"data_{to:x}", "data"

    def _absolute(self, args: str, calls: list, texts: list) -> tuple[str, str]:
        shown, keys, last = [], [], 0
        for m in _ABS.finditer(args):
            value = int(m.group(), 16)
            if not self.prog.contains(value) or value - self.prog.base < 0x1000:
                continue
            name, same = self._data(value, calls, texts)
            shown += [args[last : m.start()], name]
            keys += [args[last : m.start()], same]
            last = m.end()
        return "".join(shown) + args[last:], "".join(keys) + args[last:]


def is_frame(line: Line) -> bool:
    """Saving registers and making room on the stack: the compiler's own bookkeeping."""
    return line.loose in ("push reg64", "pop reg64", "sub rsp", "add rsp")


def count_checks(lines: list[Line]) -> int:
    """How many "compare, then jump" pairs these lines hold."""
    ops = [line.key.split(" ", 1)[0] for line in lines]
    return sum(
        1 for a, b in zip(ops, ops[1:]) if a in _CHECK and b[0] == "j" and b != "jmp"
    )
