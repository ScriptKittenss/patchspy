"""Pair the functions of the old program with those of the new one."""

from __future__ import annotations

import difflib
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .code import Body, Line, Reader, count_checks, is_frame
from .loader import Function, Program

CLOSE_ENOUGH = 0.55


@dataclass
class Change:
    old: Function
    new: Function
    kind: str  # "logic", "text", "numbers" or "registers"
    likeness: float
    added: list[Line] = field(default_factory=list)
    removed: list[Line] = field(default_factory=list)
    blocks: list[tuple] = field(default_factory=list)

    @property
    def new_checks(self) -> int:
        return max(0, count_checks(self.added) - count_checks(self.removed))


@dataclass
class CodeDiff:
    old: Reader
    new: Reader
    exact: bool = False
    same: int = 0
    changed: list[Change] = field(default_factory=list)
    added: list[Function] = field(default_factory=list)
    removed: list[Function] = field(default_factory=list)


def _ops(body: Body) -> list[str]:
    return [line.key.split(" ", 1)[0] for line in body.lines]


def _grams(body: Body) -> Counter:
    """What a function is made of, whatever order the compiler chose."""
    ops = _ops(body)
    bag = Counter(zip(ops, ops[1:], ops[2:]))
    for text in body.texts:
        bag[("text", text)] += 3
    for line in body.lines:
        if "!" in line.key or line.key.startswith("call ") and not line.key.endswith(" sub"):
            bag[("uses", line.key)] += 3
    return bag


def _likeness(a: Counter, b: Counter) -> float:
    total = sum(a.values()) + sum(b.values())
    return 2 * sum((a & b).values()) / total if total else 1.0


class Matcher:
    def __init__(self, old: Program, new: Program, exact: bool = False):
        self.exact = exact
        for prog in (old, new):  # one entry per address, largest wins
            by_addr: dict[int, Function] = {}
            for f in prog.functions:
                if f.addr not in by_addr or f.size > by_addr[f.addr].size:
                    by_addr[f.addr] = f
            prog.functions = sorted(by_addr.values(), key=lambda f: f.addr)
        self.old, self.new = Reader(old), Reader(new)
        self.to_new: dict[int, Function] = {}
        self.to_old: dict[int, Function] = {}
        self._bags: dict[tuple[bool, int], Counter] = {}

    def _pair(self, a: Function, b: Function) -> bool:
        if a.addr in self.to_new or b.addr in self.to_old:
            return False
        self.to_new[a.addr], self.to_old[b.addr] = b, a
        return True

    def _bag(self, f: Function, is_new: bool) -> Counter:
        key = (is_new, f.addr)
        if key not in self._bags:
            self._bags[key] = _grams((self.new if is_new else self.old).body(f))
        return self._bags[key]

    def _free(self) -> tuple[list[Function], list[Function]]:
        return (
            [f for f in self.old.prog.functions if f.addr not in self.to_new],
            [f for f in self.new.prog.functions if f.addr not in self.to_old],
        )

    def run(self) -> CodeDiff:
        self._by_name()
        self._by_content()
        self._by_calls()
        self._by_neighbours()
        self._by_calls()
        self._by_likeness()
        return self._result()

    def _by_name(self) -> None:
        def unique(prog: Program) -> dict[str, Function]:
            seen = Counter(f.name for f in prog.functions if f.name)
            return {f.name: f for f in prog.functions if f.name and seen[f.name] == 1}

        old, new = unique(self.old.prog), unique(self.new.prog)
        for name in old.keys() & new.keys():
            self._pair(old[name], new[name])

    def _by_content(self) -> None:
        groups: dict[int, tuple[list, list]] = defaultdict(lambda: ([], []))
        for side, (reader, free) in enumerate(zip((self.old, self.new), self._free())):
            for f in free:
                groups[reader.outline(f)[0]][side].append(f)
        for a, b in groups.values():
            if len(a) == len(b):
                for x, y in zip(a, b):
                    self._pair(x, y)

    def _by_calls(self) -> None:
        """If two functions are a pair, what they call in the same place is a pair too."""
        queue = [(a, self.to_new[a.addr]) for a in self.old.prog.functions if a.addr in self.to_new]
        while queue:
            a, b = queue.pop()
            calls_a, calls_b = self.old.outline(a)[1], self.new.outline(b)[1]
            if len(calls_a) != len(calls_b):
                continue
            for to_a, to_b in zip(calls_a, calls_b):
                fa, fb = self.old.function_at(to_a), self.new.function_at(to_b)
                if not fa or not fb or fa.addr in self.to_new or fb.addr in self.to_old:
                    continue
                if self._near(fa, fb, 0.4) and self._pair(fa, fb):
                    queue.append((fa, fb))

    def _by_neighbours(self) -> None:
        """Compilers keep functions in order: look between the pairs already found."""
        new_at = {f.addr: i for i, f in enumerate(self.new.prog.functions)}
        news = self.new.prog.functions
        gap: list[Function] = []
        last = -1
        for f in [*self.old.prog.functions, None]:
            if f is not None and f.addr not in self.to_new:
                gap.append(f)
                continue
            here = new_at[self.to_new[f.addr].addr] if f is not None else len(news)
            if gap and 0 < here - last - 1 <= 40 and len(gap) <= 40:
                between = [g for g in news[last + 1 : here] if g.addr not in self.to_old]
                alone = len(gap) == len(between) == 1
                self._best_pairs(gap, between, 0.2 if alone else 0.4)
            gap, last = [], here

    def _by_likeness(self) -> None:
        olds, news = self._free()
        index: dict[tuple, list[int]] = defaultdict(list)
        for i, g in enumerate(news):
            for gram in self._bag(g, True):
                index[gram].append(i)
        scored = []
        for a in olds:
            if len(self.old.body(a).lines) < 8:
                continue
            votes: Counter = Counter()
            for gram in self._bag(a, False):
                hits = index.get(gram, ())
                if len(hits) <= 50:
                    votes.update(hits)
            for i, _ in votes.most_common(5):
                score = _likeness(self._bag(a, False), self._bag(news[i], True))
                if score >= CLOSE_ENOUGH:
                    scored.append((score, a, news[i]))
        for _, a, b in sorted(scored, key=lambda s: (-s[0], s[1].addr, s[2].addr)):
            self._pair(a, b)

    def _best_pairs(self, olds: list[Function], news: list[Function], floor: float) -> None:
        scored = [
            (_likeness(self._bag(a, False), self._bag(b, True)), a, b) for a in olds for b in news
        ]
        for score, a, b in sorted(scored, key=lambda s: (-s[0], s[1].addr, s[2].addr)):
            if score >= floor:
                self._pair(a, b)

    def _near(self, a: Function, b: Function, floor: float) -> bool:
        return _likeness(self._bag(a, False), self._bag(b, True)) >= floor

    def _result(self) -> CodeDiff:
        out = CodeDiff(self.old, self.new, self.exact)
        for f in self.old.prog.functions:
            g = self.to_new.get(f.addr)
            if g is None:
                out.removed.append(f)
                continue
            if self.old.outline(f)[0] == self.new.outline(g)[0]:
                out.same += 1
            else:
                out.changed.append(self._compare(f, g, self.old.body(f), self.new.body(g)))
        out.added = [g for g in self.new.prog.functions if g.addr not in self.to_old]
        out.changed.sort(key=_interest)
        return out

    def _compare(self, f: Function, g: Function, a: Body, b: Body) -> Change:
        change = Change(f, g, "logic", _likeness(self._bag(f, False), self._bag(g, True)))
        change.blocks = _blocks(a.keys, b.keys) if self.exact else _blocks(a.loose, b.loose)
        quiet = not self.exact and self.new.prog.bits == 64
        for tag, i1, i2, j1, j2 in change.blocks:
            if tag != "equal":
                change.removed += [x for x in a.lines[i1:i2] if not (quiet and is_frame(x))]
                change.added += [x for x in b.lines[j1:j2] if not (quiet and is_frame(x))]
        edits = change.added + change.removed
        if a.loose == b.loose or not edits:
            change.kind = "registers"
        elif _ops(a) == _ops(b):
            quoted = all("'" in x.key or '"' in x.key for x in edits)
            change.kind = "text" if quoted else "numbers"
        return change


def _interest(c: Change) -> tuple:
    """Real logic first; among those, small edits before big rewrites."""
    order = {"logic": 0, "text": 1, "numbers": 2, "registers": 3}[c.kind]
    return (order, -min(c.new_checks, 3), len(c.added) + len(c.removed), c.new.addr)


def _blocks(a: tuple, b: tuple) -> list[tuple]:
    """Like difflib's opcodes, but quick on long functions with a small edit."""
    head = 0
    while head < min(len(a), len(b)) and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < min(len(a), len(b)) - head and a[-1 - tail] == b[-1 - tail]:
        tail += 1
    mid_a, mid_b = a[head : len(a) - tail], b[head : len(b) - tail]
    out = [("equal", 0, head, 0, head)] if head else []
    big = len(mid_a) * len(mid_b) > 4_000_000
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, mid_a, mid_b, big).get_opcodes():
        out.append((tag, i1 + head, i2 + head, j1 + head, j2 + head))
    if tail:
        out.append(("equal", len(a) - tail, len(a), len(b) - tail, len(b)))
    return out


def compare_code(old: Program, new: Program, exact: bool = False) -> CodeDiff:
    return Matcher(old, new, exact).run()
