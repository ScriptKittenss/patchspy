"""Open a PE or ELF file and list what is inside: imports, text, functions."""

from __future__ import annotations

import bisect
import hashlib
import math
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path


class NotAProgram(ValueError):
    """The file is not a PE or ELF file that patchspy can read."""


@dataclass
class Section:
    name: str
    addr: int
    data: bytes
    code: bool
    size: int

    @property
    def end(self) -> int:
        return self.addr + len(self.data)


@dataclass
class Function:
    addr: int
    chunks: list[tuple[int, int]]
    name: str | None = None

    @property
    def size(self) -> int:
        return sum(end - start for start, end in self.chunks)


@dataclass
class Program:
    path: Path
    kind: str = ""
    arch: str = ""
    size: int = 0
    sha256: str = ""
    base: int = 0
    span: int = 0
    version: str = ""
    name: str = ""
    note: str = ""  # why the code cannot be compared, if it cannot
    signed: bool | None = None
    overlay: int = 0  # bytes glued on after the program itself
    sections: list[Section] = field(default_factory=list)
    imports: set[str] = field(default_factory=set)
    libraries: set[str] = field(default_factory=set)
    exports: set[str] = field(default_factory=set)
    functions: list[Function] = field(default_factory=list)
    names: dict[int, str] = field(default_factory=dict)
    # address of an import slot (IAT or GOT) -> imported name
    slots: dict[int, str] = field(default_factory=dict)

    @property
    def bits(self) -> int:
        return {"x64": 64, "x86": 32}.get(self.arch, 0)

    def section_at(self, addr: int) -> Section | None:
        # Rebuild when the list changes in any way, not only in length:
        # replacing a section in place must not leave a stale index.
        key = tuple(id(s) for s in self.sections)
        if getattr(self, "_starts_for", None) != key:
            self.sections.sort(key=lambda s: s.addr)
            self._starts = [s.addr for s in self.sections]
            self._starts_for = tuple(id(s) for s in self.sections)
        i = bisect.bisect_right(self._starts, addr) - 1
        # Sections can overlap (a small one inside a big one): walk back
        # until a section that really contains the address is found.
        while i >= 0:
            if addr < self.sections[i].end:
                return self.sections[i]
            i -= 1
        return None

    def read(self, addr: int, count: int) -> bytes:
        out = bytearray()
        while count > 0:
            s = self.section_at(addr)
            if s is None:
                break
            at = addr - s.addr
            take = min(count, len(s.data) - at)
            if take <= 0:
                break
            out += s.data[at : at + take]
            addr += take
            count -= take
        return bytes(out)

    def contains(self, addr: int) -> bool:
        return self.base <= addr < self.base + self.span

    def text_at(self, addr: int) -> str | None:
        """The string at an address, if the bytes there look like one."""
        s = self.section_at(addr)
        if s is None or s.code:
            return None
        at = addr - s.addr
        raw = s.data[at : at + 400]
        m = _ASCII_Z.match(raw)
        if m:
            return m.group(1).decode("ascii")
        m = _WIDE_Z.match(raw)
        if m:
            return m.group(1).decode("utf-16-le")
        return None

    def strings(self) -> tuple[set[str], set[str]]:
        """Text in the data sections: properly ended strings, and loose runs of letters.

        Rust and Go do not end strings with a zero byte, so there the neighbours run
        together and the edges of a run mean little.
        """
        ended: set[str] = set()
        loose: set[str] = set()
        for s in self.sections:
            if s.code or s.name in _NOT_TEXT:
                continue
            # Collect raw bytes first: a data section can hold the same
            # string a million times, and one run can be megabytes long.
            raw_ended: set[bytes] = set()
            raw_loose: set[bytes] = set()
            for m in _ASCII.finditer(s.data):
                last = s.data[m.end() : m.end() + 1] in (b"\0", b"\n", b"\r", b"\t")
                (raw_ended if last else raw_loose).add(m.group()[:1000])
            ended.update(b.decode("ascii") for b in raw_ended)
            loose.update(b.decode("ascii") for b in raw_loose)
            ended.update(m[:2000].decode("utf-16-le") for m in set(_WIDE.findall(s.data)))
        return ended, loose


_ASCII_Z = re.compile(rb"([\t\n\r\x20-\x7e]{4,300})\0")
_WIDE_Z = re.compile(rb"((?:[\t\n\r\x20-\x7e]\0){4,150})\0\0")
_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\0){6,}")
# Symbols every gcc/clang binary references; they say nothing about the program
# and only inflate the import delta between builds.
_COMPILER_SYMBOLS = {"__cxa_finalize", "__gmon_start__", "_Jv_RegisterClasses",
                     "deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux",
                     "frame_dummy", "__libc_csu_init", "__libc_csu_fini", "_init", "_fini",
                     "__data_start", "data_start", "_edata", "_end", "__bss_start",
                     "_IO_stdin_used", "__dso_handle", "_dl_relocate_static_pie"}
_NOT_TEXT = {".reloc", ".pdata", ".xdata", ".eh_frame", ".eh_frame_hdr", ".rsrc", ".symtab",
             ".strtab", ".shstrtab", ".dynsym", ".dynstr", ".comment"}


def clean(raw: bytes | str) -> str:
    """Names come from the file, so keep escape codes away from the terminal."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    return "".join(c if c.isprintable() else "?" for c in text)


def load(path: str | Path, code: bool = True) -> Program:
    path = Path(path)
    data = path.read_bytes()
    prog = Program(path=path, name=clean(path.name), size=len(data), sha256=hashlib.sha256(data).hexdigest())
    if data[:2] == b"MZ":
        _load_pe(prog, data, code)
    elif data[:4] == b"\x7fELF":
        _load_elf(prog, code)
    else:
        raise NotAProgram(f"{clean(path.name)} is not a Windows (PE) or Linux (ELF) program")
    if not prog.note:
        prog.note = _why_not(prog)
    if prog.note:
        prog.functions = []
    elif code:
        from .code import fill_gaps

        fill_gaps(prog)
    # Two entries at one address (damaged tables do this) would be
    # counted twice and paired with the same partner: keep the largest.
    by_addr: dict[int, Function] = {}
    for f in prog.functions:
        if f.addr not in by_addr or f.size > by_addr[f.addr].size:
            by_addr[f.addr] = f
    prog.functions = sorted(by_addr.values(), key=lambda f: f.addr)
    return prog


# Section names packers leave behind (Detect It Easy signatures).
_PACKERS = (("UPX", "UPX"), (".vmp", "VMProtect"), (".themida", "Themida"),
            (".aspack", "ASPack"), (".adata", "ASPack"), ("MPRESS", "MPRESS"),
            (".petite", "Petite"), ("PECompact", "PECompact"), (".nsp", "NsPack"),
            (".enigma", "Enigma Protector"))


def _why_not(prog: Program) -> str:
    if not prog.bits:
        return f"Code is compared for x86 and x64 only, and this is {prog.arch}."
    for prefix, packer in _PACKERS:
        if any(s.name.startswith(prefix) for s in prog.sections):
            return (f"This file is packed with {packer}. Unpack both files first "
                    "to compare the code.")
    code = [s for s in prog.sections if s.code and len(s.data) >= 4096]
    if code and all(_entropy(s.data) > 7.6 for s in code):
        return "The code in this file is packed or encrypted, so it cannot be compared."
    return ""


def _entropy(data: bytes) -> float:
    sample = data[: 1 << 20]
    return -sum(n / len(sample) * math.log2(n / len(sample)) for n in Counter(sample).values())


# --- Windows -----------------------------------------------------------------


def _load_pe(prog: Program, data: bytes, code: bool) -> None:
    import pefile

    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as e:
        raise NotAProgram(f"{clean(prog.path.name)} is not a readable Windows program ({e})") from None
    entry = pefile.DIRECTORY_ENTRY
    try:
        pe.parse_data_directories(
            directories=[
                entry[f"IMAGE_DIRECTORY_ENTRY_{n}"]
                for n in ("IMPORT", "DELAY_IMPORT", "EXPORT", "RESOURCE")
            ]
        )
    except Exception:  # damaged directory tables: keep what parsed cleanly
        pass
    prog.kind = "PE"
    prog.arch = {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64"}.get(
        pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)
    )
    base = prog.base = pe.OPTIONAL_HEADER.ImageBase
    prog.span = pe.OPTIONAL_HEADER.SizeOfImage
    for s in pe.sections:
        name = clean(s.Name.rstrip(b"\0"))
        raw = s.get_data()
        if s.Misc_VirtualSize:
            raw = raw[: s.Misc_VirtualSize]
        prog.sections.append(
            Section(name, base + s.VirtualAddress, raw, bool(s.Characteristics & 0x20000000),
                    s.SizeOfRawData)
        )
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for lib in getattr(pe, attr, []):
            dll = clean(lib.dll or b"?")
            prog.libraries.add(dll.lower())
            for imp in lib.imports:
                name = clean(imp.name) if imp.name else f"#{imp.ordinal}"
                full = f"{re.sub(r'(?i)[.]dll$', '', dll)}!{name}"
                prog.imports.add(full)
                if imp.address:
                    prog.slots[imp.address] = full
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = clean(sym.name) if sym.name else f"#{sym.ordinal}"
            prog.exports.add(name)
            if sym.name and not sym.forwarder:
                prog.names.setdefault(base + sym.address, name)
    prog.version = _pe_version(pe)

    def directory(i: int) -> tuple[int, int]:
        table = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        return (table[i].VirtualAddress, table[i].Size) if i < len(table) else (0, 0)

    prog.signed = bool(directory(4)[1])
    raw_end = max((s.PointerToRawData + s.SizeOfRawData for s in pe.sections), default=0)
    cert_at, cert_size = directory(4)  # file offset, not RVA, for certificates
    if cert_at >= raw_end and cert_size:
        prog.overlay = max(0, cert_at - raw_end) + max(0, prog.size - cert_at - cert_size)
    else:
        prog.overlay = max(0, prog.size - raw_end)
    if directory(14)[1]:
        prog.note = (
            "This is a .NET program. patchspy reads machine code only, "
            "so its code is not compared."
        )
    if code and prog.bits and not prog.note:
        _coff_names(prog, pe, data)
        if prog.arch == "x64":
            _pdata_functions(prog, *directory(3))
        entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if entry_point:
            prog.names.setdefault(base + entry_point, "entry_point")


def _pe_version(pe) -> str:
    for group in getattr(pe, "FileInfo", None) or []:
        for info in group:
            for table in getattr(info, "StringTable", []):
                for key in (b"FileVersion", b"ProductVersion"):
                    if table.entries.get(key):
                        return clean(table.entries[key].strip(b"\0 "))
    return ""


def _coff_names(prog: Program, pe, data: bytes) -> None:
    """Function names that MinGW, Go and Rust (gnu) builds leave in the file."""
    at, count = pe.FILE_HEADER.PointerToSymbolTable, pe.FILE_HEADER.NumberOfSymbols
    text = at + count * 18
    if not at or text > len(data):
        return
    i = 0
    while i < count:
        raw, value, section, kind, _, aux = struct.unpack_from("<8sIhHBB", data, at + i * 18)
        if kind == 0x20 and 0 < section <= len(pe.sections):
            if raw[:4] == b"\0\0\0\0":
                start = text + struct.unpack("<I", raw[4:])[0]
                stop = data.find(b"\0", start) if start < len(data) else -1
                name = data[start:stop] if stop != -1 else b""
            else:
                name = raw.rstrip(b"\0")
            addr = prog.base + pe.sections[section - 1].VirtualAddress + value
            prog.names.setdefault(addr, clean(name))
        i += 1 + aux


def _pdata_functions(prog: Program, rva: int, size: int) -> None:
    """x64 Windows programs list every function that needs unwinding: use that list."""
    base = prog.base
    table = prog.read(base + rva, size) if rva else b""
    parts: dict[int, Function] = {}
    chained: list[tuple[int, int, int]] = []
    for start, end, unwind in struct.iter_unpack("<III", table[: len(table) // 12 * 12]):
        if not start or end <= start:
            continue
        parent = None
        if unwind & 1:
            head = prog.read(base + (unwind & ~1), 4)
            parent = struct.unpack("<I", head)[0] if len(head) == 4 else None
        else:
            info = prog.read(base + unwind, 4)
            if len(info) == 4 and (info[0] >> 3) & 4:
                raw = prog.read(base + unwind + 4 + 2 * ((info[2] + 1) & ~1), 4)
                parent = struct.unpack("<I", raw)[0] if len(raw) == 4 else None
        if parent is not None and parent != start:
            chained.append((parent, start, end))
        else:
            parts[start] = Function(base + start, [(base + start, base + end)])
    parent_of = {start: parent for parent, start, _ in chained}
    for parent, start, end in chained:
        for _ in range(8):
            if parent in parts or parent not in parent_of:
                break
            parent = parent_of[parent]
        chunk = (base + start, base + end)
        if parent in parts:
            parts[parent].chunks.append(chunk)
        else:
            parts[start] = Function(base + start, [chunk])
    for f in parts.values():
        f.chunks = _join(sorted(f.chunks))
        f.name = prog.names.get(f.addr)
    prog.functions = list(parts.values())


def _join(chunks: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out = [chunks[0]]
    for start, end in chunks[1:]:
        if start <= out[-1][1]:
            out[-1] = (out[-1][0], max(end, out[-1][1]))
        else:
            out.append((start, end))
    return out


# --- Linux -------------------------------------------------------------------


def _load_elf(prog: Program, code: bool) -> None:
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile

    with prog.path.open("rb") as fh:
        try:
            _read_elf(prog, ELFFile(fh), code)
        except NotAProgram:
            raise
        except (ELFError, struct.error, ValueError, OSError, MemoryError) as e:
            raise NotAProgram(f"{clean(prog.path.name)} is not a readable ELF file ({e})") from None


def _read_elf(prog: Program, elf, code: bool) -> None:
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection

    prog.kind = "ELF"
    prog.arch = {"EM_X86_64": "x64", "EM_386": "x86", "EM_AARCH64": "arm64"}.get(
        elf["e_machine"], str(elf["e_machine"])
    )
    if elf["e_type"] == "ET_REL":
        raise NotAProgram(f"{clean(prog.path.name)} is an object file, patchspy needs the linked program")
    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    if loads:
        prog.base = min(s["p_vaddr"] for s in loads)
        prog.span = max(s["p_vaddr"] + s["p_memsz"] for s in loads) - prog.base

    symbols: dict[int, Function] = {}
    for sec in elf.iter_sections():
        if sec["sh_flags"] & 2 and sec["sh_type"] != "SHT_NOBITS":
            prog.sections.append(
                Section(clean(sec.name), sec["sh_addr"], sec.data(), bool(sec["sh_flags"] & 4),
                        sec["sh_size"])
            )
        if isinstance(sec, DynamicSection):
            for tag in sec.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    prog.libraries.add(clean(tag.needed))
                elif tag.entry.d_tag == "DT_SONAME":
                    prog.version = clean(tag.soname)
        elif isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                kind = sym["st_info"]["type"]
                if not sym.name or kind not in ("STT_FUNC", "STT_OBJECT", "STT_NOTYPE", "STT_GNU_IFUNC"):
                    continue
                name = clean(sym.name)
                defined = sym["st_shndx"] != "SHN_UNDEF"
                if sec.name == ".dynsym":
                    if defined:
                        prog.exports.add(name)
                    elif name not in _COMPILER_SYMBOLS and not name.startswith("_ITM_"):
                        prog.imports.add(name)
                if defined and kind == "STT_FUNC":
                    addr = sym["st_value"]
                    prog.names.setdefault(addr, name)
                    if sym["st_size"]:
                        symbols.setdefault(
                            addr, Function(addr, [(addr, addr + sym["st_size"])], name)
                        )
        elif isinstance(sec, RelocationSection):
            table = elf.get_section(sec["sh_link"])
            if isinstance(table, SymbolTableSection):
                for rel in sec.iter_relocations():
                    if rel["r_info_sym"]:
                        name = clean(table.get_symbol(rel["r_info_sym"]).name)
                        if name:
                            prog.slots[rel["r_offset"]] = name
    if not prog.sections:
        for seg in loads:
            prog.sections.append(
                Section("segment", seg["p_vaddr"], seg.data(), bool(seg["p_flags"] & 1),
                        seg["p_filesz"])
            )
    ends = [sec["sh_offset"] + sec["sh_size"] for sec in elf.iter_sections()
            if sec["sh_type"] != "SHT_NOBITS"]
    ends += [s["p_offset"] + s["p_filesz"] for s in elf.iter_segments()]
    if elf["e_shoff"]:
        ends.append(elf["e_shoff"] + elf["e_shnum"] * elf["e_shentsize"])
    prog.overlay = max(0, prog.size - max(ends, default=0))
    if not (code and prog.bits):
        return
    for addr, end in _eh_frame(elf):
        if addr not in symbols and prog.section_at(addr):
            symbols[addr] = Function(addr, [(addr, end)], prog.names.get(addr))
    plt = [s for s in prog.sections if s.name.startswith(".plt")]
    prog.functions = [
        f for f in symbols.values() if not any(s.addr <= f.addr < s.end for s in plt)
    ]
    if elf["e_entry"]:
        prog.names.setdefault(elf["e_entry"], "entry_point")


def _eh_frame(elf):
    from elftools.dwarf.callframe import FDE

    try:
        info = elf.get_dwarf_info(relocate_dwarf_sections=False)
        if not info.has_EH_CFI():
            return
        entries = info.EH_CFI_entries()
    except Exception:  # damaged unwind data: carry on without it
        return
    for e in entries:
        if isinstance(e, FDE) and e.header["address_range"]:
            start = e.header["initial_location"]
            yield start, start + e.header["address_range"]
