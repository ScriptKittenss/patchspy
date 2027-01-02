"""Tests on real programs: two small Windows ones in examples/, and Linux ones built here."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from patchspy import cli
from patchspy.loader import NotAProgram, Program, Section, clean, load
from patchspy.match import Matcher
from patchspy.powers import gained
from patchspy.report import compare

EXAMPLES = Path(__file__).parent.parent / "examples"
OLD, NEW = EXAMPLES / "notes-1.exe", EXAMPLES / "notes-2.exe"

C_SOURCE = """
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define KEEP __attribute__((noinline))
char title[32];
KEEP int add(int a, int b) { return a * 3 + b; }
KEEP int name_length(const char *s) { int n = 0; while (s[n] && s[n] != ' ') n++; return n; }
KEEP void copy(const char *from, int n) {
#if FIXED
    if (n > 31) n = 31;
#endif
    memcpy(title, from, n);
}
KEEP int show(const char *s) { printf("title %s, from %s\\n", title, s); return add(name_length(s), 4); }
#if FIXED
KEEP int extra(int x) { while (x > 9) x = x / 3 + add(x, 1) % 7; printf("extra %d\\n", x); return x; }
#endif
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    copy(argv[1], name_length(argv[1]));
#if FIXED
    extra(argc);
#endif
    return show(argv[0]);
}
"""


@pytest.fixture(scope="session")
def linux(tmp_path_factory):
    gcc, strip = shutil.which("gcc"), shutil.which("strip")
    if not sys.platform.startswith("linux") or not gcc or not strip:
        pytest.skip("needs Linux with gcc and strip")
    folder = tmp_path_factory.mktemp("elf")
    (folder / "a.c").write_text(C_SOURCE)
    for name, fixed in (("old", 0), ("new", 1)):
        subprocess.run(
            [gcc, "-O2", f"-DFIXED={fixed}", "-o", folder / name, folder / "a.c"], check=True
        )
        subprocess.run([strip, "-o", folder / f"{name}.stripped", folder / name], check=True)
    if load(folder / "old").arch != "x64":
        pytest.skip("code is compared on x86 and x64 only")
    return folder


def test_windows_example_new_powers_and_text():
    rep = compare(load(OLD), load(NEW))
    assert list(rep.gained) == ["talk to the network"]
    assert rep.libraries == (["wininet.dll"], [])
    assert rep.strings[0][0] == "https://updates.example.com/notes/latest"


def test_windows_example_finds_the_fix_first():
    code = compare(load(OLD), load(NEW)).code
    assert (len(code.changed), len(code.added), len(code.removed), code.same) == (2, 1, 0, 2)
    fix = code.changed[0]
    assert fix.new_checks == 1
    assert any(line.text.startswith("cmp") and "0x1f" in line.text for line in fix.added)


def test_same_file_has_no_changes():
    rep = compare(load(OLD), load(OLD))
    assert rep.identical
    assert not rep.code.changed and not rep.code.added and not rep.code.removed


def test_linux_functions_are_paired_without_names(linux):
    """Pair the stripped files, then use the names in the full ones to check every pair."""
    names = [{f.addr: f.name for f in load(linux / n).functions} for n in ("old", "new")]
    matcher = Matcher(load(linux / "old.stripped"), load(linux / "new.stripped"))
    diff = matcher.run()
    pairs = {names[0][a]: names[1][g.addr] for a, g in matcher.to_new.items() if names[0].get(a)}
    assert all(a == b for a, b in pairs.items())
    assert {"add", "name_length", "copy", "show", "main"} <= pairs.keys()
    assert "extra" in [names[1].get(f.addr) for f in diff.added]
    assert {names[1][c.new.addr] for c in diff.changed} == {"copy", "main"}


def test_only_changed_text_is_told_apart(tmp_path):
    data = OLD.read_bytes()
    changed = tmp_path / "text.exe"
    changed.write_bytes(data.replace(b"Notes 1.0\0", b"Notes 1.5\0"))
    code = compare(load(OLD), load(changed)).code
    assert [c.kind for c in code.changed] == ["text"]


def test_json(capsys):
    assert cli.main([str(OLD), str(NEW), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["can_now"] and out["functions"]["changed"][0]["new_checks"] == 1


def test_exit_code_flag(tmp_path, capsys):
    assert cli.main([str(OLD), str(NEW), "--exit-code"]) == 1
    capsys.readouterr()
    assert cli.main([str(OLD), str(NEW), "--json", "--exit-code"]) == 1
    assert json.loads(capsys.readouterr().out)["identical"] is False
    assert cli.main([str(OLD), str(OLD), "--exit-code"]) == 0
    capsys.readouterr()
    missing = tmp_path / "missing.exe"
    assert cli.main([str(missing), str(NEW), "--exit-code"]) == 2
    assert "patchspy:" in capsys.readouterr().err


def test_screen_and_html(capsys, tmp_path):
    page = tmp_path / "r.html"
    assert cli.main([str(OLD), str(NEW), "--all", "--html", str(page)]) == 0
    assert "talk to the network" in capsys.readouterr().out
    assert "talk to the network" in page.read_text(encoding="utf-8")


def test_long_hints_do_not_squeeze_the_names(capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "80")
    cli.main([str(OLD), str(NEW)])
    assert "+  sub_140001130" in capsys.readouterr().out


def test_one_function_by_address(capsys):
    assert cli.main([str(OLD), str(NEW), "-f", "0x140001000"]) == 0
    out = capsys.readouterr().out
    assert "1 new check" in out and "entry_point" not in out


def test_git_driver_shows_the_name_in_the_project(capsys):
    args = ["--git", "bin/notes.exe", str(OLD), "aaa", "100644", str(NEW), "bbb", "100644"]
    assert cli.main(args) == 0
    assert "bin/notes.exe" in capsys.readouterr().out
    args = ["--git", "bin/notes.exe", "/dev/null", ".", ".", str(NEW), "bbb", "100644"]
    assert cli.main(args) == 0
    assert "added" in capsys.readouterr().out


def test_other_files_get_a_clear_message(tmp_path, capsys):
    text = tmp_path / "hello.txt"
    text.write_text("hello")
    with pytest.raises(NotAProgram):
        load(text)
    assert cli.main([str(text), str(NEW)]) == 2
    assert "not a Windows (PE) or Linux (ELF) program" in capsys.readouterr().err.replace("\n", " ")


@pytest.mark.parametrize("cut", [2, 64, 200, 500, 1100, 1700])
def test_cut_files_never_crash(tmp_path, cut):
    broken = tmp_path / "cut.exe"
    broken.write_bytes(NEW.read_bytes()[:cut])
    try:
        compare(load(OLD), load(broken))
    except NotAProgram:
        pass


def test_escape_codes_in_names_are_removed():
    assert clean(b"evil\x1b[31mname") == "evil?[31mname"


def test_powers_look_at_whole_names():
    assert gained(set(), {"KERNEL32!GetSystemTime", "disconnect"}) == {}
    assert list(gained(set(), {"KERNEL32!CreateProcessW"})) == ["start other programs"]


def test_inside_real_git(tmp_path):
    git = shutil.which("git")
    if not git:
        pytest.skip("needs git")

    def run(*args):
        return subprocess.run([git, *args], cwd=tmp_path, check=True, capture_output=True, text=True,
                              encoding="utf-8").stdout

    run("init", "-q")
    run("config", "diff.patchspy.command", f'"{Path(sys.executable).as_posix()}" -m patchspy --git')
    (tmp_path / ".gitattributes").write_text("*.exe diff=patchspy\n")
    shutil.copy(OLD, tmp_path / "notes.exe")
    run("add", ".")
    run("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "one")
    shutil.copy(NEW, tmp_path / "notes.exe")
    shown = run("diff")
    if "Binary files" in shown:
        pytest.skip("this git does not run outside diff programs")
    assert "talk to the network" in shown


def test_html_to_unwritable_path_is_a_clean_error(tmp_path, capsys):
    bad = tmp_path / "no-such-folder" / "r.html"
    assert cli.main([str(OLD), str(NEW), "--html", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "cannot save" in err and "Traceback" not in err


def test_json_and_html_both_happen(tmp_path, capsys):
    page = tmp_path / "r.html"
    assert cli.main([str(OLD), str(NEW), "--json", "--html", str(page)]) == 0
    assert json.loads(capsys.readouterr().out)["identical"] is False
    assert "talk to the network" in page.read_text(encoding="utf-8")


def test_negative_top_and_context_are_rejected(capsys):
    for flag in ("--top", "--context"):
        with pytest.raises(SystemExit) as caught:
            cli.main([str(OLD), str(NEW), flag, "-1"])
        assert caught.value.code == 2
    assert "cannot be negative" in capsys.readouterr().err


def test_pe_vs_elf_code_is_not_compared(linux, capsys):
    rep = compare(load(OLD), load(linux / "old"))
    assert rep.code is None
    assert cli.main([str(OLD), str(linux / "old")]) == 0
    assert "different kinds of program" in capsys.readouterr().out


def test_duplicate_section_names_add_up():
    def prog(sizes):
        p = Program(path=OLD, kind="PE", arch="x64")
        p.sections = [Section(".text", 0x1000 + i * 0x1000, b"", True, n)
                      for i, n in enumerate(sizes)]
        return p

    rep = compare(prog([100, 50]), prog([100, 80]), code=False)
    assert rep.sections == [(".text", 150, 180)]


def test_section_at_sees_sections_added_later():
    p = Program(path=OLD, kind="PE", arch="x64")
    p.sections = [Section(".text", 0x1000, b"\x90" * 16, True, 16)]
    assert p.section_at(0x1000).name == ".text"
    p.sections.append(Section(".data", 0x2000, b"\x00" * 16, False, 16))
    assert p.section_at(0x2000).name == ".data"


def test_elf_imports_skip_compiler_symbols(linux):
    imports = load(linux / "old").imports
    assert "__cxa_finalize" not in imports
    assert not any(i.startswith("_ITM_") for i in imports)
    assert any("printf" in i or "memcpy" in i for i in imports)


def test_ordinal_ws2_imports_count_as_network_power():
    assert list(gained(set(), {"ws2_32!#23", "ws2_32!#4"})) == ["talk to the network"]
    assert gained(set(), {"KERNEL32!#123"}) == {}


def test_function_flag_reports_added_and_unchanged(capsys):
    code = compare(load(OLD), load(NEW)).code
    added = code.added[0]
    assert cli.main([str(OLD), str(NEW), "-f", f"{added.addr:x}"]) == 0
    assert "is new in this version" in capsys.readouterr().out
    same = [f for f in load(NEW).functions
            if f.addr not in {c.new.addr for c in code.changed} | {added.addr}][0]
    assert cli.main([str(OLD), str(NEW), "-f", f"{same.addr:x}"]) == 0
    assert "did not change" in capsys.readouterr().out
    assert cli.main([str(OLD), str(NEW), "-f", "no_such_function"]) == 0
    assert "No function matches" in capsys.readouterr().out


def test_top_zero_prints_no_table(capsys):
    assert cli.main([str(OLD), str(NEW), "--top", "0"]) == 0
    out = capsys.readouterr().out
    assert "changed" in out and "sub_140001130" not in out

@pytest.mark.skipif(sys.platform.startswith("win"), reason="escape is not a valid Windows file name")
def test_escape_codes_in_file_names_are_removed(tmp_path, capsys):
    evil = tmp_path / "evil\x1b[31m.exe"
    evil.write_bytes(NEW.read_bytes())
    assert cli.main([str(OLD), str(evil)]) == 0
    assert "\x1b[31m" not in capsys.readouterr().out

def test_overlay_is_reported(tmp_path, capsys):
    glued = tmp_path / "glued.exe"
    glued.write_bytes(NEW.read_bytes() + b"X" * 4096)
    assert load(glued).overlay == 4096
    assert load(NEW).overlay == 0
    assert cli.main([str(NEW), str(glued), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["new"]["overlay"] == 4096 and "note" in out["new"]
    assert cli.main([str(NEW), str(glued)]) == 0
    assert "glued on after the program" in capsys.readouterr().out


def test_section_size_changes_are_shown(capsys):
    from rich.console import Console

    from patchspy.report import show
    rep = compare(load(OLD), load(NEW))
    rep.sections = [(".text", 1024, 2048)]
    show(rep, Console(width=100))
    out = capsys.readouterr().out
    assert "Sections" in out and ".text" in out

@pytest.mark.parametrize("section,packer", [(b".vmp0\0\0\0", "VMProtect"),
                                            (b"UPX0\0\0\0\0", "UPX"),
                                            (b".aspack\0", "ASPack")])
def test_known_packers_are_named(tmp_path, section, packer):
    data = NEW.read_bytes().replace(b".text\0\0\0", section, 1)
    packed = tmp_path / "packed.exe"
    packed.write_bytes(data)
    assert packer in load(packed).note


def test_overlapping_and_replaced_sections():
    p = Program(path=OLD, kind="PE", arch="x64")
    p.sections = [Section(".big", 0x1000, b"A" * 0x2000, False, 0x2000),
                  Section(".small", 0x1800, b"B" * 0x100, False, 0x100)]
    assert p.section_at(0x1A00).name == ".big"  # inside .big, past .small
    assert p.read(0x1A00, 4) == b"AAAA"
    p.sections = [Section(".a", 0x1000, b"A" * 16, False, 16),
                  Section(".b", 0x1010, b"B" * 16, False, 16)]
    assert p.read(0x100C, 8) == b"AAAABBBB"  # spans two touching sections
    p.sections[0] = Section(".c", 0x3000, b"C" * 16, False, 16)
    assert p.section_at(0x3000).name == ".c"
    assert p.section_at(0x1000) is None


def test_html_must_not_overwrite_an_input(tmp_path, capsys):
    victim = tmp_path / "victim.exe"
    victim.write_bytes(NEW.read_bytes())
    with pytest.raises(SystemExit) as caught:
        cli.main([str(OLD), str(victim), "--html", str(victim)])
    assert caught.value.code == 2
    assert victim.read_bytes()[:2] == b"MZ"
    assert "overwrite" in capsys.readouterr().err


def test_huge_string_runs_are_capped():
    p = Program(path=OLD, kind="PE", arch="x64")
    p.sections = [Section(".rdata", 0x1000, b"A" * 5_000_000, False, 5_000_000)]
    ended, loose = p.strings()
    assert all(len(s) <= 1000 for s in ended | loose)


def test_duplicate_function_addresses_count_once():
    def prog(funcs):
        p = Program(path=OLD, kind="PE", arch="x64", base=0x140000000, span=0x10000)
        p.sections = [Section(".text", 0x140001000,
                              b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" * 50, True, 400)]
        p.functions = funcs
        return p

    from patchspy.loader import Function
    dup = [Function(0x140001000, [(0x140001000, 0x140001008)]),
           Function(0x140001000, [(0x140001000, 0x140001020)])]
    one = [Function(0x140001000, [(0x140001000, 0x140001008)])]
    code = compare(prog(dup), prog(one)).code
    assert code.same + len(code.changed) + len(code.removed) == 1
    assert code.same + len(code.changed) + len(code.added) == 1
