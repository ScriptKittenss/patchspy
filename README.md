# patchspy

[![tests](https://github.com/ScriptKittenss/patchspy/actions/workflows/tests.yml/badge.svg)](https://github.com/ScriptKittenss/patchspy/actions/workflows/tests.yml)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![license](https://img.shields.io/github/license/ScriptKittenss/patchspy)](LICENSE)

**New to open source?** Pick a [good first issue](https://github.com/ScriptKittenss/patchspy/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

**See what an update really changed inside a program.** Compare two versions of an `.exe`, a `.dll` or a Linux program from the command line. Like `git diff`, but for binaries.

![patchspy comparing two versions of a small app: the new one can talk to the network, and one function got a new check](https://raw.githubusercontent.com/ScriptKittenss/patchspy/main/docs/demo.gif)

```
pip install https://github.com/ScriptKittenss/patchspy/archive/main.zip
patchspy old.exe new.exe
```

You need Python 3.10 or newer. No Ghidra, no IDA, no source code. patchspy only reads the two files, it never runs them.

Having trouble installing or running patchspy? See the [Troubleshooting Guide](https://github.com/ScriptKittenss/patchspy/blob/main/docs/troubleshooting.md).

## What it tells you

- **New powers.** "It can now talk to the network", "start other programs", "watch the keyboard", and the system functions behind it.
- **New text.** Web addresses, messages and version numbers that came or went.
- **Changed functions.** Which ones changed, which are new, and which are the same even though they moved.
- **The change itself.** A diff of the instructions, with functions that got new checks first, because that is what most bug fixes look like.

## Finding a real zero-day fix

In September 2023 a bug in the WebP image library (CVE-2023-4863) was being used in real attacks. [Pillow 10.0.1](https://pillow.readthedocs.io/en/stable/releasenotes/10.0.1.html) shipped the fix. So what did it change? Take the Windows file from the version before and the version after, with no names and no source code:

![patchspy output: 18 of 985 functions changed, and the first one listed has 3 new checks](https://raw.githubusercontent.com/ScriptKittenss/patchspy/main/docs/zero-day.png)

967 functions are the same and 18 changed. The first one in the list is `VP8LBuildHuffmanTable`. It now works out how much room the table needs, checks that it fits, and asks for more memory if it does not. That check is the fix ([see the source](https://github.com/webmproject/libwebp/blob/v1.3.2/src/utils/huffman_utils.c)).

Try it yourself:

```
pip download pillow==10.0.0 --no-deps --only-binary=:all: --python-version 3.11 --platform win_amd64
pip download pillow==10.0.1 --no-deps --only-binary=:all: --python-version 3.11 --platform win_amd64
```

A `.whl` file is a zip. Take `PIL/_webp.cp311-win_amd64.pyd` out of each one and compare them.

## More ways to use it

| | |
|---|---|
| `patchspy old.dll new.dll --all` | every changed function in full |
| `patchspy old.dll new.dll -f 180031360` | one function, by address or name |
| `patchspy old.exe new.exe --html report.html` | a page you can share |
| `patchspy old.exe new.exe --json` | everything as data, for scripts ([all fields](https://github.com/ScriptKittenss/patchspy/blob/main/docs/json.md)) |
| `patchspy old.exe new.exe --exit-code` | exit 1 when the files differ, 0 when they are the same |
| `patchspy old.exe new.exe --no-code` | skip the code, for very big files |

To see it inside `git diff`, run this once:

```
git config --global diff.patchspy.command "patchspy --git"
```

Then put `*.exe diff=patchspy` in your project's `.gitattributes`.

## How it works

1. It reads the list of functions that the file carries for crash handling (`.pdata` on Windows, `.eh_frame` on Linux) and follows calls to find the rest.
2. It disassembles each function and swaps addresses for what they point to: an imported function, a piece of text, or just "data". A function that only moved now looks the same as before.
3. It pairs functions by content, then by who calls them, by their neighbours, and by likeness.
4. It leaves out lines where only a register or a stack position changed. Use `--exact` to see those too.

## How good is it?

I built Lua, zlib and libwebp in two versions each, removed the names, let patchspy pair the functions, and then checked every pair against the names.

| | functions | paired right | paired wrong | not paired |
|---|---|---|---|---|
| Lua 5.4.6 to 5.4.7, gcc | 613 | 609 | 0 | 4 |
| Lua 5.4.6 to 5.4.7, clang | 553 | 549 | 0 | 4 |
| libwebp 1.3.1 to 1.3.2 (`dwebp`), gcc | 1,379 | 1,376 | 0 | 3 |
| zlib 1.2.12 to 1.2.13 (`minigzip`), gcc | 133 | 129 | 0 | 4 |

A 0.5 MB file takes about a second, a 5 MB one about 6 seconds, and a 26 MB one about 30 seconds.

## What it can't do

- **Two different compilers.** It expects both files to come from the same build setup. Between a gcc and a clang build it finds few pairs.
- **Packed or encrypted programs.** It tells you when a file looks packed. Unpack both first.
- **.NET, and ARM code.** You still get the powers and the text, but not the code.
- **Say if a program is safe.** "It can now talk to the network" is a reason to look, not a verdict. A program can also load functions in ways that no import list shows.
- **Replace the big tools.** [BinDiff](https://github.com/google/bindiff), [Diaphora](https://github.com/joxeankoret/diaphora) and [ghidriff](https://github.com/clearbluejar/ghidriff) go much deeper, together with a disassembler. patchspy is for the first look.

## Help out

New to open source? Pick a [good first issue](https://github.com/ScriptKittenss/patchspy/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) and say hi in it.

Found two files that it gets wrong? [Open an issue](https://github.com/ScriptKittenss/patchspy/issues) and say where to download them. That is the most useful thing you can send.

To run the tests: `pip install -e ".[test]"`, then `pytest`.

MIT licence. Built on [Capstone](https://www.capstone-engine.org/), [pefile](https://github.com/erocarrera/pefile), [pyelftools](https://github.com/eliben/pyelftools) and [Rich](https://github.com/Textualize/rich).
