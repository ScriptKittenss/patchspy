# Troubleshooting

## Python version is too old

patchspy requires Python 3.10 or newer. Check which version your `python`
command runs:

```text
python --version
```

If it reports a version older than 3.10, install Python 3.10 or newer and use
that interpreter for both installation and execution. From the repository
root, install and try the example:

```console
python -m pip install https://github.com/ScriptKittenss/patchspy/archive/main.zip
python -m patchspy examples/notes-1.exe examples/notes-2.exe
```

## `patchspy` command not found

The `patchspy` command may not be on your `PATH`, or it may have been installed
for a different Python environment. Install it with the Python interpreter you
intend to use:

```console
python -m pip install https://github.com/ScriptKittenss/patchspy/archive/main.zip
```

You can run patchspy through that same interpreter without relying on the
standalone command being on your `PATH`. From the repository root, try:

```console
python -m patchspy examples/notes-1.exe examples/notes-2.exe
```

For your own comparison, replace the example paths with paths to your two
program files.

## Input is not a supported program

patchspy compares Windows PE (Portable Executable) programs, such as `.exe`
and `.dll` files, and Linux ELF (Executable and Linkable Format) programs. If
an input file is neither format, patchspy reports:

```text
patchspy: <filename> is not a Windows (PE) or Linux (ELF) program
```

`<filename>` is replaced by the name of the unsupported input file. Replace
that input with a PE or ELF program. For example, from the repository root:

```console
patchspy examples/notes-1.exe examples/notes-2.exe
```

This error returns exit code 2. File access errors, such as an input file that
cannot be read, can also return exit code 2.

## Working with large files

Use `--no-code` to skip the function-by-function code comparison. For example:

```console
patchspy old.exe new.exe --no-code
```

Replace `old.exe` and `new.exe` with paths to your two program files.

With this option, patchspy does not compare or display function-level code
changes. It still reads and parses both files, calculates their hashes, and
compares non-code information, including imports, libraries, exports, and
strings. It does not eliminate all file-reading, memory, or performance costs.
