# JSON Output (`--json`)

Running `patchspy <old> <new> --json` prints a single JSON object produced by `as_dict()` in `src/patchspy/report.py` to stdout.

Example command:

```bash
patchspy examples/notes-1.exe examples/notes-2.exe --json
```

## Top-level fields

| Field | Type | Description | Example |
|---|---|---|---|
| `old` | object | Metadata for the original file. | `{"file": "notes-1.exe", "sha256": "e40d...", "size": 2048, "kind": "PE", "arch": "x64", "version": "", "signed": false}` |
| `new` | object | Metadata for the updated file. Same shape as `old`. | `{"file": "notes-2.exe", "sha256": "3433...", "size": 2048, "kind": "PE", "arch": "x64", "version": "", "signed": false}` |
| `identical` | boolean | `true` when `old.sha256 == new.sha256`. | `false` |
| `can_now` | object | Newly gained capabilities inferred from added imports. Keys are plain-English labels; values are lists of matching import names. | `{"talk to the network": ["WININET!InternetOpenA", "WININET!InternetOpenUrlA"]}` |
| `libraries` | object | Added and removed shared libraries. | `{"added": ["wininet.dll"], "removed": []}` |
| `imports` | object | Added and removed imported functions. | `{"added": ["WININET!InternetOpenA", "WININET!InternetOpenUrlA"], "removed": []}` |
| `exports` | object | Added and removed exported functions. | `{"added": [], "removed": []}` |
| `text` | object | Added and removed readable strings found in the binary. | `{"added": ["https://updates.example.com/notes/latest", "Notes 2.0", "Notes/2.0"], "removed": ["Notes 1.0"]}` |
| `sections` | array | Sections whose size changed between `old` and `new`. Each entry has `name`, `old`, and `new` byte sizes. | `[]` or `[{"name": ".text", "old": 4096, "new": 4608}]` |
| `functions` | object or `null` | Function-level diff summary. `null` when `--no-code` is passed, architectures differ, or disassembly is skipped with a note. | See below. |

## Program object (`old`, `new`)

| Field | Type | Description | Example |
|---|---|---|---|
| `file` | string | Display filename (or git path with `--git`). | `"notes-1.exe"` |
| `sha256` | string | Hex SHA-256 digest of the file. | `"e40df474d2e0be7284f64b523cffd4a3e15eb88e7ac5de4c74ea3ac89aca05e4"` |
| `size` | integer | File size in bytes. | `2048` |
| `kind` | string | Binary format (`"PE"` or `"ELF"`). | `"PE"` |
| `arch` | string | CPU architecture (e.g. `"x64"`, `"x86"`). | `"x64"` |
| `version` | string | File version string when present, otherwise `""`. | `""` |
| `signed` | boolean or `null` | Whether a signature is present (`null` when not applicable). | `false` |

## Delta pair object (`libraries`, `imports`, `exports`, `text`)

| Field | Type | Description |
|---|---|---|
| `added` | array of strings | Sorted entries present only in `new`. |
| `removed` | array of strings | Sorted entries present only in `old`. |

## Functions object (`functions`)

When code comparison runs, `functions` has this shape:

| Field | Type | Description | Example |
|---|---|---|---|
| `same` | integer | Count of unchanged functions. | `2` |
| `added` | array | Functions present only in `new`. Each has `address` (hex string), `name` (string or `null`), and `size` (integer). | `[{"address": "0x140001130", "name": null, "size": 96}]` |
| `removed` | array | Functions present only in `old`. Same shape as `added`. | `[]` |
| `changed` | array | Paired functions that differ between `old` and `new`. | See below. |

Each item in `functions.changed` contains:

| Field | Type | Description | Example |
|---|---|---|---|
| `old` | object | Function record (`address`, `name`, `size`) in `old`. | `{"address": "0x140001000", "name": null, "size": 80}` |
| `new` | object | Function record (`address`, `name`, `size`) in `new`. | `{"address": "0x140001000", "name": null, "size": 80}` |
| `kind` | string | Change category (e.g. `"logic"`, `"text"`, `"numbers"`, `"registers"`). | `"logic"` |
| `likeness` | number | Similarity score rounded to 3 decimals. | `0.667` |
| `new_checks` | integer | Count of newly added comparison/branch checks. | `1` |
| `lines_removed` | array of strings | Disassembly lines removed from `old`. | `["mov     eax, edx"]` |
| `lines_added` | array of strings | Disassembly lines added in `new`. | `["xor     eax, eax", "cmp     edx, 0x1f", "ja      0x140001043", "mov     eax, edx"]` |
