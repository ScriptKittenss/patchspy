"""Plain words for what newly imported system functions let a program do."""

from __future__ import annotations

import re

_POWERS: list[tuple[str, str]] = [
    ("talk to the network",
     r"(WSA\w+|socket|connect|send|sendto|recv|recvfrom|bind|listen|accept4?|getaddrinfo\w*|gethostbyname\w*"
     r"|Internet(Open|Connect|ReadFile)\w*|Http(Open|Send)\w*|WinHttp\w+|URLDownloadTo\w+|curl_\w+|Dns(Query|_)\w*)"),
    ("start other programs",
     r"(CreateProcess\w*|ShellExecute\w*|WinExec|system|popen|_w?popen|exec[lv]\w*|fork|vfork|posix_spawnp?)"),
    ("reach into other processes",
     r"(OpenProcess|(Read|Write)ProcessMemory|VirtualAllocEx\w*|CreateRemoteThread\w*|QueueUserAPC\w*"
     r"|SetThreadContext|NtUnmapViewOfSection|ptrace|process_vm_\w+)"),
    ("change the registry", r"(RegSetValue\w*|RegSetKeyValue\w*|RegCreateKey\w*|RegDelete\w+)"),
    ("read the registry", r"(RegOpenKey\w*|RegQueryValue\w*|RegGetValue\w*|RegEnum\w+)"),
    ("watch the keyboard or mouse",
     r"(SetWindowsHookEx\w*|GetAsyncKeyState|GetKeyboardState|RegisterRawInputDevices)"),
    ("capture the screen", r"(BitBlt|PrintWindow|CreateDCW?A?|XGetImage)"),
    ("use the clipboard", r"(OpenClipboard|GetClipboardData|SetClipboardData)"),
    ("encrypt or decrypt data",
     r"(Crypt(Encrypt|Decrypt|ProtectData|UnprotectData)|BCrypt(Encrypt|Decrypt)|EVP_(En|De)crypt\w+)"),
    ("install or control services", r"(CreateService\w*|StartService\w*|OpenSCManager\w*|ControlService\w*)"),
    ("delete files", r"(DeleteFile\w*|RemoveDirectory\w*|unlink(at)?|remove|rmdir|SHFileOperation\w*)"),
    ("load code while running", r"(LoadLibrary\w*|GetProcAddress|dlopen|dlsym|LdrLoadDll)"),
    ("check for a debugger",
     r"(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString\w*)"),
    ("change memory permissions", r"(VirtualProtect\w*|mprotect)"),
]
POWERS = [(label, re.compile(rf"(?:.*!)?_*(?:{pattern})")) for label, pattern in _POWERS]


def powers_of(imports: set[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for label, pattern in POWERS:
        hits = sorted(i for i in imports if pattern.fullmatch(i))
        if hits:
            found[label] = hits
    return found


def gained(old: set[str], new: set[str]) -> dict[str, list[str]]:
    """Powers the new version has and the old one did not have at all."""
    before = powers_of(old)
    return {k: v for k, v in powers_of(new).items() if k not in before}
