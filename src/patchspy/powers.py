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


# Ordinal-only imports (KERNEL32!#123) hide the name. ws2_32 ordinals are
# stable and documented, so resolve those; other DLLs stay unknown.
_WS2_32 = {1: "accept", 2: "bind", 3: "closesocket", 4: "connect", 5: "getpeername",
           6: "getsockname", 7: "getsockopt", 11: "inet_addr", 12: "inet_ntoa",
           13: "listen", 16: "recv", 17: "recvfrom", 18: "select", 19: "send",
           20: "sendto", 21: "setsockopt", 22: "shutdown", 23: "socket",
           52: "gethostbyname", 115: "WSAStartup", 116: "WSACleanup"}


def _resolved(name: str) -> str:
    dll, _, func = name.partition("!")
    if func.startswith("#") and dll.lower() in ("ws2_32", "wsock32"):
        known = _WS2_32.get(int(func[1:])) if func[1:].isdigit() else None
        if known:
            return f"{dll}!{known}"
    return name


def powers_of(imports: set[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for label, pattern in POWERS:
        hits = sorted(i for i in imports if pattern.fullmatch(_resolved(i)))
        if hits:
            found[label] = hits
    return found


def gained(old: set[str], new: set[str]) -> dict[str, list[str]]:
    """Powers the new version has and the old one did not have at all."""
    before = powers_of(old)
    return {k: v for k, v in powers_of(new).items() if k not in before}
