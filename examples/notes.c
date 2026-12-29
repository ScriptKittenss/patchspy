/* A made-up note taking app, in two versions. Version 2 fixes a bug in copy_title()
   and also starts talking to the network. Build both with build.sh. */
typedef unsigned long DWORD;
typedef void *HANDLE;
__declspec(dllimport) HANDLE CreateFileA(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) int WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) int CloseHandle(HANDLE);
__declspec(dllimport) void ExitProcess(DWORD);
__declspec(dllimport) const char *GetCommandLineA(void);
#if VERSION == 2
__declspec(dllimport) HANDLE InternetOpenA(const char *, DWORD, const char *, const char *, DWORD);
__declspec(dllimport) HANDLE InternetOpenUrlA(HANDLE, const char *, const char *, DWORD, DWORD, DWORD *);
#endif

char title[32];

__attribute__((noinline)) int copy_title(const char *from, int length) {
#if VERSION == 2
    if (length < 0 || length >= (int)sizeof title) /* the fix */
        return 0;
#endif
    for (volatile int i = 0; i < length; i++)
        title[i] = from[i];
    return length;
}

__attribute__((noinline)) int count_letters(const char *s) {
    int n = 0;
    while (s[n])
        n++;
    return n;
}

__attribute__((noinline)) int save_note(const char *text) {
    DWORD done = 0;
    HANDLE f = CreateFileA("notes.txt", 0x40000000, 0, 0, 2, 0x80, 0);
    if (f == (HANDLE)-1)
        return 0;
    WriteFile(f, title, sizeof title, &done, 0);
    WriteFile(f, text, count_letters(text), &done, 0);
    CloseHandle(f);
    return 1;
}

#if VERSION == 2
__attribute__((noinline)) void check_for_updates(void) {
    HANDLE net = InternetOpenA("Notes/2.0", 0, 0, 0, 0);
    if (net)
        InternetOpenUrlA(net, "https://updates.example.com/notes/latest", 0, 0, 0, 0);
}
#endif

void start(void) {
    const char *args = GetCommandLineA();
#if VERSION == 2
    check_for_updates();
#endif
    copy_title(args, count_letters(args));
    ExitProcess(save_note(VERSION == 2 ? "Notes 2.0" : "Notes 1.0") ? 0 : 1);
}
