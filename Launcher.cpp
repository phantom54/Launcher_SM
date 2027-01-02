#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <string.h>

typedef unsigned long long u64;
typedef unsigned char u8;
#define MAX_PATCH_BYTES 5
#define MAX_PATTERN_BYTES 213
#define MAX_EXPECT_VARIANTS 2
#define MAX_AOB_RESULTS 100

struct PatchOffset {
    SSIZE_T offset;
    u8 bytes[MAX_PATCH_BYTES];
    SIZE_T bytes_len;
    u8 expect[MAX_EXPECT_VARIANTS][MAX_PATCH_BYTES];
    SIZE_T expect_len;
};

struct PatchAOB {
    u8 pattern[MAX_PATTERN_BYTES];
    SIZE_T pattern_len;
    const PatchOffset* writes;
    SIZE_T writes_count;
};

BOOL GetModuleInfo(DWORD pid, const wchar_t* moduleName, u64* base, SIZE_T* size) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return FALSE;
    MODULEENTRY32W me; me.dwSize = sizeof(me);
    BOOL found = FALSE;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, moduleName) == 0) {
                if (base) *base = (u64)me.modBaseAddr;
                if (size) *size = me.modBaseSize;
                found = TRUE;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

BOOL ReadAndCompare(HANDLE hProc, u64 addr, const u8* expected, SIZE_T expected_len) {
    if (!expected || expected_len == 0 || expected_len > MAX_PATCH_BYTES) return FALSE;
    u8 buf[MAX_PATCH_BYTES] = { 0 };
    SIZE_T rd = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)addr, buf, expected_len, &rd)) return FALSE;
    if (rd != expected_len) return FALSE;
    for (SIZE_T i = 0; i < expected_len; ++i) if (buf[i] != expected[i]) return FALSE;
    return TRUE;
}

BOOL WriteBytes(HANDLE hProc, u64 addr, const u8* data, SIZE_T data_len) {
    if (!data || data_len == 0) return FALSE;
    DWORD oldProt = 0;
    if (!VirtualProtectEx(hProc, (LPVOID)addr, data_len, PAGE_EXECUTE_READWRITE, &oldProt))
        return FALSE;
    SIZE_T written = 0;
    BOOL ok = WriteProcessMemory(hProc, (LPVOID)addr, data, data_len, &written);
    VirtualProtectEx(hProc, (LPVOID)addr, data_len, oldProt, &oldProt);
    return ok && written == data_len;
}

struct AOBResults {
    u64* results;
    SIZE_T count;
};

AOBResults AOBScanBuffer(const u8* buffer, SIZE_T size, u64 base, const u8* pattern, SIZE_T pattern_len) {
    AOBResults results = {0};
    if (!buffer || size < pattern_len || pattern_len == 0 || pattern_len > MAX_PATTERN_BYTES) return results;

    SIZE_T cap = 4;
    results.results = (u64*)LocalAlloc(LPTR, cap * sizeof(u64));
    if (!results.results) return results;

    const u8* lastStart = buffer + size - pattern_len;
    const u8 first = pattern[0];
    const u8* p = buffer;

    while (p <= lastStart) {
        const u8* hit = (const u8*)memchr(p, first, (SIZE_T)(lastStart - p) + 1);
        if (!hit) break;

        BOOL match = TRUE;
        for (SIZE_T j = 1; j < pattern_len; j++) {
            if (pattern[j] != 0xCC && hit[j] != pattern[j]) { match = FALSE; break; }
        }
        if (match) {
            if (results.count == cap) {
                if (cap >= MAX_AOB_RESULTS) break;
                SIZE_T newCap = cap * 2;
                if (newCap > MAX_AOB_RESULTS) newCap = MAX_AOB_RESULTS;
                u64* grown = (u64*)LocalAlloc(LPTR, newCap * sizeof(u64));
                if (!grown) break;
                RtlCopyMemory(grown, results.results, results.count * sizeof(u64));
                LocalFree(results.results);
                results.results = grown;
                cap = newCap;
            }
            results.results[results.count++] = base + (u64)(hit - buffer);
        }
        p = hit + 1;
    }

    if (results.count == 0) { LocalFree(results.results); results.results = NULL; }
    return results;
}

void FreeAOBResults(AOBResults* results) {
    if (results && results->results) {
        LocalFree(results->results);
        results->results = NULL;
        results->count = 0;
    }
}

// Suspend / resume the whole process at once (ntdll, undocumented API)
typedef LONG (NTAPI *NtProcessFn)(HANDLE);

static void CallNtProcess(const char* name, HANDLE hProcess) {
    NtProcessFn fn = (NtProcessFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
    if (fn) fn(hProcess);
}

void SuspendProcess(HANDLE hProcess) { CallNtProcess("NtSuspendProcess", hProcess); }
void ResumeProcess(HANDLE hProcess)  { CallNtProcess("NtResumeProcess", hProcess); }

static const PatchOffset patch1_writes[] = {
    { 0xA6,   {0x48,0xE9}, 2, {{0x0F,0x84}, {0x48,0xE9}}, 2 },
    { -0x80,  {0x48,0xE9}, 2, {{0x0F,0x84}, {0x48,0xE9}}, 2 }
};

static const PatchOffset patch2_writes[] = {
    { 0xA, {0xEB}, 1, {{0x74}, {0xEB}}, 1 } //save/load (in game)
};

static const PatchOffset patch3_writes[] = {
    { 0x1A,   {0xE9,0x25,0x00,0x00,0x00}, 5, {{0xE8}, {0xE9}}, 1 }, //load (in game)
    { -0x357, {0xE9,0x1E,0x03,0x00,0x00}, 5, {{0xE8}, {0xE9}}, 1 }  //load (in game) system.smg
};

static const PatchAOB aob_patches[] = {
    {
       {0xE8, 0xCC, 0xCC, 0xCC, 0xCC, 0x45, 0x33, 0xC0, 0xBA, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xC8, 0xE8, 0xCC, 0xCC, 0xCC, 0xCC, 0x41, 0xB1, 0x01, 0x48, 0x89, 0x74, 0x24, 0x20, 0x45,
        0x33, 0xC0, 0x48, 0x8B, 0xD0, 0x48, 0x8B, 0xCB, 0x4C, 0x8B, 0xF0, 0xE8, 0xCC, 0xCC, 0xCC, 0xCC, 0x48, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x48, 0x8B, 0xD8, 0x48, 0x85, 0xC0, 0x75,
        0xCC, 0x48, 0x8B, 0xDE, 0xEB, 0xCC, 0x4C, 0x8B, 0x00, 0x0F, 0xB6, 0x82, 0x30, 0x01, 0x00, 0x00, 0x41, 0x38, 0x80, 0x30, 0x01, 0x00, 0x00, 0x0F, 0x82, 0xCC, 0xCC, 0xCC, 0xCC, 0x0F,
        0xB6, 0xC8, 0x49, 0x8B, 0x80, 0xC8, 0x00, 0x00, 0x00, 0x48, 0x39, 0x54, 0xC8, 0xF8, 0x0F, 0x85, 0xCC, 0xCC, 0xCC, 0xCC, 0x4D, 0x85, 0xF6, 0x0F, 0x84, 0xCC, 0xCC, 0xCC, 0xCC, 0x49,
        0x8B, 0x16, 0x49, 0x8B, 0xCE, 0x48, 0x8B, 0x82, 0x58, 0x02, 0x00, 0x00, 0x48, 0x8B, 0x92, 0x60, 0x02, 0x00, 0x00, 0xFF, 0xD0, 0x48, 0x85, 0xDB, 0x0F, 0x84, 0xCC, 0xCC, 0xCC, 0xCC,
        0x8B, 0x43, 0x10, 0x89, 0x47, 0x60, 0x8B, 0x47, 0x5C, 0x48, 0x8B, 0x4F, 0x78, 0x39, 0x47, 0x60, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x48, 0x85, 0xC9, 0x0F, 0x84, 0xCC, 0xCC, 0xCC,
        0xCC, 0x45, 0x33, 0xC0, 0x33, 0xD2, 0xE8, 0xCC, 0xCC, 0xCC, 0x02, 0x48, 0x8B, 0x8F, 0x88, 0x00, 0x00, 0x00, 0x48, 0x85, 0xC9, 0x0F, 0x84, 0xCC, 0xCC, 0xCC, 0xCC, 0x45, 0x33, 0xC0,
        0xB2, 0x01, 0xE8},
        213,
        patch1_writes,
        sizeof(patch1_writes) / sizeof(patch1_writes[0])
    },
    {
       {0x8B, 0x43, 0x54, 0x48, 0x8B, 0x4B, 0x28, 0x39, 0x43, 0x50, 0xCC, 0x7A, 0x48, 0x85, 0xC9, 0x0F, 0x84, 0xD0, 0x03, 0x00, 0x00, 0x45, 0x33, 0xC0, 0x33, 0xD2, 0xE8, 0xCC, 0xCC, 0xCC,
        0x03, 0x48, 0x8B, 0x4B, 0x30, 0x48, 0x85, 0xC9, 0x0F, 0x84, 0xB9, 0x03, 0x00, 0x00, 0x45, 0x33, 0xC0, 0xB2, 0x01, 0xE8, 0xCC, 0xCC, 0xCC, 0x03, 0x48, 0x8B, 0x4B, 0x38, 0x48, 0x85,
        0xC9, 0x0F, 0x84, 0xA2, 0x03, 0x00, 0x00, 0x45, 0x33, 0xC0, 0x33, 0xD2, 0xE8, 0xCC, 0xCC, 0xCC, 0x03, 0x48, 0x8B, 0x4B, 0x40, 0x48, 0x85, 0xC9, 0x0F, 0x84, 0x8B, 0x03, 0x00, 0x00,
        0x45, 0x33, 0xC0, 0xB2, 0x01},
        95,
        patch2_writes,
        sizeof(patch2_writes) / sizeof(patch2_writes[0])
    },
    {
        {0x33, 0xC9, 0xE8, 0xCC, 0xCC, 0xCC, 0xFF, 0x45, 0x33, 0xC0, 0x48, 0x8B, 0xD0, 0x48, 0x8B, 0xCF, 0xE8, 0xCC, 0xCC, 0xCC, 0x01, 0x33, 0xD2, 0x48, 0x8B, 0xC8, 0xCC, 0xCC, 0xCC, 0xCC,
         0xCC, 0x84, 0xC0, 0x0F, 0x84, 0xF2, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x05, 0xCC, 0xCC, 0xCC, 0x03},
        46,
        patch3_writes,
        sizeof(patch3_writes) / sizeof(patch3_writes[0])
    }
};

static const SIZE_T aob_patches_count = sizeof(aob_patches) / sizeof(aob_patches[0]);

void ApplyPatches(HANDLE hProc, u64 moduleBase, SIZE_T moduleSize) {
    if (!moduleSize) return;
    SuspendProcess(hProc);

    u8* buffer = (u8*)LocalAlloc(LMEM_FIXED, moduleSize);
    if (buffer) {
        SIZE_T bytesRead = 0;
        if (ReadProcessMemory(hProc, (LPCVOID)moduleBase, buffer, moduleSize, &bytesRead)
            && bytesRead >= MAX_PATTERN_BYTES) {
            for (SIZE_T i = 0; i < aob_patches_count; i++) {
                const PatchAOB* patch = &aob_patches[i];
                AOBResults results = AOBScanBuffer(buffer, bytesRead, moduleBase, patch->pattern, patch->pattern_len);

                for (SIZE_T j = 0; j < results.count; j++) {
                    u64 addr = results.results[j];

                    for (SIZE_T k = 0; k < patch->writes_count; k++) {
                        const PatchOffset* w = &patch->writes[k];
                        for (SIZE_T m = 0; m < MAX_EXPECT_VARIANTS; m++) {
                            if (ReadAndCompare(hProc, addr + w->offset, w->expect[m], w->expect_len)) {
                                WriteBytes(hProc, addr + w->offset, w->bytes, w->bytes_len);
                                break;
                            }
                        }
                    }
                }

                FreeAOBResults(&results);
            }
        }
        LocalFree(buffer);
    }

    ResumeProcess(hProc);
}

static int FindProcessesByName(const WCHAR* exeName, DWORD* pids, int maxCount) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    int count = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                if (count < maxCount) pids[count++] = pe.th32ProcessID;
                if (count >= maxCount) break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return count;
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    BOOL attachMode = FALSE;
    {
        WCHAR* p = GetCommandLineW();
        while (*p) {
            if (*p == L'-' || *p == L'/') {
                if (p[1] == L'a' && (p[2] == L' ' || p[2] == L'\0' || p[2] == L'\t')) {
                    attachMode = TRUE;
                    break;
                }
            }
            p++;
        }
    }

    const WCHAR* exeName = L"Seaside Mystery.exe";

    if (attachMode) {
        DWORD pids[10] = {};
        int pidCount = FindProcessesByName(exeName, pids, 10);
        if (pidCount == 0) {
            WCHAR msg[256];
            wsprintfW(msg, L"%ls is not running", exeName);
            MessageBoxW(NULL, msg, L"Launcher", MB_OK | MB_ICONERROR);
            return 1;
        }

        for (int i = 0; i < pidCount; i++) {
            DWORD pid = pids[i];
            u64 base = 0;
            SIZE_T moduleSize = 0;
            if (!GetModuleInfo(pid, L"GameAssembly.dll", &base, &moduleSize)) continue;

            HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION | PROCESS_SUSPEND_RESUME, FALSE, pid);
            if (!hProc) continue;

            ApplyPatches(hProc, base, moduleSize);

            CloseHandle(hProc);
        }
        return 0;
    }

    WCHAR selfDir[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(NULL, selfDir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return 1;
    WCHAR* lastSlash = wcsrchr(selfDir, L'\\');
    if (!lastSlash) return 1;
    *lastSlash = L'\0';

    WCHAR gamePath[MAX_PATH] = {};
    const WCHAR* sep = L"\\";
    if (lstrlenW(selfDir) + lstrlenW(sep) + lstrlenW(exeName) >= MAX_PATH)
        return 1;
    lstrcpyW(gamePath, selfDir);
    lstrcatW(gamePath, sep);
    lstrcatW(gamePath, exeName);

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(gamePath, NULL, NULL, NULL, FALSE, 0, NULL, selfDir, &si, &pi)) {
        WCHAR msg[256];
        wsprintfW(msg, L"Failed to start %ls", exeName);
        MessageBoxW(NULL, msg, L"Launcher", MB_OK | MB_ICONERROR);
        return 1;
    }

    DWORD pid = GetProcessId(pi.hProcess);

    u64 base = 0;
    SIZE_T moduleSize = 0;
    int waited = 0;
    const int maxWait = 30000, step = 250;
    while (waited < maxWait) {
        if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) break;
        if (GetModuleInfo(pid, L"GameAssembly.dll", &base, &moduleSize)) break;
        Sleep(step); waited += step;
    }
    if (!base) { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); return 1; }

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION | PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!hProc) {
        MessageBoxW(NULL, L"Failed to access game process", L"Launcher", MB_OK | MB_ICONERROR);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return 1;
    }

    ApplyPatches(hProc, base, moduleSize);

    CloseHandle(hProc);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return 0;
}
