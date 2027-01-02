//
// antivm_inject.cpp —— 定向注入器（antivm-inject.exe）。
//
// 用法：
//   antivm-inject.exe --pid <pid> [--dll <antivm-hook.dll>]
//   antivm-inject.exe --name <进程名.exe> [--dll <...>]
//   antivm-inject.exe [--dll <...>] [--config <antivm.ini>] [--no-wait] [--new-console] --launch <exe> [子进程参数...]
//   antivm-inject.exe --pid <pid> --uninstall [--dll <...>]
//   antivm-inject.exe --pid <pid> --status [--dll <...>]
//
// 注入链与项目里的 DllInject 思路一致：
//   ① OpenProcess（SeDebugPrivilege）→ ② VirtualAllocEx + WriteProcessMemory 写 DLL 路径
//   → ③ CreateRemoteThread(LoadLibraryW) 载入 DLL（DllMain 只做最小初始化）
//   → ④ 在目标模块表里找到 DLL 基址 → ⑤ 解析本 DLL 导出表拿 AntivmStart 的 RVA
//   → ⑥ CreateRemoteThread(base + RVA) 让目标自己执行安装，线程返回值 = hook 数。
//   --launch 用 CREATE_SUSPENDED 起进程，装完 hook 再 ResumeThread（和
//   new_process_injector 一样，保证目标第一条用户指令前 hook 已经就位）。
//
// 注意：只支持 x64 目标（本 DLL 是 x64 的）；WOW64 目标会被明确拒绝。
//

#include <windows.h>
#include <tlhelp32.h>
#include <cstdarg>
#include <cstdio>
#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// 输出
// ---------------------------------------------------------------------------

void Out(const wchar_t* fmt, ...)
{
    wchar_t msg[2048] = {};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _TRUNCATE, fmt, ap);
    va_end(ap);

    wchar_t line[2200] = {};
    _snwprintf_s(line, _countof(line), _TRUNCATE, L"[antivm-inject] %s\n", msg);

    const int n = WideCharToMultiByte(CP_UTF8, 0, line, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) {
        return;
    }
    std::string utf8(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, line, -1, &utf8[0], n - 1, nullptr, nullptr);
    fwrite(utf8.data(), 1, utf8.size(), stdout);
    fflush(stdout);
}

void Usage()
{
    Out(L"usage:");
    Out(L"  antivm-inject.exe --pid <pid> [--dll <path>]");
    Out(L"  antivm-inject.exe --name <exe> [--dll <path>]");
    Out(L"  antivm-inject.exe [--dll <path>] [--config <ini>] [--no-wait] [--new-console] --launch <exe> [args...]");
    Out(L"  antivm-inject.exe --pid <pid> --uninstall [--dll <path>]");
    Out(L"  antivm-inject.exe --pid <pid> --status [--dll <path>]");
    Out(L"  (--launch 之后的所有参数都传给子进程，所以 --dll/--config/--no-wait 必须放在 --launch 之前)");
}

// ---------------------------------------------------------------------------
// 基础工具
// ---------------------------------------------------------------------------

std::wstring ExeDir()
{
    wchar_t path[MAX_PATH * 2] = {};
    const DWORD n = GetModuleFileNameW(nullptr, path, _countof(path));
    if (n == 0 || n >= _countof(path)) {
        return L".";
    }
    std::wstring s(path, n);
    const size_t pos = s.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : s.substr(0, pos);
}

std::wstring FullPath(const std::wstring& p)
{
    wchar_t buf[MAX_PATH * 4] = {};
    const DWORD n = GetFullPathNameW(p.c_str(), _countof(buf), buf, nullptr);
    if (n == 0 || n >= _countof(buf)) {
        return p;
    }
    return std::wstring(buf, n);
}

bool EnableDebugPrivilege()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid)) {
        CloseHandle(token);
        return false;
    }
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    const BOOL ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    const DWORD err = GetLastError();
    CloseHandle(token);
    return ok && err == ERROR_SUCCESS;
}

DWORD FindPidByName(const std::wstring& name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

// 注入后 DLL 会把 PEB LDR 里的模块名改成 System32\sfc_os.dll（自身模块隐身），
// 所以 --uninstall / --status 不能只按名字找：名字找不到时读目标模块镜像，
// 确认导出表里同时有 AntivmStart / AntivmPing 这两个特征名就认。
bool RemoteImageHasAntivmMarker(HANDLE hProcess, ULONG_PTR base)
{
    IMAGE_DOS_HEADER dos = {};
    if (!ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(base), &dos, sizeof(dos), nullptr) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    IMAGE_NT_HEADERS nt = {};
    if (!ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(base + dos.e_lfanew), &nt, sizeof(nt), nullptr) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const DWORD size = nt.OptionalHeader.SizeOfImage;
    if (size < 0x1000 || size > (32u << 20)) {
        return false;
    }
    std::vector<BYTE> img(size);
    if (!ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(base), img.data(), size, nullptr)) {
        return false;
    }
    auto has = [&](const char* needle) {
        const size_t nlen = strlen(needle) + 1;
        if (nlen > size) {
            return false;
        }
        for (size_t i = 0; i + nlen <= size; ++i) {
            if (img[i] == static_cast<BYTE>(needle[0]) && memcmp(&img[i], needle, nlen) == 0) {
                return true;
            }
        }
        return false;
    };
    return has("AntivmStart") && has("AntivmPing");
}

ULONG_PTR GetRemoteModuleBase(DWORD pid, const wchar_t* moduleName, HANDLE hProcess = nullptr)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }
    MODULEENTRY32W me = {};
    me.dwSize = sizeof(me);
    ULONG_PTR base = 0;
    std::vector<ULONG_PTR> candidates;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, moduleName) == 0) {
                base = reinterpret_cast<ULONG_PTR>(me.modBaseAddr);
                break;
            }
            if (hProcess && _wcsicmp(moduleName, L"antivm-hook.dll") == 0) {
                candidates.push_back(reinterpret_cast<ULONG_PTR>(me.modBaseAddr));
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    if (base == 0 && hProcess) {
        for (ULONG_PTR cand : candidates) {
            if (RemoteImageHasAntivmMarker(hProcess, cand)) {
                base = cand;
                break;
            }
        }
    }
    return base;
}

// 磁盘文件是 FileAlignment 布局，节区 RVA 与文件偏移不一定相等，必须按节表换算
DWORD RvaToFileOffset(const IMAGE_NT_HEADERS* nt, DWORD rva)
{
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const DWORD va = sec->VirtualAddress;
        const DWORD span = (sec->Misc.VirtualSize > sec->SizeOfRawData) ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (rva >= va && rva < va + span) {
            return sec->PointerToRawData + (rva - va);
        }
    }
    return 0;
}

// 从磁盘上的 DLL 文件解析导出函数 RVA（不 LoadLibrary，避免把 hook 装进注入器自己）
DWORD GetExportRvaFromFile(const std::wstring& path, const char* exportName)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        return 0;
    }
    HANDLE map = CreateFileMappingW(f, nullptr, PAGE_READONLY, 0, 0, nullptr);
    const BYTE* base = map ? static_cast<const BYTE*>(MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0)) : nullptr;

    DWORD rva = 0;
    if (base) {
        do {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
            if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
                break;
            }
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE) {
                break;
            }
            if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                break;
            }
            const IMAGE_DATA_DIRECTORY& dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (dd.VirtualAddress == 0 || dd.Size == 0) {
                break;
            }
            const DWORD expOff = RvaToFileOffset(nt, dd.VirtualAddress);
            if (expOff == 0) {
                break;
            }
            const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expOff);
            const DWORD namesOff = RvaToFileOffset(nt, exp->AddressOfNames);
            const DWORD ordsOff = RvaToFileOffset(nt, exp->AddressOfNameOrdinals);
            const DWORD funcsOff = RvaToFileOffset(nt, exp->AddressOfFunctions);
            if (namesOff == 0 || ordsOff == 0 || funcsOff == 0) {
                break;
            }
            const auto* names = reinterpret_cast<const DWORD*>(base + namesOff);
            const auto* ords = reinterpret_cast<const WORD*>(base + ordsOff);
            const auto* funcs = reinterpret_cast<const DWORD*>(base + funcsOff);
            for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
                const DWORD nameOff = RvaToFileOffset(nt, names[i]);
                if (nameOff == 0) {
                    continue;
                }
                const char* n = reinterpret_cast<const char*>(base + nameOff);
                if (strcmp(n, exportName) == 0) {
                    rva = funcs[ords[i]];
                    break;
                }
            }
        } while (false);
        UnmapViewOfFile(base);
    }
    if (map) {
        CloseHandle(map);
    }
    CloseHandle(f);
    return rva;
}

// ---------------------------------------------------------------------------
// 注入
// ---------------------------------------------------------------------------

constexpr DWORD kInjectAccess = PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ |
    PROCESS_VM_WRITE | PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION | SYNCHRONIZE;

bool CallRemoteExport(HANDLE hProcess, DWORD pid, ULONG_PTR moduleBase, const std::wstring& dllPath,
    const char* exportName, DWORD* resultOut)
{
    const DWORD rva = GetExportRvaFromFile(dllPath, exportName);
    if (rva == 0) {
        wchar_t wn[128] = {};
        MultiByteToWideChar(CP_ACP, 0, exportName, -1, wn, _countof(wn));
        Out(L"export %s not found in %s", wn, dllPath.c_str());
        return false;
    }
    HANDLE th = CreateRemoteThread(hProcess, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(moduleBase + rva), nullptr, 0, nullptr);
    if (!th) {
        Out(L"CreateRemoteThread failed err=%lu", GetLastError());
        return false;
    }
    WaitForSingleObject(th, 30000);
    DWORD code = 0;
    if (!GetExitCodeThread(th, &code)) {
        code = 0;
    }
    CloseHandle(th);
    if (code == STILL_ACTIVE) {
        wchar_t wn[128] = {};
        MultiByteToWideChar(CP_ACP, 0, exportName, -1, wn, _countof(wn));
        Out(L"%s still running after 30s (pid=%lu)", wn, pid);
        *resultOut = 0;
        return false;
    }
    *resultOut = code;
    return true;
}

bool InjectAndStart(HANDLE hProcess, DWORD pid, const std::wstring& dllPath, DWORD* hooksOut)
{
    BOOL wow = FALSE;
    if (IsWow64Process(hProcess, &wow) && wow) {
        Out(L"target pid=%lu is WOW64 (32-bit); only x64 targets are supported", pid);
        return false;
    }

    ULONG_PTR base = GetRemoteModuleBase(pid, L"antivm-hook.dll");
    if (base == 0) {
        if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            Out(L"DLL not found: %s", dllPath.c_str());
            return false;
        }
        const size_t bytes = (dllPath.size() + 1) * sizeof(wchar_t);
        void* remote = VirtualAllocEx(hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!remote) {
            Out(L"VirtualAllocEx failed err=%lu", GetLastError());
            return false;
        }
        if (!WriteProcessMemory(hProcess, remote, dllPath.c_str(), bytes, nullptr)) {
            Out(L"WriteProcessMemory failed err=%lu", GetLastError());
            VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
            return false;
        }

        LPTHREAD_START_ROUTINE loadLib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
            GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
        HANDLE th = CreateRemoteThread(hProcess, nullptr, 0, loadLib, remote, 0, nullptr);
        if (!th) {
            Out(L"CreateRemoteThread(LoadLibraryW) failed err=%lu", GetLastError());
            VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
            return false;
        }
        WaitForSingleObject(th, 15000);
        DWORD loadRet = 0;
        GetExitCodeThread(th, &loadRet);
        CloseHandle(th);
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);

        // 模块表有极短延迟：轮询几次
        for (int i = 0; i < 40 && base == 0; ++i) {
            base = GetRemoteModuleBase(pid, L"antivm-hook.dll");
            if (base == 0) {
                Sleep(50);
            }
        }
        if (base == 0) {
            Out(L"LoadLibraryW returned 0x%lx but antivm-hook.dll not found in target", loadRet);
            return false;
        }
        Out(L"loaded antivm-hook.dll at 0x%llx (pid=%lu)", static_cast<unsigned long long>(base), pid);
    } else {
        Out(L"antivm-hook.dll already loaded at 0x%llx (pid=%lu)", static_cast<unsigned long long>(base), pid);
    }

    DWORD hooks = 0;
    if (!CallRemoteExport(hProcess, pid, base, dllPath, "AntivmStart", &hooks)) {
        return false;
    }
    Out(L"AntivmStart returned: %lu hooks installed (pid=%lu)", hooks, pid);
    *hooksOut = hooks;
    return true;
}

// ---------------------------------------------------------------------------
// --launch 辅助
// ---------------------------------------------------------------------------

std::wstring QuoteArg(const std::wstring& a)
{
    if (!a.empty() && a.find_first_of(L" \t\"") == std::wstring::npos) {
        return a;
    }
    std::wstring r = L"\"";
    for (wchar_t c : a) {
        if (c == L'"') {
            r += L"\\\"";
        } else {
            r += c;
        }
    }
    r += L"\"";
    return r;
}

std::vector<wchar_t> BuildEnvWithConfig(const std::wstring& cfgAbs)
{
    std::vector<wchar_t> block;
    LPWCH env = GetEnvironmentStringsW();
    if (env) {
        const wchar_t* p = env;
        while (*p) {
            const std::wstring entry(p);
            p += entry.size() + 1;
            if (entry.size() >= 14 && _wcsnicmp(entry.c_str(), L"ANTIVM_CONFIG=", 14) == 0) {
                continue;
            }
            block.insert(block.end(), entry.begin(), entry.end());
            block.push_back(L'\0');
        }
        FreeEnvironmentStringsW(env);
    }
    const std::wstring kv = L"ANTIVM_CONFIG=" + cfgAbs;
    block.insert(block.end(), kv.begin(), kv.end());
    block.push_back(L'\0');
    block.push_back(L'\0');
    return block;
}

// 目标 PE 是不是控制台子系统（IMAGE_SUBSYSTEM_WINDOWS_CUI = 3）。
// 从 GUI（CREATE_NO_WINDOW 启动注入器）拉起控制台目标时必须给它开新控制台：
// 否则子进程继承注入器那个看不见的控制台，vmaware.exe 这类 CLI/TUI 程序的
// 窗口永远不出现（进程活着但屏幕上什么都没有）。
bool IsConsoleSubsystemImage(const std::wstring& path)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        return false;
    }
    IMAGE_DOS_HEADER dos = {};
    DWORD got = 0;
    bool cui = false;
    if (ReadFile(f, &dos, sizeof(dos), &got, nullptr) && got == sizeof(dos) &&
        dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0) {
        LARGE_INTEGER off = {};
        off.QuadPart = dos.e_lfanew;
        if (SetFilePointerEx(f, off, nullptr, FILE_BEGIN)) {
            // IMAGE_NT_HEADERS: Signature(4) + FileHeader(20) + OptionalHeader
            // OptionalHeader.Subsystem 在偏移 68（PE32 / PE32+ 相同）
            unsigned char buf[24 + 70] = {};
            if (ReadFile(f, buf, sizeof(buf), &got, nullptr) && got == sizeof(buf) &&
                *reinterpret_cast<const DWORD*>(buf) == IMAGE_NT_SIGNATURE) {
                const WORD magic = *reinterpret_cast<const WORD*>(buf + 24);
                const WORD subsys = *reinterpret_cast<const WORD*>(buf + 24 + 68);
                if ((magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC || magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) &&
                    subsys == IMAGE_SUBSYSTEM_WINDOWS_CUI) {
                    cui = true;
                }
            }
        }
    }
    CloseHandle(f);
    return cui;
}

// 当前进程有没有附加控制台。注意这里必须看 GetConsoleWindow() 是否为空，
// 不能用 IsWindowVisible：测试脚本/自动化里注入器跑在隐藏的 conhost 下
// （hwnd 非空但不可见），那种情况子进程要继承现有标准句柄（stdin 可能是
// 重定向的文件），一旦多给一个 CREATE_NEW_CONSOLE，子进程的 stdin/stdout
// 会被换成新控制台，重定向就断了（实测 vmaware 卡在等待回车超时）。
// 只有 GUI 用 CREATE_NO_WINDOW 拉起注入器时 GetConsoleWindow() 才 == NULL。
bool HasVisibleConsole()
{
    return GetConsoleWindow() != nullptr;
}

// 没有附加控制台、但 stdout 被重定向到管道/文件（自动化脚本直接拉起注入器时
// bash 不分配控制台）⇒ 子进程应继承这些句柄，而不是开新控制台把输出丢掉。
bool HasRedirectedStdOut()
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) {
        return false;
    }
    const DWORD t = GetFileType(h);
    return t == FILE_TYPE_PIPE || t == FILE_TYPE_DISK;
}

struct Options {
    DWORD pid = 0;
    std::wstring name;
    std::wstring launchExe;
    std::vector<std::wstring> launchArgs;
    std::wstring dllPath;
    std::wstring configPath;
    bool uninstall = false;
    bool status = false;
    bool noWait = false;
    bool newConsole = false;
};

} // namespace

int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);

    Options opt;
    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        if (a == L"--pid" && i + 1 < argc) {
            opt.pid = static_cast<DWORD>(wcstoul(argv[++i], nullptr, 10));
        } else if (a == L"--name" && i + 1 < argc) {
            opt.name = argv[++i];
        } else if (a == L"--dll" && i + 1 < argc) {
            opt.dllPath = argv[++i];
        } else if (a == L"--config" && i + 1 < argc) {
            opt.configPath = argv[++i];
        } else if (a == L"--uninstall") {
            opt.uninstall = true;
        } else if (a == L"--status") {
            opt.status = true;
        } else if (a == L"--no-wait") {
            opt.noWait = true;
        } else if (a == L"--new-console") {
            opt.newConsole = true;
        } else if (a == L"--launch" && i + 1 < argc) {
            opt.launchExe = argv[++i];
            for (int j = i + 1; j < argc; ++j) {
                opt.launchArgs.push_back(argv[j]);
            }
            i = argc;
        } else if (a == L"--help" || a == L"-h" || a == L"/?") {
            Usage();
            return 0;
        } else {
            Out(L"unknown argument: %s", a.c_str());
            Usage();
            return 2;
        }
    }

    if (opt.dllPath.empty()) {
        opt.dllPath = ExeDir() + L"\\antivm-hook.dll";
    }
    opt.dllPath = FullPath(opt.dllPath);
    if (!opt.configPath.empty()) {
        opt.configPath = FullPath(opt.configPath);
    }

    if (!EnableDebugPrivilege()) {
        Out(L"warning: SeDebugPrivilege not enabled (err=%lu), injection may fail for elevated targets", GetLastError());
    }

    // ---- --launch ----
    if (!opt.launchExe.empty()) {
        std::wstring cmd = QuoteArg(opt.launchExe);
        for (const auto& a : opt.launchArgs) {
            cmd += L" ";
            cmd += QuoteArg(a);
        }
        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');

        std::vector<wchar_t> envBlock;
        DWORD flags = CREATE_SUSPENDED;
        LPVOID envPtr = nullptr;
        if (!opt.configPath.empty()) {
            envBlock = BuildEnvWithConfig(opt.configPath);
            flags |= CREATE_UNICODE_ENVIRONMENT;
            envPtr = envBlock.data();
        }
        // 控制台目标 + 自己没有可见控制台（GUI 拉起）⇒ 给它开一个自己的控制台窗口
        // --new-console 显式强制（GUI 用管道收自己的输出、但想让目标开可见控制台）
        if ((opt.newConsole || (!HasVisibleConsole() && !HasRedirectedStdOut())) &&
            IsConsoleSubsystemImage(opt.launchExe)) {
            flags |= CREATE_NEW_CONSOLE;
        }

        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = {};
        if (!CreateProcessW(opt.launchExe.c_str(), cmdBuf.data(), nullptr, nullptr, TRUE, flags,
                envPtr, nullptr, &si, &pi)) {
            Out(L"CreateProcessW(%s) failed err=%lu", opt.launchExe.c_str(), GetLastError());
            return 1;
        }
        Out(L"launched suspended pid=%lu: %s", pi.dwProcessId, cmd.c_str());

        DWORD hooks = 0;
        const bool ok = InjectAndStart(pi.hProcess, pi.dwProcessId, opt.dllPath, &hooks);
        if (!ok) {
            Out(L"injection failed; terminating child");
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return 1;
        }

        ResumeThread(pi.hThread);
        if (opt.noWait) {
            Out(L"resumed (no-wait), child pid=%lu", pi.dwProcessId);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return 0;
        }

        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD exitCode = 0;
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Out(L"child exited with code %lu", exitCode);
        return static_cast<int>(exitCode);
    }

    // ---- --pid / --name ----
    DWORD pid = opt.pid;
    if (!opt.name.empty()) {
        pid = FindPidByName(opt.name);
        if (pid == 0) {
            Out(L"process not found: %s", opt.name.c_str());
            return 1;
        }
    }
    if (pid == 0) {
        Usage();
        return 2;
    }
    if (pid == GetCurrentProcessId()) {
        Out(L"refusing to inject into self");
        return 1;
    }

    HANDLE hProcess = OpenProcess(kInjectAccess, FALSE, pid);
    if (!hProcess) {
        Out(L"OpenProcess(pid=%lu) failed err=%lu", pid, GetLastError());
        return 1;
    }

    int rc = 0;
    if (opt.status) {
        const ULONG_PTR base = GetRemoteModuleBase(pid, L"antivm-hook.dll", hProcess);
        if (base) {
            Out(L"pid=%lu: antivm-hook.dll loaded at 0x%llx", pid, static_cast<unsigned long long>(base));
        } else {
            Out(L"pid=%lu: antivm-hook.dll not loaded", pid);
            rc = 1;
        }
    } else if (opt.uninstall) {
        const ULONG_PTR base = GetRemoteModuleBase(pid, L"antivm-hook.dll", hProcess);
        if (base == 0) {
            Out(L"pid=%lu: antivm-hook.dll not loaded, nothing to uninstall", pid);
            rc = 1;
        } else {
            DWORD result = 0;
            if (CallRemoteExport(hProcess, pid, base, opt.dllPath, "AntivmUninstall", &result)) {
                Out(L"AntivmUninstall returned: %lu (pid=%lu)", result, pid);
            } else {
                rc = 1;
            }
        }
    } else {
        DWORD hooks = 0;
        rc = InjectAndStart(hProcess, pid, opt.dllPath, &hooks) ? 0 : 1;
    }

    CloseHandle(hProcess);
    return rc;
}
