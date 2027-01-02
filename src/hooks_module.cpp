//
// hooks_module.cpp —— 模块 / 窗口 / 进程 / 服务 / 驱动列表侧的虚拟机痕迹隐藏。
//
// 覆盖：
//   · GetModuleHandle(Ex) / LoadLibrary(Ex)：vmGuestLib.dll、VBoxHook.dll …
//   · FindWindow(Ex) / EnumWindows / EnumChildWindows：VBoxTrayToolWndClass …
//   · Process32First/Next、Module32First/Next：VBoxTray.exe、VBoxService.exe …
//   · EnumServicesStatusEx：VBoxService / VMTools / vmci … 从返回数组里剔除
//   · GetDeviceDriverBaseName：VBoxGuest.sys 等改成 ntoskrnl.exe
//
// ★ 枚举类 hook 的做法是「在 hook 里循环调用原始函数直到拿到一条非 VM 记录」，
//   调用方拿到的下标/计数不变，只是看不到被隐藏的条目。
// ★ EnumWindows 的包装回调：返回 FALSE 是「停止整个枚举」，不是「跳过这一个」——
//   所以隐藏窗口时返回 TRUE，且不调用调用方的回调。
//

#include "antivm_common.h"
#include <tlhelp32.h>
#include <psapi.h>

// UNICODE 构建下 PROCESSENTRY32 被宏映射到 W 版；这里要挂的是 A 版 API，
// 把宏撤掉才能拿到真正的 ANSI 结构体（typedef 在宏定义之前就已经声明了）。
#undef PROCESSENTRY32
#undef LPPROCESSENTRY32

namespace Antivm {
namespace {

typedef HMODULE(WINAPI* GetModuleHandleW_t)(LPCWSTR);
typedef HMODULE(WINAPI* GetModuleHandleA_t)(LPCSTR);
typedef BOOL(WINAPI* GetModuleHandleExW_t)(DWORD, LPCWSTR, HMODULE*);
typedef BOOL(WINAPI* GetModuleHandleExA_t)(DWORD, LPCSTR, HMODULE*);
typedef HMODULE(WINAPI* LoadLibraryW_t)(LPCWSTR);
typedef HMODULE(WINAPI* LoadLibraryA_t)(LPCSTR);
typedef HMODULE(WINAPI* LoadLibraryExW_t)(LPCWSTR, HANDLE, DWORD);
typedef HMODULE(WINAPI* LoadLibraryExA_t)(LPCSTR, HANDLE, DWORD);
typedef HWND(WINAPI* FindWindowW_t)(LPCWSTR, LPCWSTR);
typedef HWND(WINAPI* FindWindowA_t)(LPCSTR, LPCSTR);
typedef HWND(WINAPI* FindWindowExW_t)(HWND, HWND, LPCWSTR, LPCWSTR);
typedef HWND(WINAPI* FindWindowExA_t)(HWND, HWND, LPCSTR, LPCSTR);
typedef BOOL(WINAPI* EnumWindows_t)(WNDENUMPROC, LPARAM);
typedef BOOL(WINAPI* EnumChildWindows_t)(HWND, WNDENUMPROC, LPARAM);
typedef BOOL(WINAPI* Process32FirstW_t)(HANDLE, LPPROCESSENTRY32W);
typedef BOOL(WINAPI* Process32NextW_t)(HANDLE, LPPROCESSENTRY32W);
typedef BOOL(WINAPI* Process32First_t)(HANDLE, LPPROCESSENTRY32);
typedef BOOL(WINAPI* Process32Next_t)(HANDLE, LPPROCESSENTRY32);
typedef BOOL(WINAPI* Module32FirstW_t)(HANDLE, LPMODULEENTRY32W);
typedef BOOL(WINAPI* Module32NextW_t)(HANDLE, LPMODULEENTRY32W);
typedef DWORD(WINAPI* GetModuleFileNameW_t)(HMODULE, LPWSTR, DWORD);
typedef DWORD(WINAPI* GetModuleFileNameA_t)(HMODULE, LPSTR, DWORD);
typedef DWORD(WINAPI* GetModuleFileNameExW_t)(HANDLE, HMODULE, LPWSTR, DWORD);
typedef DWORD(WINAPI* GetModuleFileNameExA_t)(HANDLE, HMODULE, LPSTR, DWORD);
typedef DWORD(WINAPI* GetMappedFileNameW_t)(HANDLE, LPVOID, LPWSTR, DWORD);
typedef DWORD(WINAPI* GetMappedFileNameA_t)(HANDLE, LPVOID, LPSTR, DWORD);
typedef BOOL(WINAPI* EnumServicesStatusExW_t)(SC_HANDLE, SC_ENUM_TYPE, DWORD, DWORD, LPBYTE, DWORD,
    LPDWORD, LPDWORD, LPDWORD, LPCWSTR);
typedef DWORD(WINAPI* GetDeviceDriverBaseNameW_t)(LPVOID, LPWSTR, DWORD);
typedef DWORD(WINAPI* GetDeviceDriverBaseNameA_t)(LPVOID, LPSTR, DWORD);

GetModuleHandleW_t pGetModuleHandleW = nullptr;
GetModuleHandleA_t pGetModuleHandleA = nullptr;
GetModuleHandleExW_t pGetModuleHandleExW = nullptr;
GetModuleHandleExA_t pGetModuleHandleExA = nullptr;
LoadLibraryW_t pLoadLibraryW = nullptr;
LoadLibraryA_t pLoadLibraryA = nullptr;
LoadLibraryExW_t pLoadLibraryExW = nullptr;
LoadLibraryExA_t pLoadLibraryExA = nullptr;
FindWindowW_t pFindWindowW = nullptr;
FindWindowA_t pFindWindowA = nullptr;
FindWindowExW_t pFindWindowExW = nullptr;
FindWindowExA_t pFindWindowExA = nullptr;
EnumWindows_t pEnumWindows = nullptr;
EnumChildWindows_t pEnumChildWindows = nullptr;
Process32FirstW_t pProcess32FirstW = nullptr;
Process32NextW_t pProcess32NextW = nullptr;
Process32First_t pProcess32First = nullptr;
Process32Next_t pProcess32Next = nullptr;
Module32FirstW_t pModule32FirstW = nullptr;
Module32NextW_t pModule32NextW = nullptr;
GetModuleFileNameW_t pGetModuleFileNameW = nullptr;
GetModuleFileNameA_t pGetModuleFileNameA = nullptr;
GetModuleFileNameExW_t pGetModuleFileNameExW = nullptr;
GetModuleFileNameExA_t pGetModuleFileNameExA = nullptr;
GetMappedFileNameW_t pGetMappedFileNameW = nullptr;
GetMappedFileNameA_t pGetMappedFileNameA = nullptr;
EnumServicesStatusExW_t pEnumServicesStatusExW = nullptr;
GetDeviceDriverBaseNameW_t pGetDeviceDriverBaseNameW = nullptr;
GetDeviceDriverBaseNameA_t pGetDeviceDriverBaseNameA = nullptr;

// ---------------------------------------------------------------------------
// 名称判据
// ---------------------------------------------------------------------------

std::wstring BaseNameLower(const wchar_t* name)
{
    if (!name) {
        return L"";
    }
    std::wstring lower = LowerW(name);
    const size_t pos = lower.find_last_of(L"\\/");
    if (pos != std::wstring::npos) {
        lower = lower.substr(pos + 1);
    }
    return lower;
}

bool IsVmModuleNameW(const wchar_t* name)
{
    if (!name || !*name) {
        return false;
    }
    std::wstring lower = BaseNameLower(name);
    if (lower.find(L'.') == std::wstring::npos) {
        lower += L".dll"; // GetModuleHandle(L"vmGuestLib") 会自动补 .dll
    }
    static const wchar_t* kMods[] = {
        L"vmguestlib.dll", L"vmguestlibjava.dll", L"vboxhook.dll", L"vboxhook64.dll",
        L"vboxhook32.dll", L"vmtools.dll", L"vmci.dll", L"vgauthproviders.dll",
        L"vboxservice.exe", L"vboxtray.exe", L"vmwaretray.exe", L"vmwareuser.exe",
        L"vmtoolsd.exe", L"vgauthservice.exe", L"vmacthlp.exe", L"qemu-ga.exe",
        L"qemu-ga.dll", L"prl_tools.dll", L"prl_tools_service.exe", L"prl_cc.exe",
        L"vdagent.exe", L"spice-vdagent.exe",
    };
    for (const wchar_t* m : kMods) {
        if (lower == m) {
            return true;
        }
    }
    return false;
}

bool IsVmProcessNameW(const wchar_t* name)
{
    const std::wstring lower = BaseNameLower(name);
    static const wchar_t* kProcs[] = {
        L"vboxtray.exe", L"vboxservice.exe", L"vboxclient.exe", L"vboxcontrol.exe",
        L"vmtoolsd.exe", L"vmwaretray.exe", L"vmwareuser.exe", L"vmacthlp.exe",
        L"vgauthservice.exe", L"qemu-ga.exe", L"prl_tools.exe", L"prl_cc.exe",
        L"prl_tools_service.exe", L"vdagent.exe", L"spice-vdagent.exe", L"spice-vdagentw.exe",
    };
    for (const wchar_t* p : kProcs) {
        if (lower == p) {
            return true;
        }
    }
    return false;
}

bool IsVmServiceNameLower(const std::wstring& lower)
{
    if (lower.find(L"vbox") != std::wstring::npos ||
        lower.find(L"vmware") != std::wstring::npos ||
        lower.find(L"vmtools") != std::wstring::npos ||
        lower.find(L"vgauth") != std::wstring::npos ||
        lower.find(L"qemu-ga") != std::wstring::npos ||
        lower.find(L"virtio") != std::wstring::npos) {
        return true;
    }
    static const wchar_t* kSvcPrefixes[] = {
        L"vmci", L"vmhgfs", L"vmmouse", L"vmsrvc", L"vmusb", L"vmrawdsk", L"vmmemctl",
        L"vioscsi", L"viostor", L"vioserial", L"vioser", L"netkvm", L"balloon", L"pvpanic",
        L"vdservice", L"vdagent", L"spice-vdagent", L"blnsvr",
    };
    // 前缀匹配：VMware 的服务名常带后缀（如 VMUSBArbService = vmusb + arbservice）
    for (const wchar_t* s : kSvcPrefixes) {
        const size_t n = wcslen(s);
        if (lower.compare(0, n, s) == 0) {
            return true;
        }
    }
    return false;
}

bool IsVmWindowTextLower(const std::wstring& lower)
{
    if (lower.empty()) {
        return false;
    }
    static const wchar_t* kKw[] = {
        L"vboxtray", L"vboxservice", L"vboxsdl", L"virtualbox", L"vmware", L"vmtools",
        L"vgauth", L"qemu-ga", L"prl_cc", L"prl_tools", L"spice-vdagent", L"vdagent",
        L"vboxclient", L"vboxcontrol",
    };
    for (const wchar_t* kw : kKw) {
        if (lower.find(kw) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

bool IsVmWindow(HWND hwnd)
{
    if (!hwnd) {
        return false;
    }
    wchar_t cls[256] = {};
    if (GetClassNameW(hwnd, cls, _countof(cls)) > 0 && IsVmWindowTextLower(LowerW(cls))) {
        return true;
    }
    wchar_t title[512] = {};
    if (GetWindowTextW(hwnd, title, _countof(title)) > 0 && IsVmWindowTextLower(LowerW(title))) {
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// 模块
// ---------------------------------------------------------------------------

HMODULE WINAPI GetModuleHandleW_Hook(LPCWSTR lpModuleName)
{
    if (g_cfg.moduleHide && lpModuleName && IsVmModuleNameW(lpModuleName)) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    return pGetModuleHandleW(lpModuleName);
}

HMODULE WINAPI GetModuleHandleA_Hook(LPCSTR lpModuleName)
{
    if (g_cfg.moduleHide && lpModuleName) {
        const std::wstring w = WidenAnsi(lpModuleName);
        if (IsVmModuleNameW(w.c_str())) {
            SetLastError(ERROR_MOD_NOT_FOUND);
            return nullptr;
        }
    }
    return pGetModuleHandleA(lpModuleName);
}

BOOL WINAPI GetModuleHandleExW_Hook(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE* phModule)
{
    if (g_cfg.moduleHide && lpModuleName &&
        !(dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) &&
        IsVmModuleNameW(lpModuleName)) {
        if (phModule) {
            *phModule = nullptr;
        }
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    return pGetModuleHandleExW(dwFlags, lpModuleName, phModule);
}

BOOL WINAPI GetModuleHandleExA_Hook(DWORD dwFlags, LPCSTR lpModuleName, HMODULE* phModule)
{
    if (g_cfg.moduleHide && lpModuleName && !(dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)) {
        const std::wstring w = WidenAnsi(lpModuleName);
        if (IsVmModuleNameW(w.c_str())) {
            if (phModule) {
                *phModule = nullptr;
            }
            SetLastError(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
    }
    return pGetModuleHandleExA(dwFlags, lpModuleName, phModule);
}

HMODULE WINAPI LoadLibraryW_Hook(LPCWSTR lpLibFileName)
{
    if (g_cfg.moduleHide && lpLibFileName && IsVmModuleNameW(lpLibFileName)) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    return pLoadLibraryW(lpLibFileName);
}

HMODULE WINAPI LoadLibraryA_Hook(LPCSTR lpLibFileName)
{
    if (g_cfg.moduleHide && lpLibFileName) {
        const std::wstring w = WidenAnsi(lpLibFileName);
        if (IsVmModuleNameW(w.c_str())) {
            SetLastError(ERROR_MOD_NOT_FOUND);
            return nullptr;
        }
    }
    return pLoadLibraryA(lpLibFileName);
}

HMODULE WINAPI LoadLibraryExW_Hook(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)
{
    if (g_cfg.moduleHide && lpLibFileName && IsVmModuleNameW(lpLibFileName)) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    return pLoadLibraryExW(lpLibFileName, hFile, dwFlags);
}

HMODULE WINAPI LoadLibraryExA_Hook(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)
{
    if (g_cfg.moduleHide && lpLibFileName) {
        const std::wstring w = WidenAnsi(lpLibFileName);
        if (IsVmModuleNameW(w.c_str())) {
            SetLastError(ERROR_MOD_NOT_FOUND);
            return nullptr;
        }
    }
    return pLoadLibraryExA(lpLibFileName, hFile, dwFlags);
}

// ---------------------------------------------------------------------------
// 窗口
// ---------------------------------------------------------------------------

HWND WINAPI FindWindowW_Hook(LPCWSTR lpClassName, LPCWSTR lpWindowName)
{
    if (g_cfg.windowHide) {
        if (lpClassName && IsVmWindowTextLower(LowerW(lpClassName))) {
            return nullptr;
        }
        if (lpWindowName && IsVmWindowTextLower(LowerW(lpWindowName))) {
            return nullptr;
        }
    }
    const HWND h = pFindWindowW(lpClassName, lpWindowName);
    if (h && g_cfg.windowHide && IsVmWindow(h)) {
        return nullptr;
    }
    return h;
}

HWND WINAPI FindWindowA_Hook(LPCSTR lpClassName, LPCSTR lpWindowName)
{
    if (g_cfg.windowHide) {
        if (lpClassName && IsVmWindowTextLower(LowerW(WidenAnsi(lpClassName)))) {
            return nullptr;
        }
        if (lpWindowName && IsVmWindowTextLower(LowerW(WidenAnsi(lpWindowName)))) {
            return nullptr;
        }
    }
    const HWND h = pFindWindowA(lpClassName, lpWindowName);
    if (h && g_cfg.windowHide && IsVmWindow(h)) {
        return nullptr;
    }
    return h;
}

HWND WINAPI FindWindowExW_Hook(HWND hWndParent, HWND hWndChildAfter, LPCWSTR lpszClass, LPCWSTR lpszWindow)
{
    if (g_cfg.windowHide) {
        if (lpszClass && IsVmWindowTextLower(LowerW(lpszClass))) {
            return nullptr;
        }
        if (lpszWindow && IsVmWindowTextLower(LowerW(lpszWindow))) {
            return nullptr;
        }
    }
    const HWND h = pFindWindowExW(hWndParent, hWndChildAfter, lpszClass, lpszWindow);
    if (h && g_cfg.windowHide && IsVmWindow(h)) {
        return nullptr;
    }
    return h;
}

HWND WINAPI FindWindowExA_Hook(HWND hWndParent, HWND hWndChildAfter, LPCSTR lpszClass, LPCSTR lpszWindow)
{
    if (g_cfg.windowHide) {
        if (lpszClass && IsVmWindowTextLower(LowerW(WidenAnsi(lpszClass)))) {
            return nullptr;
        }
        if (lpszWindow && IsVmWindowTextLower(LowerW(WidenAnsi(lpszWindow)))) {
            return nullptr;
        }
    }
    const HWND h = pFindWindowExA(hWndParent, hWndChildAfter, lpszClass, lpszWindow);
    if (h && g_cfg.windowHide && IsVmWindow(h)) {
        return nullptr;
    }
    return h;
}

// 枚举上下文直接放在调用者的栈上，把指针塞进 lParam 传给包装器：
// 不用 thread_local（静态 TLS 在某些线程上会 AV，见 hooks_ntdll.cpp 注释），
// 栈上各自独立，递归/并发枚举也互不干扰。
struct EnumCtx {
    WNDENUMPROC proc;
    LPARAM lParam;
};

BOOL CALLBACK EnumWindowsProc_Wrapper(HWND hwnd, LPARAM lp)
{
    const EnumCtx* c = reinterpret_cast<const EnumCtx*>(lp);
    if (!c || !c->proc) {
        return TRUE;
    }
    if (g_cfg.windowHide && IsVmWindow(hwnd)) {
        return TRUE; // ★ 返回 TRUE 才是「跳过这个」，返回 FALSE 会终止整个枚举
    }
    return c->proc(hwnd, c->lParam);
}

BOOL WINAPI EnumWindows_Hook(WNDENUMPROC lpEnumFunc, LPARAM lParam)
{
    if (!g_cfg.windowHide || !lpEnumFunc) {
        return pEnumWindows(lpEnumFunc, lParam);
    }
    EnumCtx ctx{ lpEnumFunc, lParam };
    return pEnumWindows(EnumWindowsProc_Wrapper, reinterpret_cast<LPARAM>(&ctx));
}

BOOL WINAPI EnumChildWindows_Hook(HWND hWndParent, WNDENUMPROC lpEnumFunc, LPARAM lParam)
{
    if (!g_cfg.windowHide || !lpEnumFunc) {
        return pEnumChildWindows(hWndParent, lpEnumFunc, lParam);
    }
    EnumCtx ctx{ lpEnumFunc, lParam };
    return pEnumChildWindows(hWndParent, EnumWindowsProc_Wrapper, reinterpret_cast<LPARAM>(&ctx));
}

// ---------------------------------------------------------------------------
// 进程 / 模块 / 服务
// ---------------------------------------------------------------------------

BOOL WINAPI Process32FirstW_Hook(HANDLE hSnapshot, LPPROCESSENTRY32W lppe)
{
    BOOL ok = pProcess32FirstW(hSnapshot, lppe);
    if (!g_cfg.processHide) {
        return ok;
    }
    while (ok && IsVmProcessNameW(lppe->szExeFile)) {
        ok = pProcess32NextW(hSnapshot, lppe);
    }
    return ok;
}

BOOL WINAPI Process32NextW_Hook(HANDLE hSnapshot, LPPROCESSENTRY32W lppe)
{
    BOOL ok = pProcess32NextW(hSnapshot, lppe);
    if (!g_cfg.processHide) {
        return ok;
    }
    while (ok && IsVmProcessNameW(lppe->szExeFile)) {
        ok = pProcess32NextW(hSnapshot, lppe);
    }
    return ok;
}

BOOL WINAPI Process32First_Hook(HANDLE hSnapshot, LPPROCESSENTRY32 lppe)
{
    BOOL ok = pProcess32First(hSnapshot, lppe);
    if (!g_cfg.processHide) {
        return ok;
    }
    while (ok && IsVmProcessNameW(WidenAnsi(lppe->szExeFile).c_str())) {
        ok = pProcess32Next(hSnapshot, lppe);
    }
    return ok;
}

BOOL WINAPI Process32Next_Hook(HANDLE hSnapshot, LPPROCESSENTRY32 lppe)
{
    BOOL ok = pProcess32Next(hSnapshot, lppe);
    if (!g_cfg.processHide) {
        return ok;
    }
    while (ok && IsVmProcessNameW(WidenAnsi(lppe->szExeFile).c_str())) {
        ok = pProcess32Next(hSnapshot, lppe);
    }
    return ok;
}

void RewriteSelfModuleEntry(LPMODULEENTRY32W lpme);

BOOL WINAPI Module32FirstW_Hook(HANDLE hSnapshot, LPMODULEENTRY32W lpme)
{
    BOOL ok = pModule32FirstW(hSnapshot, lpme);
    if (!ok) {
        return ok;
    }
    if (g_cfg.processHide) {
        while (ok && IsVmModuleNameW(lpme->szModule)) {
            ok = pModule32NextW(hSnapshot, lpme);
        }
    }
    if (ok) {
        RewriteSelfModuleEntry(lpme);
    }
    return ok;
}

BOOL WINAPI Module32NextW_Hook(HANDLE hSnapshot, LPMODULEENTRY32W lpme)
{
    BOOL ok = pModule32NextW(hSnapshot, lpme);
    if (!ok) {
        return ok;
    }
    if (g_cfg.processHide) {
        while (ok && IsVmModuleNameW(lpme->szModule)) {
            ok = pModule32NextW(hSnapshot, lpme);
        }
    }
    if (ok) {
        RewriteSelfModuleEntry(lpme);
    }
    return ok;
}

// ---------------------------------------------------------------------------
// 自身模块隐身（注入 DLL 在 System32 白名单里看起来像系统自带 DLL）
//   · GetModuleFileName(W/A) / GetModuleFileNameEx(W/A)：hMod == g_hSelf 返回假路径
//   · GetMappedFileName(W/A)：地址落在自身模块里返回假 NT 路径
//   · Module32FirstW/NextW：modBaseAddr == g_hSelf 的条目改写 szModule/szExePath
//   · EnumProcessModules(Ex)：从 HMODULE 数组里剔除 g_hSelf
// 真路径只写日志/内部用，对外一律 sfc_os.dll（位于 %SystemRoot%\System32）。
// ---------------------------------------------------------------------------

bool IsSelfMod(HMODULE h)
{
    return g_hSelf && h == g_hSelf;
}

bool CopySelfFakePathW(LPWSTR buf, DWORD nSize)
{
    if (!buf || nSize == 0) {
        return false;
    }
    const size_t len = wcslen(SelfFakePathW());
    if (len >= nSize) {
        // 缓冲区不够：按 Win32 语义截断并置 ERROR_INSUFFICIENT_BUFFER
        wcsncpy_s(buf, nSize, SelfFakePathW(), _TRUNCATE);
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return true;
    }
    wcscpy_s(buf, nSize, SelfFakePathW());
    return true;
}

bool CopySelfFakeNtPathW(LPWSTR buf, DWORD nSize)
{
    if (!buf || nSize == 0) {
        return false;
    }
    const wchar_t* nt = SelfFakeNtPathW();
    const size_t len = wcslen(nt);
    if (len >= nSize) {
        wcsncpy_s(buf, nSize, nt, _TRUNCATE);
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return true;
    }
    wcscpy_s(buf, nSize, nt);
    return true;
}

void RewriteSelfModuleEntry(LPMODULEENTRY32W lpme)
{
    if (!g_cfg.antiDebug || !g_hSelf || !lpme || lpme->modBaseAddr != reinterpret_cast<BYTE*>(g_hSelf)) {
        return;
    }
    wcsncpy_s(lpme->szModule, SelfFakeBaseNameW(), _TRUNCATE);
    wcsncpy_s(lpme->szExePath, SelfFakePathW(), _TRUNCATE);
}

DWORD WINAPI GetModuleFileNameW_Hook(HMODULE hModule, LPWSTR lpFilename, DWORD nSize)
{
    if (g_cfg.antiDebug && IsSelfMod(hModule)) {
        CopySelfFakePathW(lpFilename, nSize);
        return static_cast<DWORD>(wcslen(lpFilename));
    }
    return pGetModuleFileNameW(hModule, lpFilename, nSize);
}

DWORD WINAPI GetModuleFileNameA_Hook(HMODULE hModule, LPSTR lpFilename, DWORD nSize)
{
    if (g_cfg.antiDebug && IsSelfMod(hModule)) {
        if (!lpFilename || nSize == 0) {
            return 0;
        }
        char fake[MAX_PATH * 2] = {};
        const int wlen = WideCharToMultiByte(CP_ACP, 0, SelfFakePathW(), -1, fake, _countof(fake), nullptr, nullptr);
        if (wlen > 0) {
            strncpy_s(lpFilename, nSize, fake, _TRUNCATE);
            return static_cast<DWORD>(strlen(lpFilename));
        }
    }
    return pGetModuleFileNameA(hModule, lpFilename, nSize);
}

DWORD WINAPI GetModuleFileNameExW_Hook(HANDLE hProcess, HMODULE hModule, LPWSTR lpFilename, DWORD nSize)
{
    if (g_cfg.antiDebug && IsSelfMod(hModule)) {
        CopySelfFakePathW(lpFilename, nSize);
        return static_cast<DWORD>(wcslen(lpFilename));
    }
    return pGetModuleFileNameExW(hProcess, hModule, lpFilename, nSize);
}

DWORD WINAPI GetModuleFileNameExA_Hook(HANDLE hProcess, HMODULE hModule, LPSTR lpFilename, DWORD nSize)
{
    if (g_cfg.antiDebug && IsSelfMod(hModule)) {
        if (!lpFilename || nSize == 0) {
            return 0;
        }
        char fake[MAX_PATH * 2] = {};
        const int wlen = WideCharToMultiByte(CP_ACP, 0, SelfFakePathW(), -1, fake, _countof(fake), nullptr, nullptr);
        if (wlen > 0) {
            strncpy_s(lpFilename, nSize, fake, _TRUNCATE);
            return static_cast<DWORD>(strlen(lpFilename));
        }
    }
    return pGetModuleFileNameExA(hProcess, hModule, lpFilename, nSize);
}

DWORD WINAPI GetMappedFileNameW_Hook(HANDLE hProcess, LPVOID lpv, LPWSTR lpFilename, DWORD nSize)
{
    if (g_cfg.antiDebug && IsAddressInSelfModule(lpv)) {
        CopySelfFakeNtPathW(lpFilename, nSize);
        return static_cast<DWORD>(wcslen(lpFilename));
    }
    return pGetMappedFileNameW(hProcess, lpv, lpFilename, nSize);
}

DWORD WINAPI GetMappedFileNameA_Hook(HANDLE hProcess, LPVOID lpv, LPSTR lpFilename, DWORD nSize)
{
    if (g_cfg.antiDebug && IsAddressInSelfModule(lpv)) {
        if (!lpFilename || nSize == 0) {
            return 0;
        }
        char fake[MAX_PATH * 2] = {};
        const int wlen = WideCharToMultiByte(CP_ACP, 0, SelfFakeNtPathW(), -1, fake, _countof(fake), nullptr, nullptr);
        if (wlen > 0) {
            strncpy_s(lpFilename, nSize, fake, _TRUNCATE);
            return static_cast<DWORD>(strlen(lpFilename));
        }
    }
    return pGetMappedFileNameA(hProcess, lpv, lpFilename, nSize);
}

// EnumProcessModules / EnumProcessModulesEx：把 g_hSelf 从返回的 HMODULE 数组里原地剔除
typedef BOOL(WINAPI* EnumProcessModules_t)(HANDLE, HMODULE*, DWORD, LPDWORD);
typedef BOOL(WINAPI* EnumProcessModulesEx_t)(HANDLE, HMODULE*, DWORD, LPDWORD, DWORD);
EnumProcessModules_t pEnumProcessModules = nullptr;
EnumProcessModulesEx_t pEnumProcessModulesEx = nullptr;
EnumProcessModules_t pK32EnumProcessModules = nullptr;
EnumProcessModulesEx_t pK32EnumProcessModulesEx = nullptr;

void StripSelfModule(HMODULE* list, DWORD* needed)
{
    if (!g_cfg.antiDebug || !list || !needed || *needed < sizeof(HMODULE)) {
        return;
    }
    DWORD count = *needed / sizeof(HMODULE);
    DWORD out = 0;
    for (DWORD i = 0; i < count; ++i) {
        if (IsSelfMod(list[i])) {
            continue;
        }
        if (out != i) {
            list[out] = list[i];
        }
        ++out;
    }
    if (out != count) {
        *needed = out * sizeof(HMODULE);
    }
}

BOOL WINAPI EnumProcessModules_Hook(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded)
{
    const BOOL ok = pEnumProcessModules(hProcess, lphModule, cb, lpcbNeeded);
    if (ok) {
        StripSelfModule(lphModule, lpcbNeeded);
    }
    return ok;
}

BOOL WINAPI EnumProcessModulesEx_Hook(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded, DWORD dwFilterFlag)
{
    const BOOL ok = pEnumProcessModulesEx(hProcess, lphModule, cb, lpcbNeeded, dwFilterFlag);
    if (ok) {
        StripSelfModule(lphModule, lpcbNeeded);
    }
    return ok;
}

BOOL WINAPI K32EnumProcessModules_Hook(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded)
{
    const BOOL ok = pK32EnumProcessModules(hProcess, lphModule, cb, lpcbNeeded);
    if (ok) {
        StripSelfModule(lphModule, lpcbNeeded);
    }
    return ok;
}

BOOL WINAPI K32EnumProcessModulesEx_Hook(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded, DWORD dwFilterFlag)
{
    const BOOL ok = pK32EnumProcessModulesEx(hProcess, lphModule, cb, lpcbNeeded, dwFilterFlag);
    if (ok) {
        StripSelfModule(lphModule, lpcbNeeded);
    }
    return ok;
}

BOOL WINAPI EnumServicesStatusExW_Hook(SC_HANDLE hSCManager, SC_ENUM_TYPE InfoLevel, DWORD dwServiceType,
    DWORD dwServiceState, LPBYTE lpServices, DWORD cbBufSize, LPDWORD pcbBytesNeeded,
    LPDWORD lpServicesReturned, LPDWORD lpResumeHandle, LPCWSTR pszGroupName)
{
    const BOOL ok = pEnumServicesStatusExW(hSCManager, InfoLevel, dwServiceType, dwServiceState,
        lpServices, cbBufSize, pcbBytesNeeded, lpServicesReturned, lpResumeHandle, pszGroupName);
    if (!ok || !g_cfg.processHide || !lpServices || !lpServicesReturned || *lpServicesReturned == 0) {
        return ok;
    }

    if (InfoLevel == SC_ENUM_PROCESS_INFO) {
        auto* arr = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(lpServices);
        DWORD out = 0;
        for (DWORD i = 0; i < *lpServicesReturned; ++i) {
            const bool vm = arr[i].lpServiceName && IsVmServiceNameLower(LowerW(arr[i].lpServiceName));
            if (!vm) {
                if (out != i) {
                    arr[out] = arr[i];
                }
                ++out;
            }
        }
        *lpServicesReturned = out;
    }
    return ok;
}

// ---------------------------------------------------------------------------
// 驱动列表
// ---------------------------------------------------------------------------

bool IsVmDriverNameW(const wchar_t* name)
{
    const std::wstring lower = BaseNameLower(name);
    if (lower.empty()) {
        return false;
    }
    return IsVmDriverFileNameLower(lower) || IsVmKeywordW(lower);
}

DWORD WINAPI GetDeviceDriverBaseNameW_Hook(LPVOID ImageBase, LPWSTR lpBaseName, DWORD nSize)
{
    const DWORD n = pGetDeviceDriverBaseNameW(ImageBase, lpBaseName, nSize);
    if (g_cfg.driverHide && n && lpBaseName && nSize > 0 && IsVmDriverNameW(lpBaseName)) {
        if (RewriteWideString(lpBaseName, nSize, L"ntoskrnl.exe")) {
            return static_cast<DWORD>(wcslen(lpBaseName));
        }
    }
    return n;
}

DWORD WINAPI GetDeviceDriverBaseNameA_Hook(LPVOID ImageBase, LPSTR lpBaseName, DWORD nSize)
{
    const DWORD n = pGetDeviceDriverBaseNameA(ImageBase, lpBaseName, nSize);
    if (g_cfg.driverHide && n && lpBaseName && nSize > 0 && IsVmDriverNameW(WidenAnsi(lpBaseName).c_str())) {
        if (strlen("ntoskrnl.exe") < nSize) {
            strcpy_s(lpBaseName, nSize, "ntoskrnl.exe");
            return static_cast<DWORD>(strlen(lpBaseName));
        }
    }
    return n;
}

} // namespace

int InstallModuleHooks()
{
    const int before = g_hookCount;

    QueueHook("kernel32.dll", "GetModuleHandleW", reinterpret_cast<LPVOID>(GetModuleHandleW_Hook), reinterpret_cast<LPVOID*>(&pGetModuleHandleW));
    QueueHook("kernel32.dll", "GetModuleHandleA", reinterpret_cast<LPVOID>(GetModuleHandleA_Hook), reinterpret_cast<LPVOID*>(&pGetModuleHandleA));
    QueueHook("kernel32.dll", "GetModuleHandleExW", reinterpret_cast<LPVOID>(GetModuleHandleExW_Hook), reinterpret_cast<LPVOID*>(&pGetModuleHandleExW));
    QueueHook("kernel32.dll", "GetModuleHandleExA", reinterpret_cast<LPVOID>(GetModuleHandleExA_Hook), reinterpret_cast<LPVOID*>(&pGetModuleHandleExA));
    QueueHook("kernel32.dll", "LoadLibraryW", reinterpret_cast<LPVOID>(LoadLibraryW_Hook), reinterpret_cast<LPVOID*>(&pLoadLibraryW));
    QueueHook("kernel32.dll", "LoadLibraryA", reinterpret_cast<LPVOID>(LoadLibraryA_Hook), reinterpret_cast<LPVOID*>(&pLoadLibraryA));
    QueueHook("kernel32.dll", "LoadLibraryExW", reinterpret_cast<LPVOID>(LoadLibraryExW_Hook), reinterpret_cast<LPVOID*>(&pLoadLibraryExW));
    QueueHook("kernel32.dll", "LoadLibraryExA", reinterpret_cast<LPVOID>(LoadLibraryExA_Hook), reinterpret_cast<LPVOID*>(&pLoadLibraryExA));

    QueueHook("user32.dll", "FindWindowW", reinterpret_cast<LPVOID>(FindWindowW_Hook), reinterpret_cast<LPVOID*>(&pFindWindowW));
    QueueHook("user32.dll", "FindWindowA", reinterpret_cast<LPVOID>(FindWindowA_Hook), reinterpret_cast<LPVOID*>(&pFindWindowA));
    QueueHook("user32.dll", "FindWindowExW", reinterpret_cast<LPVOID>(FindWindowExW_Hook), reinterpret_cast<LPVOID*>(&pFindWindowExW));
    QueueHook("user32.dll", "FindWindowExA", reinterpret_cast<LPVOID>(FindWindowExA_Hook), reinterpret_cast<LPVOID*>(&pFindWindowExA));
    QueueHook("user32.dll", "EnumWindows", reinterpret_cast<LPVOID>(EnumWindows_Hook), reinterpret_cast<LPVOID*>(&pEnumWindows));
    QueueHook("user32.dll", "EnumChildWindows", reinterpret_cast<LPVOID>(EnumChildWindows_Hook), reinterpret_cast<LPVOID*>(&pEnumChildWindows));

    QueueHook("kernel32.dll", "Process32FirstW", reinterpret_cast<LPVOID>(Process32FirstW_Hook), reinterpret_cast<LPVOID*>(&pProcess32FirstW));
    QueueHook("kernel32.dll", "Process32NextW", reinterpret_cast<LPVOID>(Process32NextW_Hook), reinterpret_cast<LPVOID*>(&pProcess32NextW));
    QueueHook("kernel32.dll", "Process32First", reinterpret_cast<LPVOID>(Process32First_Hook), reinterpret_cast<LPVOID*>(&pProcess32First));
    QueueHook("kernel32.dll", "Process32Next", reinterpret_cast<LPVOID>(Process32Next_Hook), reinterpret_cast<LPVOID*>(&pProcess32Next));
    QueueHook("kernel32.dll", "Module32FirstW", reinterpret_cast<LPVOID>(Module32FirstW_Hook), reinterpret_cast<LPVOID*>(&pModule32FirstW));
    QueueHook("kernel32.dll", "Module32NextW", reinterpret_cast<LPVOID>(Module32NextW_Hook), reinterpret_cast<LPVOID*>(&pModule32NextW));

    // 自身模块隐身：文件名/映射名/模块快照/模块枚举全部改写成 System32\sfc_os.dll
    QueueHook("kernel32.dll", "GetModuleFileNameW", reinterpret_cast<LPVOID>(GetModuleFileNameW_Hook), reinterpret_cast<LPVOID*>(&pGetModuleFileNameW));
    QueueHook("kernel32.dll", "GetModuleFileNameA", reinterpret_cast<LPVOID>(GetModuleFileNameA_Hook), reinterpret_cast<LPVOID*>(&pGetModuleFileNameA));
    if (!QueueHook("kernel32.dll", "K32GetModuleFileNameExW", reinterpret_cast<LPVOID>(GetModuleFileNameExW_Hook), reinterpret_cast<LPVOID*>(&pGetModuleFileNameExW))) {
        QueueHook("psapi.dll", "GetModuleFileNameExW", reinterpret_cast<LPVOID>(GetModuleFileNameExW_Hook), reinterpret_cast<LPVOID*>(&pGetModuleFileNameExW));
    }
    if (!QueueHook("kernel32.dll", "K32GetModuleFileNameExA", reinterpret_cast<LPVOID>(GetModuleFileNameExA_Hook), reinterpret_cast<LPVOID*>(&pGetModuleFileNameExA))) {
        QueueHook("psapi.dll", "GetModuleFileNameExA", reinterpret_cast<LPVOID>(GetModuleFileNameExA_Hook), reinterpret_cast<LPVOID*>(&pGetModuleFileNameExA));
    }
    if (!QueueHook("kernel32.dll", "K32GetMappedFileNameW", reinterpret_cast<LPVOID>(GetMappedFileNameW_Hook), reinterpret_cast<LPVOID*>(&pGetMappedFileNameW))) {
        QueueHook("psapi.dll", "GetMappedFileNameW", reinterpret_cast<LPVOID>(GetMappedFileNameW_Hook), reinterpret_cast<LPVOID*>(&pGetMappedFileNameW));
    }
    if (!QueueHook("kernel32.dll", "K32GetMappedFileNameA", reinterpret_cast<LPVOID>(GetMappedFileNameA_Hook), reinterpret_cast<LPVOID*>(&pGetMappedFileNameA))) {
        QueueHook("psapi.dll", "GetMappedFileNameA", reinterpret_cast<LPVOID>(GetMappedFileNameA_Hook), reinterpret_cast<LPVOID*>(&pGetMappedFileNameA));
    }
    if (!QueueHook("kernel32.dll", "K32EnumProcessModules", reinterpret_cast<LPVOID>(K32EnumProcessModules_Hook), reinterpret_cast<LPVOID*>(&pK32EnumProcessModules))) {
        QueueHook("psapi.dll", "EnumProcessModules", reinterpret_cast<LPVOID>(K32EnumProcessModules_Hook), reinterpret_cast<LPVOID*>(&pK32EnumProcessModules));
    } else {
        pEnumProcessModules = pK32EnumProcessModules;
    }
    if (!QueueHook("kernel32.dll", "K32EnumProcessModulesEx", reinterpret_cast<LPVOID>(K32EnumProcessModulesEx_Hook), reinterpret_cast<LPVOID*>(&pK32EnumProcessModulesEx))) {
        QueueHook("psapi.dll", "EnumProcessModulesEx", reinterpret_cast<LPVOID>(K32EnumProcessModulesEx_Hook), reinterpret_cast<LPVOID*>(&pK32EnumProcessModulesEx));
    } else {
        pEnumProcessModulesEx = pK32EnumProcessModulesEx;
    }
    QueueHook("advapi32.dll", "EnumServicesStatusExW", reinterpret_cast<LPVOID>(EnumServicesStatusExW_Hook), reinterpret_cast<LPVOID*>(&pEnumServicesStatusExW));

    // 这两个名字在 Win10 上多半指向同一个实现（psapi 转发到 kernel32!K32...）：
    // 先挂 K32 版本，再试 psapi 的旧名字；同一个地址第二次会 MH_ERROR_ALREADY_CREATED，跳过即可。
    if (!QueueHook("kernel32.dll", "K32GetDeviceDriverBaseNameW", reinterpret_cast<LPVOID>(GetDeviceDriverBaseNameW_Hook), reinterpret_cast<LPVOID*>(&pGetDeviceDriverBaseNameW))) {
        QueueHook("psapi.dll", "GetDeviceDriverBaseNameW", reinterpret_cast<LPVOID>(GetDeviceDriverBaseNameW_Hook), reinterpret_cast<LPVOID*>(&pGetDeviceDriverBaseNameW));
    }
    if (!QueueHook("kernel32.dll", "K32GetDeviceDriverBaseNameA", reinterpret_cast<LPVOID>(GetDeviceDriverBaseNameA_Hook), reinterpret_cast<LPVOID*>(&pGetDeviceDriverBaseNameA))) {
        QueueHook("psapi.dll", "GetDeviceDriverBaseNameA", reinterpret_cast<LPVOID>(GetDeviceDriverBaseNameA_Hook), reinterpret_cast<LPVOID*>(&pGetDeviceDriverBaseNameA));
    }

    return g_hookCount - before;
}

} // namespace Antivm
