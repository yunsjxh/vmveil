//
// antivm_gui.cpp —— 可交互的注入启动器（antivm-gui.exe）。
//
// 用法：
//   1) 双击打开：把目标 .exe 拖进窗口（或直接拖到本程序图标上）→ 自动
//      「挂起启动 → 注入 hook → 恢复运行」，窗口里实时显示过程并写日志。
//   2) 拖入 .ini 可切换配置（默认用同目录的 antivm.ini）。
//   3) 命令行：antivm-gui.exe [<target.exe>] [--config <ini>] [目标参数...]
//      带 target 时窗口打开后自动注入（把 exe 拖到本程序图标上就是这个用法）。
//
// 它自己不做注入，只做前端：调用同目录的 antivm-inject.exe
//   antivm-inject.exe --no-wait --new-console [--config <ini>] --launch <target> [args...]
// 用管道实时捕获它的输出显示在窗口里，并记录到日志文件：
//   <exe 目录>\logs\antivm-gui-YYYYMMDD.log   GUI 事件 + 注入器输出 + hook 日志新增行
//   <exe 目录>\antivm-hook.log                DLL 自己写的 hook 日志（注入后自动带出新增部分）
//
// 单文件静态版：antivm-inject.exe / antivm-hook.dll / antivm.ini 都作为 RCDATA
// 资源嵌在 exe 里（见 tools/antivm_gui.rc）。运行时会先看 exe 同目录：
//   · 同目录有 antivm-inject.exe + antivm-hook.dll → 直接用同目录的（方便单独升级）
//   · 没有 → 把内嵌资源解包到 %LOCALAPPDATA%\antivm-gui（写不进去退到 %TEMP%\antivm-gui-<pid>）
// CRT 用 /MT 静态链接，exe 只依赖系统 DLL（kernel32/user32/...），单独拷走即可运行。
//

#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// 常量 / 全局
// ---------------------------------------------------------------------------

constexpr UINT WM_APP_INJ_LINE = WM_APP + 1;   // lParam = std::wstring*（注入器输出的一行）
constexpr UINT WM_APP_INJ_DONE = WM_APP + 2;   // wParam = 注入器退出码
constexpr UINT WM_APP_AUTOSTART = WM_APP + 3;  // 窗口起来后自动注入（命令行带了目标）
constexpr UINT WM_APP_TARGET_EXIT = WM_APP + 4; // wParam = 目标 pid，lParam = 退出码

constexpr UINT_PTR TIMER_HOOKLOG = 1;

enum : int {
    IDC_CFG_LABEL = 100,
    IDC_CFG_COMBO,
    IDC_CFG_BROWSE,
    IDC_ARGS_LABEL,
    IDC_ARGS_EDIT,
    IDC_BTN_START,
    IDC_BTN_PICK,
    IDC_BTN_OPENLOG,
    IDC_BTN_HOOKLOG,
    IDC_BTN_CLEAR,
    IDC_STATUS,
    IDC_LOG,
};

// 内嵌资源 ID（和 tools/antivm_gui.rc 里的编号一致）
constexpr int IDR_ANTIVM_DLL = 200;
constexpr int IDR_ANTIVM_INJ = 201;
constexpr int IDR_ANTIVM_INI = 202;

const COLORREF kBgColor = RGB(247, 248, 250);
const COLORREF kTextColor = RGB(36, 41, 50);
const COLORREF kMutedColor = RGB(96, 104, 118);
const COLORREF kOkColor = RGB(22, 140, 70);
const COLORREF kErrColor = RGB(196, 48, 48);

HINSTANCE g_hInst = nullptr;
HWND g_hwnd = nullptr;

HWND g_hCfgLabel = nullptr;
HWND g_hCfgCombo = nullptr;
HWND g_hCfgBrowse = nullptr;
HWND g_hArgsLabel = nullptr;
HWND g_hArgsEdit = nullptr;
HWND g_hBtnStart = nullptr;
HWND g_hBtnPick = nullptr;
HWND g_hBtnOpenLog = nullptr;
HWND g_hBtnHookLog = nullptr;
HWND g_hBtnClear = nullptr;
HWND g_hStatus = nullptr;
HWND g_hLog = nullptr;

HFONT g_fontUi = nullptr;
HFONT g_fontBold = nullptr;
HFONT g_fontLog = nullptr;
HFONT g_fontTitle = nullptr;
HFONT g_fontSub = nullptr;
HBRUSH g_brushBg = nullptr;
HBRUSH g_brushWhite = nullptr;

int g_dpi = 96;
RECT g_rcDrop = {};

std::wstring g_exeDir;
std::wstring g_target;
std::wstring g_cfgPath;
std::wstring g_logFilePath;
bool g_logWritable = false;

// 注入器 / DLL / 默认配置：同目录有就用同目录的，没有就用 exe 里内嵌的（解包到工具目录）
std::wstring g_toolDir;
std::wstring g_injectorPath;
std::wstring g_dllPath;
bool g_usingEmbedded = false;
std::wstring g_hookLogPath;
ULONGLONG g_hookLogOffset = 0;
int g_hookLogPolls = 0;

bool g_busy = false;
long g_parsedHooks = -1;
DWORD g_parsedPid = 0;
volatile LONG g_watchPid = 0; // 正在监控退出的目标 pid（0 = 没在监控）

int g_statusKind = 0;
COLORREF g_statusColor = kMutedColor;

// 命令行
std::wstring g_cliConfig;
std::wstring g_cliTarget;
std::vector<std::wstring> g_cliArgs;
std::wstring g_cliSelfDrop; // [自检] 进程内构造 HDROP 给自己发 WM_DROPFILES，验证拖放路径
bool g_cliHelp = false;

// 前向声明
void StartInjection();
void SelectConfig(const std::wstring& path, bool announce);
void SetTarget(const std::wstring& path, bool autoStart);
void LogGui(const std::wstring& msg);
void LogRaw(const std::wstring& display);
void SetStatus(const std::wstring& text, int kind);

// ---------------------------------------------------------------------------
// 基础小工具
// ---------------------------------------------------------------------------

int S(int v)
{
    return MulDiv(v, g_dpi, 96);
}

std::wstring LowerStr(const std::wstring& s)
{
    std::wstring r = s;
    for (auto& c : r) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c + 32);
        }
    }
    return r;
}

bool FileExistsW(const std::wstring& p)
{
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring FullPathW(const std::wstring& p)
{
    wchar_t buf[MAX_PATH * 4] = {};
    const DWORD n = GetFullPathNameW(p.c_str(), _countof(buf), buf, nullptr);
    return (n == 0 || n >= _countof(buf)) ? p : std::wstring(buf, n);
}

std::wstring BaseNameOf(const std::wstring& p)
{
    const size_t pos = p.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? p : p.substr(pos + 1);
}

std::wstring ExtOf(const std::wstring& p)
{
    const std::wstring base = BaseNameOf(p);
    const size_t pos = base.find_last_of(L'.');
    return (pos == std::wstring::npos) ? std::wstring() : base.substr(pos);
}

bool IsAbsPath(const std::wstring& p)
{
    if (p.size() >= 3 && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/')) {
        return true;
    }
    if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') {
        return true;
    }
    return false;
}

bool StartsWithI(const std::wstring& s, const std::wstring& prefix)
{
    return s.size() >= prefix.size() && _wcsnicmp(s.c_str(), prefix.c_str(), prefix.size()) == 0;
}

ULONGLONG FileSizeOf(const std::wstring& p)
{
    WIN32_FILE_ATTRIBUTE_DATA d = {};
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) {
        return 0;
    }
    return (static_cast<ULONGLONG>(d.nFileSizeHigh) << 32) | d.nFileSizeLow;
}

std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) {
        return std::wstring();
    }
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) {
        return std::wstring();
    }
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

std::string WideToUtf8(const std::wstring& w)
{
    if (w.empty()) {
        return std::string();
    }
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) {
        return std::string();
    }
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}

std::wstring NowStampMs()
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[80] = {};
    _snwprintf_s(buf, _TRUNCATE, L"[%04u-%02u-%02u %02u:%02u:%02u.%03u]",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return buf;
}

std::wstring NowHms()
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[32] = {};
    _snwprintf_s(buf, _TRUNCATE, L"%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::wstring WinErrText(DWORD err)
{
    wchar_t* msg = nullptr;
    const DWORD n = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    std::wstring s;
    if (n && msg) {
        s.assign(msg, n);
        while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n' || s.back() == L' ')) {
            s.pop_back();
        }
        LocalFree(msg);
    }
    wchar_t buf[48] = {};
    _snwprintf_s(buf, _TRUNCATE, L"err=%lu", err);
    return s.empty() ? std::wstring(buf) : (std::wstring(buf) + L" " + s);
}

bool IsElevated()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        return false;
    }
    TOKEN_ELEVATION e = {};
    DWORD n = 0;
    bool r = false;
    if (GetTokenInformation(tok, TokenElevation, &e, sizeof(e), &n)) {
        r = e.TokenIsElevated != 0;
    }
    CloseHandle(tok);
    return r;
}

std::wstring QuoteArg(const std::wstring& a)
{
    if (!a.empty() && a.find_first_of(L" \t\"") == std::wstring::npos) {
        return a;
    }
    std::wstring r = L"\"";
    size_t bs = 0;
    for (wchar_t c : a) {
        if (c == L'\\') {
            bs++;
        } else if (c == L'"') {
            r.append(bs * 2 + 1, L'\\');
            r += L'"';
            bs = 0;
        } else {
            if (bs) {
                r.append(bs, L'\\');
                bs = 0;
            }
            r += c;
        }
    }
    if (bs) {
        r.append(bs * 2, L'\\');
    }
    r += L'"';
    return r;
}

std::vector<std::wstring> SplitArgs(const std::wstring& s)
{
    std::vector<std::wstring> out;
    std::wstring cur;
    bool inQuote = false;
    bool has = false;
    for (wchar_t c : s) {
        if (c == L'"') {
            inQuote = !inQuote;
            has = true;
            continue;
        }
        if (!inQuote && (c == L' ' || c == L'\t')) {
            if (has || !cur.empty()) {
                out.push_back(cur);
                cur.clear();
                has = false;
            }
            continue;
        }
        cur += c;
        has = true;
    }
    if (has || !cur.empty()) {
        out.push_back(cur);
    }
    return out;
}

// ---------------------------------------------------------------------------
// 日志：窗口里的只读文本框 + 日志文件（UTF-8）
// ---------------------------------------------------------------------------

void AppendDisplay(const std::wstring& display)
{
    if (!g_hLog) {
        return;
    }
    int len = GetWindowTextLengthW(g_hLog);
    if (len > 400000) {
        // 显示框太长会拖慢 EDIT：清掉旧内容，完整内容仍在日志文件里
        SetWindowTextW(g_hLog, L"…… 显示内容过长，已清空旧内容（完整内容见日志文件）……\r\n");
        len = GetWindowTextLengthW(g_hLog);
    }
    SendMessageW(g_hLog, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    std::wstring text = display + L"\r\n";
    SendMessageW(g_hLog, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
}

void WriteLogFileLine(const std::wstring& display)
{
    if (!g_logWritable || g_logFilePath.empty()) {
        return;
    }
    const std::wstring line = NowStampMs() + L" " + display + L"\r\n";
    const std::string utf8 = WideToUtf8(line);
    // 每行按需追加、写完即关：GUI 运行期间日志文件也能被记事本等正常打开查看
    HANDLE f = CreateFileW(g_logFilePath.c_str(), FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD written = 0;
    WriteFile(f, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
    CloseHandle(f);
}

// 整行原样记录（注入器输出 / hook 日志行）
void LogRaw(const std::wstring& display)
{
    WriteLogFileLine(display);
    AppendDisplay(display);
}

// GUI 自己的事件行，带时间前缀
void LogGui(const std::wstring& msg)
{
    LogRaw(L"[" + NowHms() + L"] [GUI] " + msg);
}

void SetStatus(const std::wstring& text, int kind)
{
    g_statusKind = kind;
    g_statusColor = (kind == 1) ? kOkColor : (kind == 2) ? kErrColor : kMutedColor;
    if (g_hStatus) {
        SetWindowTextW(g_hStatus, text.c_str());
        InvalidateRect(g_hStatus, nullptr, TRUE);
    }
}

// ---------------------------------------------------------------------------
// 内嵌资源解包（单文件静态版：注入器 / hook DLL / 默认 ini 都嵌在 exe 里）
// ---------------------------------------------------------------------------

bool ExtractResourceToFile(int resId, const std::wstring& destPath, bool keepExisting)
{
    if (keepExisting && FileExistsW(destPath)) {
        return true;
    }
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(resId), RT_RCDATA);
    if (!res) {
        return false;
    }
    const DWORD size = SizeofResource(nullptr, res);
    HGLOBAL hg = LoadResource(nullptr, res);
    const void* data = hg ? LockResource(hg) : nullptr;
    if (!data || size == 0) {
        return false;
    }

    // 目标已存在且内容一致就不重写（DLL 可能正被别的进程占用，能不动就不动）
    HANDLE rf = CreateFileW(destPath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (rf != INVALID_HANDLE_VALUE) {
        bool same = false;
        LARGE_INTEGER sz = {};
        if (GetFileSizeEx(rf, &sz) && sz.QuadPart == static_cast<LONGLONG>(size)) {
            std::vector<BYTE> buf(static_cast<size_t>(size));
            DWORD got = 0;
            if (ReadFile(rf, buf.data(), size, &got, nullptr) && got == size &&
                memcmp(buf.data(), data, size) == 0) {
                same = true;
            }
        }
        CloseHandle(rf);
        if (same) {
            return true;
        }
    }

    HANDLE wf = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (wf == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(wf, data, size, &written, nullptr);
    CloseHandle(wf);
    return ok && written == size;
}

bool ExtractToolsTo(const std::wstring& dir)
{
    CreateDirectoryW(dir.c_str(), nullptr);
    const bool okInj = ExtractResourceToFile(IDR_ANTIVM_INJ, dir + L"\\antivm-inject.exe", false);
    const bool okDll = ExtractResourceToFile(IDR_ANTIVM_DLL, dir + L"\\antivm-hook.dll", false);
    // 默认配置只在不存在时写：用户改过解包出来的 ini 不会被覆盖
    ExtractResourceToFile(IDR_ANTIVM_INI, dir + L"\\antivm.ini", true);
    return okInj && okDll;
}

std::wstring LocalAppDataDir()
{
    wchar_t buf[MAX_PATH * 2] = {};
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, _countof(buf));
    return (n > 0 && n < _countof(buf)) ? std::wstring(buf, n) : std::wstring();
}

void EnsureTools()
{
    g_toolDir = g_exeDir;
    g_usingEmbedded = false;

    const std::wstring localInj = g_exeDir + L"\\antivm-inject.exe";
    const std::wstring localDll = g_exeDir + L"\\antivm-hook.dll";
    if (!(FileExistsW(localInj) && FileExistsW(localDll))) {
        // 同目录没有注入器 / DLL：用 exe 里内嵌的那份，先试 %LOCALAPPDATA%\antivm-gui，
        // 写不进去（比如那边的 DLL 正被占用）就退到 %TEMP%\antivm-gui-<pid>
        std::vector<std::wstring> candidates;
        const std::wstring lad = LocalAppDataDir();
        if (!lad.empty()) {
            candidates.push_back(lad + L"\\antivm-gui");
        }
        wchar_t tmp[MAX_PATH * 2] = {};
        const DWORD tn = GetTempPathW(_countof(tmp), tmp);
        if (tn > 0 && tn < _countof(tmp)) {
            wchar_t sub[48] = {};
            _snwprintf_s(sub, _TRUNCATE, L"antivm-gui-%lu", GetCurrentProcessId());
            candidates.push_back(std::wstring(tmp, tn) + sub);
        }
        bool ok = false;
        for (const auto& dir : candidates) {
            if (ExtractToolsTo(dir)) {
                g_toolDir = dir;
                g_usingEmbedded = true;
                ok = true;
                break;
            }
        }
        if (!ok) {
            LogGui(L"错误：同目录没有 antivm-inject.exe / antivm-hook.dll，内嵌资源解包也失败");
        }
    }

    g_injectorPath = g_toolDir + L"\\antivm-inject.exe";
    g_dllPath = g_toolDir + L"\\antivm-hook.dll";
    g_hookLogPath = g_toolDir + L"\\antivm-hook.log";
}

void InitLogFile()
{
    const std::wstring dir = g_exeDir + L"\\logs";
    CreateDirectoryW(dir.c_str(), nullptr);
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t name[64] = {};
    _snwprintf_s(name, _TRUNCATE, L"antivm-gui-%04u%02u%02u.log", st.wYear, st.wMonth, st.wDay);
    g_logFilePath = dir + L"\\" + name;
    HANDLE f = CreateFileW(g_logFilePath.c_str(), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        g_logWritable = false;
        return;
    }
    // 新文件写个 UTF-8 BOM，方便记事本直接认编码
    LARGE_INTEGER sz = {};
    if (GetFileSizeEx(f, &sz) && sz.QuadPart == 0) {
        const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
        DWORD w = 0;
        WriteFile(f, bom, 3, &w, nullptr);
    }
    CloseHandle(f);
    g_logWritable = true;
}

// ---------------------------------------------------------------------------
// 配置 / 目标
// ---------------------------------------------------------------------------

void SelectConfig(const std::wstring& path, bool announce)
{
    g_cfgPath = path;
    if (!g_hCfgCombo) {
        return;
    }
    // 在 exe 目录下的用文件名显示，否则显示完整路径
    std::wstring shown = path;
    const std::wstring dirPrefix = g_exeDir + L"\\";
    if (StartsWithI(path, dirPrefix) && path.find(L'\\', dirPrefix.size()) == std::wstring::npos) {
        shown = path.substr(dirPrefix.size());
    }
    int idx = static_cast<int>(SendMessageW(g_hCfgCombo, CB_FINDSTRINGEXACT, static_cast<WPARAM>(-1),
        reinterpret_cast<LPARAM>(shown.c_str())));
    if (idx == CB_ERR) {
        idx = static_cast<int>(SendMessageW(g_hCfgCombo, CB_ADDSTRING, 0,
            reinterpret_cast<LPARAM>(shown.c_str())));
    }
    if (idx >= 0) {
        SendMessageW(g_hCfgCombo, CB_SETCURSEL, static_cast<WPARAM>(idx), 0);
    }
    if (announce) {
        LogGui(L"配置: " + path);
    }
}

void OnCfgSelChange()
{
    const int idx = static_cast<int>(SendMessageW(g_hCfgCombo, CB_GETCURSEL, 0, 0));
    if (idx == CB_ERR) {
        return;
    }
    wchar_t buf[1024] = {};
    SendMessageW(g_hCfgCombo, CB_GETLBTEXT, static_cast<WPARAM>(idx), reinterpret_cast<LPARAM>(buf));
    const std::wstring s = buf;
    g_cfgPath = IsAbsPath(s) ? s : (g_exeDir + L"\\" + s);
    LogGui(L"配置: " + g_cfgPath);
}

void PopulateConfigs()
{
    if (!g_hCfgCombo) {
        return;
    }
    SendMessageW(g_hCfgCombo, CB_RESETCONTENT, 0, 0);

    std::vector<std::wstring> names;
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW((g_exeDir + L"\\*.ini").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                continue;
            }
            // 别把资源管理器/系统目录里的 desktop.ini 当成配置（桌面放 exe 时必踩）
            if (_wcsicmp(fd.cFileName, L"desktop.ini") == 0) {
                continue;
            }
            if ((fd.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) ==
                (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) {
                continue;
            }
            names.push_back(fd.cFileName);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(names.begin(), names.end(), [](const std::wstring& a, const std::wstring& b) {
        const bool aDef = _wcsicmp(a.c_str(), L"antivm.ini") == 0;
        const bool bDef = _wcsicmp(b.c_str(), L"antivm.ini") == 0;
        if (aDef != bDef) {
            return aDef;
        }
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    });
    for (const auto& n : names) {
        SendMessageW(g_hCfgCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(n.c_str()));
    }

    const std::wstring def = g_exeDir + L"\\antivm.ini";
    if (FileExistsW(def)) {
        SelectConfig(def, false);
    } else if (FileExistsW(g_toolDir + L"\\antivm.ini")) {
        // 单文件模式：用内嵌解包出来的默认配置
        SelectConfig(g_toolDir + L"\\antivm.ini", false);
    } else if (!names.empty()) {
        SelectConfig(g_exeDir + L"\\" + names[0], false);
    } else {
        g_cfgPath.clear();
    }
}

void SetTarget(const std::wstring& path, bool autoStart)
{
    g_target = path;
    if (g_hwnd) {
        InvalidateRect(g_hwnd, &g_rcDrop, FALSE);
        UpdateWindow(g_hwnd);
    }
    LogGui(L"目标: " + g_target);
    if (autoStart) {
        if (g_busy) {
            LogGui(L"上一次注入还在进行中，结束后点「注入并启动」");
            return;
        }
        StartInjection();
    }
}

// ---------------------------------------------------------------------------
// 注入：起 antivm-inject.exe，用管道实时收输出
// ---------------------------------------------------------------------------

struct Job {
    HWND hwnd;
    HANDLE hRead;
    HANDLE hProc;
};

void PostJobLine(HWND hwnd, const std::wstring& line)
{
    auto* p = new std::wstring(line);
    if (!PostMessageW(hwnd, WM_APP_INJ_LINE, 0, reinterpret_cast<LPARAM>(p))) {
        delete p;
    }
}

DWORD WINAPI ReaderThread(LPVOID param)
{
    Job* job = static_cast<Job*>(param);
    char buf[4096];
    std::string pending;
    bool procExited = false;
    DWORD exitCode = 0;

    auto emitPending = [&]() {
        size_t pos = 0;
        while ((pos = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, pos);
            pending.erase(0, pos + 1);
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            PostJobLine(job->hwnd, Utf8ToWide(line));
        }
    };

    for (;;) {
        bool pipeDead = false;
        for (;;) {
            DWORD avail = 0;
            if (!PeekNamedPipe(job->hRead, nullptr, 0, nullptr, &avail, nullptr)) {
                pipeDead = true;
                break;
            }
            if (avail == 0) {
                break;
            }
            const DWORD want = (avail > sizeof(buf)) ? static_cast<DWORD>(sizeof(buf)) : avail;
            DWORD got = 0;
            if (!ReadFile(job->hRead, buf, want, &got, nullptr) || got == 0) {
                pipeDead = true;
                break;
            }
            if (!procExited) {
                pending.append(buf, got);
                emitPending();
                if (pending.size() > 65536) {
                    // 没有换行的超长输出：直接当一行
                    if (!pending.empty() && pending.back() == '\r') {
                        pending.pop_back();
                    }
                    PostJobLine(job->hwnd, Utf8ToWide(pending));
                    pending.clear();
                }
            }
            // procExited 之后继续把管道读空并丢弃（目标进程继承了管道写端，不读会把它写阻塞）
        }

        if (!procExited && WaitForSingleObject(job->hProc, 0) == WAIT_OBJECT_0) {
            procExited = true;
            GetExitCodeProcess(job->hProc, &exitCode);
            // 注入器退出前写进管道的内容读干净
            for (;;) {
                DWORD avail = 0;
                if (!PeekNamedPipe(job->hRead, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) {
                    break;
                }
                const DWORD want = (avail > sizeof(buf)) ? static_cast<DWORD>(sizeof(buf)) : avail;
                DWORD got = 0;
                if (!ReadFile(job->hRead, buf, want, &got, nullptr) || got == 0) {
                    break;
                }
                pending.append(buf, got);
            }
            emitPending();
            if (!pending.empty()) {
                if (pending.back() == '\r') {
                    pending.pop_back();
                }
                PostJobLine(job->hwnd, Utf8ToWide(pending));
                pending.clear();
            }
            CloseHandle(job->hProc);
            job->hProc = nullptr;
            PostMessageW(job->hwnd, WM_APP_INJ_DONE, static_cast<WPARAM>(exitCode), 0);
        }

        if (pipeDead) {
            if (!procExited) {
                // 管道断了但进程还没退出（异常情况）：等一小会儿拿退出码
                WaitForSingleObject(job->hProc, 5000);
                GetExitCodeProcess(job->hProc, &exitCode);
                emitPending();
                if (!pending.empty()) {
                    if (pending.back() == '\r') {
                        pending.pop_back();
                    }
                    PostJobLine(job->hwnd, Utf8ToWide(pending));
                    pending.clear();
                }
                CloseHandle(job->hProc);
                job->hProc = nullptr;
                PostMessageW(job->hwnd, WM_APP_INJ_DONE, static_cast<WPARAM>(exitCode), 0);
            }
            break;
        }
        Sleep(procExited ? 150 : 15);
    }

    if (job->hRead) {
        CloseHandle(job->hRead);
    }
    if (job->hProc) {
        CloseHandle(job->hProc);
    }
    delete job;
    return 0;
}

void AppendHookLogDelta()
{
    if (g_hookLogPath.empty()) {
        return;
    }
    HANDLE f = CreateFileW(g_hookLogPath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        return;
    }
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= static_cast<LONGLONG>(g_hookLogOffset)) {
        CloseHandle(f);
        return;
    }
    LONGLONG delta = sz.QuadPart - static_cast<LONGLONG>(g_hookLogOffset);
    if (delta > 512 * 1024) {
        g_hookLogOffset = static_cast<ULONGLONG>(sz.QuadPart) - 128 * 1024;
        delta = 128 * 1024;
    }
    LARGE_INTEGER pos = {};
    pos.QuadPart = static_cast<LONGLONG>(g_hookLogOffset);
    if (!SetFilePointerEx(f, pos, nullptr, FILE_BEGIN)) {
        CloseHandle(f);
        return;
    }
    std::string data(static_cast<size_t>(delta), '\0');
    DWORD got = 0;
    if (!ReadFile(f, &data[0], static_cast<DWORD>(data.size()), &got, nullptr)) {
        got = 0;
    }
    CloseHandle(f);
    if (got == 0) {
        return;
    }
    data.resize(got);

    // 只处理完整的行（写到一半的行留到下次）
    const size_t lastNl = data.find_last_of('\n');
    if (lastNl == std::string::npos) {
        return;
    }
    const std::string complete = data.substr(0, lastNl + 1);
    g_hookLogOffset += complete.size();

    size_t start = 0;
    for (;;) {
        const size_t nl = complete.find('\n', start);
        if (nl == std::string::npos) {
            break;
        }
        std::string line = complete.substr(start, nl - start);
        start = nl + 1;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }
        LogRaw(L"[hook] " + Utf8ToWide(line));
    }
}

void HandleInjectorLine(const std::wstring& line)
{
    // 从注入器输出里解析关键信息：hook 数 / 子进程 pid
    const std::wstring kHooks = L"AntivmStart returned:";
    size_t pos = line.find(kHooks);
    if (pos != std::wstring::npos) {
        unsigned long n = 0;
        if (swscanf_s(line.c_str() + pos + kHooks.size(), L" %lu", &n) == 1) {
            g_parsedHooks = static_cast<long>(n);
        }
    }
    const std::wstring kResumed = L"resumed (no-wait), child pid=";
    pos = line.find(kResumed);
    if (pos != std::wstring::npos) {
        unsigned long n = 0;
        if (swscanf_s(line.c_str() + pos + kResumed.size(), L"%lu", &n) == 1) {
            g_parsedPid = static_cast<DWORD>(n);
        }
    }
    const std::wstring kLaunched = L"launched suspended pid=";
    pos = line.find(kLaunched);
    if (pos != std::wstring::npos) {
        unsigned long n = 0;
        if (swscanf_s(line.c_str() + pos + kLaunched.size(), L"%lu", &n) == 1 && g_parsedPid == 0) {
            g_parsedPid = static_cast<DWORD>(n);
        }
    }
    LogRaw(line);
}

const wchar_t* ExitCodeText(DWORD code)
{
    switch (code) {
    case 0: return L"正常结束";
    case 0xC0000005u: return L"访问违规 ACCESS_VIOLATION";
    case 0xC0000409u: return L"快速失败 STACK_BUFFER_OVERRUN";
    case 0xC00000FDu: return L"栈溢出 STACK_OVERFLOW";
    case 0xC000001Du: return L"非法指令 ILLEGAL_INSTRUCTION";
    case 0xC0000094u: return L"整数除零";
    case 0xC0000374u: return L"堆损坏 HEAP_CORRUPTION";
    case 0xC000013Au: return L"被 Ctrl+C 结束";
    case 0xC0000135u: return L"缺少 DLL";
    default: return L"异常退出";
    }
}

// 监控注入后的目标进程：退出时把退出码写进 GUI 日志（区分「正常结束」还是崩溃）。
// 200ms 轮询而不是无限等：换目标 / 关窗口时 g_watchPid 变了线程自己退出。
DWORD WINAPI TargetWatchThread(LPVOID param)
{
    const DWORD pid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(param));
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        return 0;
    }
    for (;;) {
        if (InterlockedCompareExchange(&g_watchPid, 0, 0) != static_cast<LONG>(pid)) {
            CloseHandle(h);
            return 0;
        }
        if (WaitForSingleObject(h, 200) == WAIT_OBJECT_0) {
            DWORD code = 0;
            GetExitCodeProcess(h, &code);
            CloseHandle(h);
            if (InterlockedCompareExchange(&g_watchPid, 0, 0) == static_cast<LONG>(pid)) {
                PostMessageW(g_hwnd, WM_APP_TARGET_EXIT, static_cast<WPARAM>(pid), static_cast<LPARAM>(code));
            }
            return 0;
        }
    }
}

void OnInjectDone(DWORD exitCode)
{
    g_busy = false;
    if (g_hBtnStart) {
        EnableWindow(g_hBtnStart, TRUE);
    }
    LogGui(L"注入器退出码: " + std::to_wstring(exitCode));
    wchar_t buf[320] = {};
    if (exitCode == 0 && g_parsedHooks >= 0) {
        if (g_parsedPid != 0) {
            _snwprintf_s(buf, _TRUNCATE, L"注入成功：pid=%lu，hook 数 %ld", g_parsedPid, g_parsedHooks);
        } else {
            _snwprintf_s(buf, _TRUNCATE, L"注入成功：hook 数 %ld", g_parsedHooks);
        }
        LogGui(buf);
        SetStatus(buf, 1);
        if (g_parsedPid != 0) {
            // 开始盯目标进程退出（崩溃还是正常结束，日志里能直接看到退出码）
            InterlockedExchange(&g_watchPid, static_cast<LONG>(g_parsedPid));
            HANDLE th = CreateThread(nullptr, 0, TargetWatchThread,
                reinterpret_cast<LPVOID>(static_cast<ULONG_PTR>(g_parsedPid)), 0, nullptr);
            if (th) {
                CloseHandle(th);
            }
        }
    } else {
        _snwprintf_s(buf, _TRUNCATE, L"注入失败（退出码 %lu），看上面的输出", exitCode);
        LogGui(buf);
        SetStatus(buf, 2);
    }
    // 两次定时去读 hook 日志新增内容（第 2 次抓延迟补丁 worker 的异步日志）
    g_hookLogPolls = 0;
    SetTimer(g_hwnd, TIMER_HOOKLOG, 350, nullptr);
}

void StartInjection()
{
    if (g_busy) {
        LogGui(L"上一次注入还在进行中，请稍候");
        return;
    }
    if (g_target.empty()) {
        LogGui(L"还没有选择目标程序：把 .exe 拖进窗口，或点「选择程序…」");
        SetStatus(L"请先拖入或选择一个 .exe 程序", 2);
        return;
    }
    const std::wstring& injector = g_injectorPath;
    const std::wstring& dll = g_dllPath;
    if (!FileExistsW(injector)) {
        LogGui(L"找不到注入器: " + injector);
        SetStatus(L"缺少注入器 antivm-inject.exe（单文件模式下是内嵌解包失败）", 2);
        return;
    }
    if (!FileExistsW(dll)) {
        LogGui(L"找不到 hook DLL: " + dll);
        SetStatus(L"缺少 antivm-hook.dll（单文件模式下是内嵌解包失败）", 2);
        return;
    }
    if (!FileExistsW(g_target)) {
        LogGui(L"目标文件不存在: " + g_target);
        SetStatus(L"目标文件不存在", 2);
        return;
    }

    wchar_t argsBuf[2048] = {};
    if (g_hArgsEdit) {
        GetWindowTextW(g_hArgsEdit, argsBuf, _countof(argsBuf));
    }
    const std::vector<std::wstring> argTokens = SplitArgs(argsBuf);

    std::wstring cfg = g_cfgPath;
    if (cfg.empty() || !FileExistsW(cfg)) {
        const std::wstring def = g_exeDir + L"\\antivm.ini";
        if (FileExistsW(def)) {
            cfg = def;
        } else if (FileExistsW(g_toolDir + L"\\antivm.ini")) {
            cfg = g_toolDir + L"\\antivm.ini";
        } else {
            cfg.clear();
        }
    }

    std::wstring cmd = QuoteArg(injector) + L" --no-wait --new-console";
    if (!cfg.empty()) {
        cmd += L" --config " + QuoteArg(cfg);
    }
    cmd += L" --launch " + QuoteArg(g_target);
    for (const auto& a : argTokens) {
        cmd += L" " + QuoteArg(a);
    }

    LogGui(L"===== 开始注入 =====");
    LogGui(L"目标: " + g_target);
    LogGui(L"配置: " + (cfg.empty() ? std::wstring(L"<无，使用 DLL 内置默认值>") : cfg));
    if (!argTokens.empty()) {
        std::wstring a;
        for (const auto& t : argTokens) {
            if (!a.empty()) {
                a += L" ";
            }
            a += QuoteArg(t);
        }
        LogGui(L"参数: " + a);
    }
    LogGui(L"命令: " + cmd);

    g_hookLogOffset = FileSizeOf(g_hookLogPath);

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hRead = nullptr;
    HANDLE hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
        LogGui(L"CreatePipe 失败: " + WinErrText(GetLastError()));
        SetStatus(L"创建管道失败", 2);
        return;
    }
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.hStdInput = nullptr;

    PROCESS_INFORMATION pi = {};
    const BOOL ok = CreateProcessW(injector.c_str(), cmdBuf.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, g_exeDir.c_str(), &si, &pi);
    const DWORD createErr = ok ? 0 : GetLastError();
    CloseHandle(hWrite);
    if (!ok) {
        CloseHandle(hRead);
        LogGui(L"启动注入器失败: " + injector + L"（" + WinErrText(createErr) + L"）");
        SetStatus(L"启动注入器失败", 2);
        return;
    }
    CloseHandle(pi.hThread);

    g_busy = true;
    g_parsedHooks = -1;
    g_parsedPid = 0;
    InterlockedExchange(&g_watchPid, 0); // 停掉上一个目标的退出监控
    if (g_hBtnStart) {
        EnableWindow(g_hBtnStart, FALSE);
    }
    SetStatus(L"正在注入……（目标已挂起启动，hook 装好后自动恢复运行）", 0);

    auto* job = new Job();
    job->hwnd = g_hwnd;
    job->hRead = hRead;
    job->hProc = pi.hProcess;
    HANDLE th = CreateThread(nullptr, 0, ReaderThread, job, 0, nullptr);
    if (th) {
        CloseHandle(th);
    } else {
        CloseHandle(hRead);
        CloseHandle(pi.hProcess);
        delete job;
        g_busy = false;
        if (g_hBtnStart) {
            EnableWindow(g_hBtnStart, TRUE);
        }
        LogGui(L"CreateThread 失败: " + WinErrText(GetLastError()));
        SetStatus(L"创建读管道线程失败", 2);
    }
}

// ---------------------------------------------------------------------------
// 文件对话框 / 打开日志
// ---------------------------------------------------------------------------

void BrowseTarget()
{
    wchar_t file[MAX_PATH * 4] = {};
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"可执行文件 (*.exe)\0*.exe\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = _countof(file);
    ofn.lpstrTitle = L"选择要注入并启动的程序";
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY;
    if (!GetOpenFileNameW(&ofn)) {
        return;
    }
    const std::wstring p = FullPathW(file);
    if (LowerStr(ExtOf(p)) != L".exe") {
        LogGui(L"只能选择 .exe 程序: " + p);
        SetStatus(L"只能选择 .exe 程序", 2);
        return;
    }
    if (g_busy) {
        LogGui(L"上一次注入还在进行中，结束后点「注入并启动」");
        g_target = p;
        InvalidateRect(g_hwnd, &g_rcDrop, FALSE);
        LogGui(L"目标: " + g_target);
        return;
    }
    SetTarget(p, true);
}

void BrowseConfig()
{
    wchar_t file[MAX_PATH * 4] = {};
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"配置文件 (*.ini)\0*.ini\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = _countof(file);
    ofn.lpstrTitle = L"选择配置文件（antivm.ini）";
    ofn.lpstrInitialDir = g_exeDir.c_str();
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY;
    if (GetOpenFileNameW(&ofn)) {
        SelectConfig(FullPathW(file), true);
    }
}

void OpenWithShell(const std::wstring& path)
{
    const HINSTANCE r = ShellExecuteW(g_hwnd, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(r) <= 32) {
        LogGui(L"打开失败: " + path);
    }
}

void OpenLogFile()
{
    if (g_logFilePath.empty()) {
        return;
    }
    if (FileExistsW(g_logFilePath)) {
        OpenWithShell(g_logFilePath);
    } else {
        OpenWithShell(g_exeDir + L"\\logs");
    }
}

void OpenHookLog()
{
    const std::wstring p = g_hookLogPath;
    if (FileExistsW(p)) {
        OpenWithShell(p);
    } else {
        LogGui(L"还没有 hook 日志（注入一次后才会生成）: " + p);
    }
}

// ---------------------------------------------------------------------------
// 拖放
// ---------------------------------------------------------------------------

void HandleDroppedPath(const std::wstring& rawPath)
{
    if (rawPath.empty()) {
        return;
    }
    const std::wstring path = FullPathW(rawPath);
    const std::wstring ext = LowerStr(ExtOf(path));
    if (ext == L".ini") {
        if (!FileExistsW(path)) {
            LogGui(L"配置不存在: " + path);
            return;
        }
        SelectConfig(path, true);
        SetStatus(L"配置已切换: " + BaseNameOf(path), 0);
        return;
    }
    if (ext == L".exe") {
        if (!FileExistsW(path)) {
            LogGui(L"目标不存在: " + path);
            return;
        }
        SetTarget(path, true);
        return;
    }
    LogGui(L"忽略拖入的文件（只支持 .exe 目标和 .ini 配置）: " + path);
    SetStatus(L"只支持拖入 .exe 程序（或 .ini 配置）", 2);
}

void OnDropFiles(HDROP hDrop)
{
    const UINT n = DragQueryFileW(hDrop, 0xFFFFFFFF, nullptr, 0);
    if (n > 1) {
        LogGui(L"一次拖入了多个文件，只取第一个");
    }
    if (n > 0) {
        wchar_t path[MAX_PATH * 4] = {};
        if (DragQueryFileW(hDrop, 0, path, _countof(path)) > 0) {
            HandleDroppedPath(path);
        }
    }
    DragFinish(hDrop);
}

// 自检用：在进程内构造一个真的 HDROP，给自己 PostMessage(WM_DROPFILES)，
// 走的就是资源管理器拖文件进来时走的那条路（DragQueryFileW → OnDropFiles）
void PostSelfDrop(HWND hwnd, const std::wstring& path)
{
    const size_t bytes = sizeof(DROPFILES) + (path.size() + 2) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GHND, bytes);
    if (!hMem) {
        return;
    }
    auto* df = static_cast<DROPFILES*>(GlobalLock(hMem));
    if (!df) {
        GlobalFree(hMem);
        return;
    }
    df->pFiles = sizeof(DROPFILES);
    df->fWide = TRUE;
    wchar_t* dst = reinterpret_cast<wchar_t*>(reinterpret_cast<BYTE*>(df) + sizeof(DROPFILES));
    memcpy(dst, path.c_str(), (path.size() + 1) * sizeof(wchar_t));
    dst[path.size() + 1] = L'\0';
    GlobalUnlock(hMem);
    PostMessageW(hwnd, WM_DROPFILES, reinterpret_cast<WPARAM>(hMem), 0);
}

// 拖到子控件上也转发给主窗口处理
LRESULT CALLBACK DropForwardProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR)
{
    if (msg == WM_DROPFILES) {
        if (g_hwnd) {
            SendMessageW(g_hwnd, WM_DROPFILES, wParam, lParam);
        }
        return 0;
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

void EnableDrop(HWND h)
{
    if (!h) {
        return;
    }
    DragAcceptFiles(h, TRUE);
    SetWindowSubclass(h, DropForwardProc, 1, 0);
}

// ---------------------------------------------------------------------------
// 界面：创建 / 布局 / 绘制
// ---------------------------------------------------------------------------

UINT QueryDpi(HWND hwnd)
{
    HMODULE u = GetModuleHandleW(L"user32.dll");
    if (u) {
        using GetDpiForWindow_t = UINT(WINAPI*)(HWND);
        auto fn = reinterpret_cast<GetDpiForWindow_t>(
            reinterpret_cast<void*>(GetProcAddress(u, "GetDpiForWindow")));
        if (fn) {
            const UINT d = fn(hwnd);
            if (d >= 96) {
                return d;
            }
        }
    }
    HDC dc = GetDC(nullptr);
    const int d = dc ? GetDeviceCaps(dc, LOGPIXELSX) : 96;
    if (dc) {
        ReleaseDC(nullptr, dc);
    }
    return (d >= 96) ? static_cast<UINT>(d) : 96;
}

void CreateFonts()
{
    g_fontUi = CreateFontW(-MulDiv(9, g_dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");
    g_fontBold = CreateFontW(-MulDiv(9, g_dpi, 72), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");
    g_fontLog = CreateFontW(-MulDiv(9, g_dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
        FIXED_PITCH | FF_MODERN, L"Consolas");
    g_fontTitle = CreateFontW(-MulDiv(13, g_dpi, 72), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");
    g_fontSub = CreateFontW(-MulDiv(9, g_dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");
}

HWND MakeChild(DWORD exStyle, const wchar_t* cls, const wchar_t* text, DWORD style, int id)
{
    return CreateWindowExW(exStyle, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0,
        g_hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_hInst, nullptr);
}

void ApplyFont(HWND h, HFONT f)
{
    if (h) {
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
    }
}

void CreateControls()
{
    g_hCfgLabel = MakeChild(0, L"STATIC", L"配置:",
        SS_LEFTNOWORDWRAP | SS_CENTERIMAGE | SS_NOPREFIX, IDC_CFG_LABEL);
    g_hCfgCombo = MakeChild(0, L"COMBOBOX", L"",
        CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, IDC_CFG_COMBO);
    g_hCfgBrowse = MakeChild(0, L"BUTTON", L"浏览配置…",
        BS_PUSHBUTTON | WS_TABSTOP, IDC_CFG_BROWSE);
    g_hArgsLabel = MakeChild(0, L"STATIC", L"启动参数:",
        SS_LEFTNOWORDWRAP | SS_CENTERIMAGE | SS_NOPREFIX, IDC_ARGS_LABEL);
    g_hArgsEdit = MakeChild(WS_EX_CLIENTEDGE, L"EDIT", L"",
        ES_AUTOHSCROLL | ES_LEFT | WS_TABSTOP, IDC_ARGS_EDIT);
    g_hBtnStart = MakeChild(0, L"BUTTON", L"注入并启动",
        BS_DEFPUSHBUTTON | WS_TABSTOP, IDC_BTN_START);
    g_hBtnPick = MakeChild(0, L"BUTTON", L"选择程序…",
        BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_PICK);
    g_hBtnOpenLog = MakeChild(0, L"BUTTON", L"打开日志",
        BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_OPENLOG);
    g_hBtnHookLog = MakeChild(0, L"BUTTON", L"hook 日志",
        BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_HOOKLOG);
    g_hBtnClear = MakeChild(0, L"BUTTON", L"清空显示",
        BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_CLEAR);
    g_hStatus = MakeChild(0, L"STATIC", L"把 .exe 拖进窗口即自动注入并启动（也可以点上面的区域选程序）",
        SS_LEFTNOWORDWRAP | SS_CENTERIMAGE | SS_NOPREFIX | SS_ENDELLIPSIS, IDC_STATUS);
    g_hLog = MakeChild(WS_EX_CLIENTEDGE, L"EDIT", L"",
        ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | ES_NOHIDESEL | WS_VSCROLL, IDC_LOG);

    ApplyFont(g_hCfgLabel, g_fontUi);
    ApplyFont(g_hCfgCombo, g_fontUi);
    ApplyFont(g_hCfgBrowse, g_fontUi);
    ApplyFont(g_hArgsLabel, g_fontUi);
    ApplyFont(g_hArgsEdit, g_fontUi);
    ApplyFont(g_hBtnStart, g_fontBold);
    ApplyFont(g_hBtnPick, g_fontUi);
    ApplyFont(g_hBtnOpenLog, g_fontUi);
    ApplyFont(g_hBtnHookLog, g_fontUi);
    ApplyFont(g_hBtnClear, g_fontUi);
    ApplyFont(g_hStatus, g_fontUi);
    ApplyFont(g_hLog, g_fontLog);

    if (g_hLog) {
        SendMessageW(g_hLog, EM_SETLIMITTEXT, 4 * 1024 * 1024, 0);
    }

    EnableDrop(g_hCfgCombo);
    EnableDrop(g_hCfgBrowse);
    EnableDrop(g_hArgsEdit);
    EnableDrop(g_hBtnStart);
    EnableDrop(g_hBtnPick);
    EnableDrop(g_hBtnOpenLog);
    EnableDrop(g_hBtnHookLog);
    EnableDrop(g_hBtnClear);
    EnableDrop(g_hStatus);
    EnableDrop(g_hLog);
}

void Layout(int cw, int ch)
{
    if (!g_hwnd) {
        return;
    }
    const int M = S(14);
    const int rowH = S(26);
    const int btnH = S(30);
    const int labelW = S(64);
    const int cfgBtnW = S(96);

    g_rcDrop.left = M;
    g_rcDrop.top = M;
    g_rcDrop.right = cw - M;
    g_rcDrop.bottom = M + S(92);

    int y = g_rcDrop.bottom + S(12);

    // 配置行
    MoveWindow(g_hCfgLabel, M, y, labelW, rowH, TRUE);
    const int comboX = M + labelW;
    const int cfgBtnX = cw - M - cfgBtnW;
    int comboW = cfgBtnX - S(8) - comboX;
    if (comboW < S(160)) {
        comboW = S(160);
    }
    MoveWindow(g_hCfgCombo, comboX, y, comboW, S(260), TRUE);
    MoveWindow(g_hCfgBrowse, cfgBtnX, y, cfgBtnW, rowH, TRUE);

    // 参数行
    y += rowH + S(8);
    MoveWindow(g_hArgsLabel, M, y, labelW, rowH, TRUE);
    MoveWindow(g_hArgsEdit, comboX, y, cw - M - comboX, rowH, TRUE);

    // 按钮行
    y += rowH + S(12);
    int bx = M;
    auto place = [&](HWND h, int w) {
        MoveWindow(h, bx, y, w, btnH, TRUE);
        bx += w + S(8);
    };
    place(g_hBtnStart, S(128));
    place(g_hBtnPick, S(108));
    place(g_hBtnOpenLog, S(96));
    place(g_hBtnHookLog, S(96));
    place(g_hBtnClear, S(96));

    // 状态行
    y += btnH + S(10);
    MoveWindow(g_hStatus, M, y, cw - 2 * M, S(22), TRUE);
    y += S(22) + S(6);

    // 日志框：占满剩下的区域
    int logH = ch - M - y;
    if (logH < S(80)) {
        logH = S(80);
    }
    MoveWindow(g_hLog, M, y, cw - 2 * M, logH, TRUE);

    InvalidateRect(g_hwnd, &g_rcDrop, FALSE);
}

void PaintDropZone(HDC hdc)
{
    if (IsRectEmpty(&g_rcDrop)) {
        return;
    }
    const bool hasTarget = !g_target.empty();
    const COLORREF fillC = hasTarget ? RGB(236, 244, 255) : RGB(255, 255, 255);
    const COLORREF lineC = hasTarget ? RGB(70, 130, 230) : RGB(196, 202, 212);

    HBRUSH br = CreateSolidBrush(fillC);
    HPEN pen = CreatePen(PS_SOLID, 1, lineC);
    HGDIOBJ oldBr = SelectObject(hdc, br);
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    RoundRect(hdc, g_rcDrop.left, g_rcDrop.top, g_rcDrop.right, g_rcDrop.bottom, S(12), S(12));
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(br);
    DeleteObject(pen);

    RECT rc = g_rcDrop;
    const int h = rc.bottom - rc.top;
    RECT rTitle = rc;
    rTitle.top = rc.top + h / 6;
    rTitle.bottom = rc.top + h / 2 + S(2);
    RECT rSub = rc;
    rSub.top = rTitle.bottom;
    rSub.bottom = rc.bottom - h / 8;

    std::wstring title;
    std::wstring sub;
    if (!hasTarget) {
        title = L"把程序拖到这里";
        sub = L"松开鼠标即自动注入并启动 · 也可点击本区域选择 .exe（拖入 .ini 可切换配置）";
    } else {
        title = BaseNameOf(g_target);
        sub = g_target + L"    ·    点击或再拖入其它程序可更换目标";
    }

    const int oldMode = SetBkMode(hdc, TRANSPARENT);
    HGDIOBJ oldFont = SelectObject(hdc, g_fontTitle);
    SetTextColor(hdc, RGB(22, 28, 38));
    DrawTextW(hdc, title.c_str(), -1, &rTitle,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(hdc, g_fontSub);
    SetTextColor(hdc, RGB(96, 104, 118));
    DrawTextW(hdc, sub.c_str(), -1, &rSub,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    {
        // right-bottom author signature
        RECT rSign = g_rcDrop;
        rSign.right -= S(10);
        rSign.bottom -= S(6);
        SetTextColor(hdc, RGB(140, 148, 160));
        DrawTextW(hdc, L"by yunsjxh  \u00b7  github.com/yunsjxh", -1, &rSign,
            DT_RIGHT | DT_BOTTOM | DT_SINGLELINE | DT_NOPREFIX);
    }
    SelectObject(hdc, oldFont);
    SetBkMode(hdc, oldMode);
}

void StartupLog()
{
    LogGui(L"===== antivm-gui 启动 =====  by yunsjxh (github.com/yunsjxh)");
    LogGui(L"程序目录: " + g_exeDir);
    LogGui(L"日志文件: " + g_logFilePath);
    LogGui(L"注入器: " + g_injectorPath);
    LogGui(L"hook DLL: " + g_dllPath);
    LogGui(L"hook 日志: " + g_hookLogPath);
    if (g_usingEmbedded) {
        LogGui(L"单文件模式：同目录没有注入器/DLL，已用 exe 内嵌资源解包到 " + g_toolDir);
    }
    LogGui(L"权限: " + std::wstring(IsElevated()
        ? L"管理员" : L"普通用户（注入高权限进程会失败，可右键「以管理员身份运行」）"));
    if (!g_logWritable) {
        LogGui(L"警告：无法写日志文件（" + g_logFilePath + L"），只在窗口里显示");
    }
    if (!FileExistsW(g_injectorPath)) {
        LogGui(L"警告：找不到注入器 " + g_injectorPath + L"，无法注入");
    }
    if (!FileExistsW(g_dllPath)) {
        LogGui(L"警告：找不到 hook DLL " + g_dllPath + L"，无法注入");
    }
    if (g_cfgPath.empty()) {
        LogGui(L"提示：没有 .ini 配置，将使用 DLL 内置默认值");
    } else {
        LogGui(L"默认配置: " + g_cfgPath);
    }
    LogGui(L"用法：把目标 .exe 拖进窗口（或拖到本程序图标上）→ 自动注入并启动；拖入 .ini 切换配置");
}

// ---------------------------------------------------------------------------
// 窗口过程
// ---------------------------------------------------------------------------

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        g_dpi = static_cast<int>(QueryDpi(hwnd));
        g_brushBg = CreateSolidBrush(kBgColor);
        g_brushWhite = CreateSolidBrush(RGB(255, 255, 255));
        CreateFonts();
        CreateControls();
        DragAcceptFiles(hwnd, TRUE);

        InitLogFile();
        EnsureTools();
        PopulateConfigs();
        StartupLog();

        RECT rc = {};
        GetClientRect(hwnd, &rc);
        Layout(rc.right - rc.left, rc.bottom - rc.top);

        if (!g_cliConfig.empty()) {
            const std::wstring c = FullPathW(g_cliConfig);
            if (FileExistsW(c)) {
                SelectConfig(c, true);
            } else {
                LogGui(L"命令行指定的配置不存在: " + c);
            }
        }
        if (!g_cliArgs.empty() && g_hArgsEdit) {
            std::wstring text;
            for (const auto& a : g_cliArgs) {
                if (!text.empty()) {
                    text += L" ";
                }
                text += QuoteArg(a);
            }
            SetWindowTextW(g_hArgsEdit, text.c_str());
        }
        if (!g_cliTarget.empty()) {
            SetTarget(g_cliTarget, false);
            PostMessageW(hwnd, WM_APP_AUTOSTART, 0, 0);
        }
        if (!g_cliSelfDrop.empty()) {
            PostSelfDrop(hwnd, g_cliSelfDrop);
        }
        return 0;
    }
    case WM_SIZE:
        Layout(LOWORD(lParam), HIWORD(lParam));
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
        mmi->ptMinTrackSize.x = S(760);
        mmi->ptMinTrackSize.y = S(560);
        return 0;
    }
    case WM_ERASEBKGND: {
        RECT rc = {};
        GetClientRect(hwnd, &rc);
        FillRect(reinterpret_cast<HDC>(wParam), &rc, g_brushBg);
        return 1;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        PaintDropZone(hdc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdc = reinterpret_cast<HDC>(wParam);
        HWND h = reinterpret_cast<HWND>(lParam);
        if (h == g_hLog) {
            SetBkColor(hdc, RGB(255, 255, 255));
            SetTextColor(hdc, RGB(30, 32, 36));
            return reinterpret_cast<LRESULT>(g_brushWhite);
        }
        SetBkColor(hdc, kBgColor);
        SetTextColor(hdc, (h == g_hStatus) ? g_statusColor : kTextColor);
        return reinterpret_cast<LRESULT>(g_brushBg);
    }
    case WM_CTLCOLOREDIT: {
        HDC hdc = reinterpret_cast<HDC>(wParam);
        SetBkColor(hdc, RGB(255, 255, 255));
        SetTextColor(hdc, RGB(20, 22, 26));
        return reinterpret_cast<LRESULT>(g_brushWhite);
    }
    case WM_SETCURSOR: {
        if (reinterpret_cast<HWND>(wParam) == hwnd && LOWORD(lParam) == HTCLIENT) {
            POINT pt = {};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (PtInRect(&g_rcDrop, pt)) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
        }
        break;
    }
    case WM_LBUTTONDOWN: {
        const POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        if (PtInRect(&g_rcDrop, pt)) {
            BrowseTarget();
            return 0;
        }
        break;
    }
    case WM_DROPFILES:
        OnDropFiles(reinterpret_cast<HDROP>(wParam));
        return 0;
    case WM_COMMAND: {
        const int id = LOWORD(wParam);
        const int code = HIWORD(wParam);
        if (id == IDC_BTN_START || id == IDOK) {
            StartInjection();
            return 0;
        }
        if (id == IDC_BTN_PICK) {
            BrowseTarget();
            return 0;
        }
        if (id == IDC_BTN_OPENLOG) {
            OpenLogFile();
            return 0;
        }
        if (id == IDC_BTN_HOOKLOG) {
            OpenHookLog();
            return 0;
        }
        if (id == IDC_BTN_CLEAR) {
            if (g_hLog) {
                SetWindowTextW(g_hLog, L"");
            }
            return 0;
        }
        if (id == IDC_CFG_BROWSE) {
            BrowseConfig();
            return 0;
        }
        if (id == IDC_CFG_COMBO && code == CBN_SELCHANGE) {
            OnCfgSelChange();
            return 0;
        }
        if (id == IDCANCEL) {
            return 0; // Esc 不关窗口（免得注入途中误触）
        }
        break;
    }
    case WM_TIMER:
        if (wParam == TIMER_HOOKLOG) {
            AppendHookLogDelta();
            if (++g_hookLogPolls >= 4) {
                KillTimer(hwnd, TIMER_HOOKLOG);
            }
            return 0;
        }
        break;
    case WM_APP_INJ_LINE: {
        auto* p = reinterpret_cast<std::wstring*>(lParam);
        if (p) {
            const std::wstring line = *p;
            delete p;
            HandleInjectorLine(line);
        }
        return 0;
    }
    case WM_APP_INJ_DONE:
        OnInjectDone(static_cast<DWORD>(wParam));
        return 0;
    case WM_APP_AUTOSTART:
        if (!g_target.empty()) {
            StartInjection();
        }
        return 0;
    case WM_APP_TARGET_EXIT: {
        const DWORD pid = static_cast<DWORD>(wParam);
        const DWORD code = static_cast<DWORD>(lParam);
        // 退出前 hook 线程可能刚写了崩溃诊断 / 收尾日志，先拉一次再报退出
        AppendHookLogDelta();
        wchar_t buf[320] = {};
        if (code == 0) {
            _snwprintf_s(buf, _TRUNCATE, L"目标进程已退出：pid=%lu，退出码 0（%ls）", pid, ExitCodeText(code));
        } else {
            _snwprintf_s(buf, _TRUNCATE, L"目标进程异常退出：pid=%lu，退出码 0x%08lX（%ls）", pid, code, ExitCodeText(code));
        }
        LogGui(buf);
        return 0;
    }
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_HOOKLOG);
        InterlockedExchange(&g_watchPid, 0);
        if (g_fontUi) DeleteObject(g_fontUi);
        if (g_fontBold) DeleteObject(g_fontBold);
        if (g_fontLog) DeleteObject(g_fontLog);
        if (g_fontTitle) DeleteObject(g_fontTitle);
        if (g_fontSub) DeleteObject(g_fontSub);
        if (g_brushBg) DeleteObject(g_brushBg);
        if (g_brushWhite) DeleteObject(g_brushWhite);
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

int APIENTRY wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR lpCmdLine, int nCmdShow)
{
    UNREFERENCED_PARAMETER(hPrev);
    UNREFERENCED_PARAMETER(lpCmdLine);
    g_hInst = hInst;

    // manifest 里已经声明了 dpiAware；这里再兜底一次（manifest 没嵌进去时也不至于糊）
    SetProcessDPIAware();

    // 程序目录
    {
        wchar_t path[MAX_PATH * 2] = {};
        const DWORD n = GetModuleFileNameW(nullptr, path, _countof(path));
        std::wstring s(path, n);
        const size_t pos = s.find_last_of(L"\\/");
        g_exeDir = (pos == std::wstring::npos) ? L"." : s.substr(0, pos);
    }

    // 命令行
    {
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (argv) {
            for (int i = 1; i < argc; ++i) {
                const std::wstring a = argv[i];
                if (a == L"--config" && i + 1 < argc) {
                    g_cliConfig = argv[++i];
                } else if (a == L"--selftest-drop" && i + 1 < argc) {
                    g_cliSelfDrop = FullPathW(argv[++i]);
                } else if (a == L"--help" || a == L"-h" || a == L"/?") {
                    g_cliHelp = true;
                } else if (g_cliTarget.empty() && FileExistsW(a)) {
                    g_cliTarget = FullPathW(a);
                } else if (!g_cliTarget.empty()) {
                    g_cliArgs.push_back(a);
                }
            }
            LocalFree(argv);
        }
    }
    if (g_cliHelp) {
        MessageBoxW(nullptr,
            L"antivm-gui —— 把程序拖进来注入并启动\n\n"
            L"用法：\n"
            L"  1) 打开窗口，把目标 .exe 拖进窗口（或拖到本程序图标上）→ 自动注入并启动\n"
            L"  2) 把 .ini 拖进窗口可切换配置（默认同目录 antivm.ini）\n"
            L"  3) antivm-gui.exe [<target.exe>] [--config <ini>] [目标参数...]\n"
            L"  （测试用）--selftest-drop <file>：进程内模拟一次拖放，验证拖放路径\n\n"
            L"单文件静态版：注入器 / hook DLL / 默认配置都内嵌在本 exe 里，单独拷走即可用\n"
            L"（同目录放了 antivm-inject.exe + antivm-hook.dll 时优先用同目录的）\n\n"
            L"日志：<程序目录>\\logs\\antivm-gui-YYYYMMDD.log；hook 日志在工具目录的 antivm-hook.log",
            L"antivm-gui 用法", MB_OK | MB_ICONINFORMATION);
        return 0;
    }

    INITCOMMONCONTROLSEX icc = {};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hIconSm = wc.hIcon;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"AntivmGuiWindow";
    wc.style = CS_HREDRAW | CS_VREDRAW;
    if (!RegisterClassExW(&wc)) {
        MessageBoxW(nullptr, L"RegisterClassExW 失败", L"antivm-gui", MB_ICONERROR);
        return 1;
    }

    const DWORD exStyle = WS_EX_CONTROLPARENT;
    const DWORD style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
    RECT rc = { 0, 0, 840, 640 };
    {
        const int dpi = static_cast<int>(QueryDpi(nullptr));
        rc.right = MulDiv(840, dpi, 96);
        rc.bottom = MulDiv(640, dpi, 96);
    }
    AdjustWindowRectEx(&rc, style, FALSE, exStyle);
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;
    const int sx = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
    const int sy = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;

    HWND hwnd = CreateWindowExW(exStyle, wc.lpszClassName, L"antivm 注入启动器 \u00b7 by yunsjxh", style,
        sx, sy, w, h, nullptr, nullptr, hInst, nullptr);
    if (!hwnd) {
        MessageBoxW(nullptr, L"创建窗口失败", L"antivm-gui", MB_ICONERROR);
        return 1;
    }
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return static_cast<int>(msg.wParam);
}
