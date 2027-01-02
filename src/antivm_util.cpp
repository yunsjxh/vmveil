//
// antivm_util.cpp —— 配置解析、日志、字符串/替换表工具、MinHook 排队。
//

#include "antivm_common.h"
#include "MinHook.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cwchar>

namespace Antivm {

Config g_cfg;
HMODULE g_hSelf = nullptr;
int g_hookCount = 0;

// ============================================================================
//  日志
// ============================================================================

namespace {
HANDLE g_logFile = INVALID_HANDLE_VALUE;
CRITICAL_SECTION g_logCs;
bool g_logCsInit = false;
}

void LogInit(const std::wstring& path)
{
    if (!g_logCsInit) {
        InitializeCriticalSection(&g_logCs);
        g_logCsInit = true;
    }
    g_logFile = CreateFileW(path.c_str(), FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
}

void LogLine(const wchar_t* fmt, ...)
{
    if (g_logFile == INVALID_HANDLE_VALUE || !g_logCsInit) {
        return;
    }

    wchar_t msg[1024] = {};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _TRUNCATE, fmt, ap);
    va_end(ap);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t line[1400] = {};
    _snwprintf_s(line, _countof(line), _TRUNCATE,
        L"[%02u:%02u:%02u.%03u pid=%lu tid=%lu] %s\r\n",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        GetCurrentProcessId(), GetCurrentThreadId(), msg);

    char utf8[5600] = {};
    int n = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8, sizeof(utf8), nullptr, nullptr);
    if (n <= 1) {
        return;
    }

    EnterCriticalSection(&g_logCs);
    DWORD written = 0;
    WriteFile(g_logFile, utf8, static_cast<DWORD>(n - 1), &written, nullptr);
    LeaveCriticalSection(&g_logCs);
}

// ============================================================================
//  字符串
// ============================================================================

std::wstring LowerW(const std::wstring& s)
{
    std::wstring r = s;
    for (auto& c : r) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c + 32);
        }
    }
    return r;
}

std::string LowerA(const std::string& s)
{
    std::string r = s;
    for (auto& c : r) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c + 32);
        }
    }
    return r;
}

std::wstring WidenUtf8(const std::string& s)
{
    if (s.empty()) {
        return L"";
    }
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) {
        // 配置文件里混了非 UTF-8 的注释：退回 ACP，别把整份配置丢掉
        n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
        if (n <= 0) {
            return L"";
        }
        std::wstring w(static_cast<size_t>(n), L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), &w[0], n);
        return w;
    }
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

std::wstring WidenAnsi(const char* s)
{
    if (!s || !*s) {
        return L"";
    }
    int len = static_cast<int>(strlen(s));
    int n = MultiByteToWideChar(CP_ACP, 0, s, len, nullptr, 0);
    if (n <= 0) {
        return L"";
    }
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s, len, &w[0], n);
    return w;
}

std::string NarrowAnsi(const std::wstring& w)
{
    if (w.empty()) {
        return "";
    }
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) {
        return "";
    }
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}

bool Contains(const std::wstring& lowerHay, const wchar_t* lowerNeedle)
{
    return lowerNeedle && *lowerNeedle && lowerHay.find(lowerNeedle) != std::wstring::npos;
}

bool IsVmKeywordW(const std::wstring& lower)
{
    static const wchar_t* kKeywords[] = {
        L"vmware", L"virtualbox", L"vbox", L"qemu", L"virtio", L"innotek", L"bochs",
        L"parallels", L"hyper-v", L"red hat", L"vmtools", L"vgauth", L"vmci", L"vmhgfs",
        L"vmmouse", L"vmrawdsk", L"vmx86", L"vm3dmp", L"vmnet", L"vioscsi", L"viostor",
        L"vioserial", L"netkvm", L"pvpanic", L"vdagent", L"qxl", L"vsock", L"prl_",
        L"xenvmm", L"xenbus", L"xenvif", L"xenvbd", L"spice-vdagent", L"vboxtray",
        L"vboxservice", L"vboxguest", L"vboxsf", L"vboxmouse", L"vboxvideo", L"vboxwddm",
        L"bhyve", L"kvmkvmkvm", L"tcgtcgtcgtcg", L"microsoft hv",
    };
    for (const wchar_t* kw : kKeywords) {
        if (lower.find(kw) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

std::wstring ModuleDirW(HMODULE mod)
{
    wchar_t path[MAX_PATH * 2] = {};
    DWORD n = GetModuleFileNameW(mod, path, _countof(path));
    if (n == 0 || n >= _countof(path)) {
        return L".";
    }
    std::wstring s(path, n);
    size_t pos = s.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : s.substr(0, pos);
}

// ============================================================================
//  MAC
// ============================================================================

bool ParseMac(const std::wstring& s, BYTE out[6])
{
    if (s.size() < 12) {
        return false;
    }
    int digits = 0;
    int hi = 0;
    for (wchar_t c : s) {
        if (c == L':' || c == L'-' || c == L' ' || c == L'.') {
            continue;
        }
        int v;
        if (c >= L'0' && c <= L'9') {
            v = c - L'0';
        } else if (c >= L'a' && c <= L'f') {
            v = c - L'a' + 10;
        } else if (c >= L'A' && c <= L'F') {
            v = c - L'A' + 10;
        } else {
            return false;
        }
        if ((digits & 1) == 0) {
            hi = v;
        } else {
            if (digits / 2 >= 6) {
                return false;
            }
            out[digits / 2] = static_cast<BYTE>((hi << 4) | v);
        }
        ++digits;
    }
    return digits == 12;
}

bool IsVmMac(const BYTE* mac, size_t len)
{
    if (!mac || len < 3) {
        return false;
    }
    struct Oui { BYTE b0, b1, b2; };
    static const Oui kOuis[] = {
        { 0x00, 0x0C, 0x29 }, // VMware
        { 0x00, 0x50, 0x56 }, // VMware
        { 0x00, 0x05, 0x69 }, // VMware
        { 0x00, 0x1C, 0x14 }, // VMware
        { 0x08, 0x00, 0x27 }, // VirtualBox
        { 0x52, 0x54, 0x00 }, // QEMU / KVM
        { 0x00, 0x15, 0x5D }, // Hyper-V
        { 0x00, 0x03, 0xFF }, // Microsoft Virtual PC
        { 0x00, 0x1C, 0x42 }, // Parallels
        { 0x00, 0x16, 0x3E }, // Xen
        { 0x00, 0x0F, 0x4B }, // Virtual Iron
    };
    for (const auto& o : kOuis) {
        if (mac[0] == o.b0 && mac[1] == o.b1 && mac[2] == o.b2) {
            return true;
        }
    }
    return false;
}

std::string FormatMacDash(const BYTE mac[6])
{
    char buf[32] = {};
    _snprintf_s(buf, _TRUNCATE, "%02X-%02X-%02X-%02X-%02X-%02X",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buf);
}

// ============================================================================
//  替换表
// ============================================================================
//
//  ★ 所有替换都是「等长原地替换」：不足原文长度的部分补空格。
//    SMBIOS / ACPI 表里的字符串是按偏移索引的，改长度会把整张表弄坏。
//    所以默认替换串全部挑成「不超过原文长度」，用户配置里超长的截断并记日志。

namespace {
std::vector<Replacement> g_replacements;
}

void BuildReplacements(const Config& cfg)
{
    struct Def { const char* from; const char* to; };
    static const Def kDefs[] = {
        // 长串在前（后面统一按长度排序，这里只是可读）
        { "vmware virtual platform", "System Product Name" },   // 24 -> 19
        { "vmware virtual disk",     "ST1000DM010" },           // 19
        { "google compute engine",   "ASUSTeK COMPUTER INC" },  // 21
        { "msft virtual disk",       "ST1000DM010" },           // 17
        { "virtual machine",         "Desktop PC" },            // 15
        { "vbox harddisk",           "ST1000DM010" },           // 13
        { "qemu harddisk",           "ST1000DM010" },           // 13
        { "vmware, inc.",            "ASUSTeK" },               // 12
        { "microsoft hv",            "ASUSTeK" },               // 12
        { "xenvmmxenvmm",            "ASUSTeK" },               // 12
        { "tcgtcgtcgtcg",            "ASUSTeK" },               // 12
        { "innotek gmbh",            "ASUSTeK" },               // 12
        { "vmware, inc",             "ASUSTeK" },               // 11
        { "virtualbox",              "ASUS" },                  // 10
        { "amazon ec2",              "ASUS" },                  // 10
        { "parallels",               "ASUSTeK" },               // 9
        { "kvmkvmkvm",               "ASUSTeK" },               // 9
        { "hyper-v",                 "ASUSTeK" },               // 7
        { "seabios",                 "AMIBIOS" },               // 7
        { "innotek",                 "ASUSTeK" },               // 7
        { "red hat",                 "ASUSTeK" },               // 7
        { "virtio",                  "ASUS" },                  // 6
        { "vmware",                  "ASUS" },                  // 6
        { "vbox__",                  "ASUS" },                  // 6
        { "bochs",                   "ASUS" },                  // 5
        { "bxpc",                    "ASUS" },                  // 4（QEMU ACPI OEM Table ID）
        { "fwcf",                    "ASUS" },                  // 4（QEMU fw_cfg）
        { "waet",                    "ASUS" },                  // 4（Windows ACPI emulated devices 表）
        { "bhyve",                   "ASUS" },                  // 5
        { "qemu",                    "ASUS" },                  // 4
        { "vbox",                    "ASUS" },                  // 4
        { "xen",                     "ASU" },                   // 3（ACPI OEMID "Xen"）
    };

    g_replacements.clear();
    for (const auto& d : kDefs) {
        g_replacements.push_back({ d.from, d.to });
    }

    for (const auto& p : cfg.firmwareReplace) {
        std::string from = LowerA(NarrowAnsi(p.first));
        std::string to = NarrowAnsi(p.second);
        if (from.empty()) {
            continue;
        }
        if (to.size() > from.size()) {
            LogLine(L"[cfg] firmware_replace '%S' 的替换串比原文长，截断到 %u 字节",
                from.c_str(), static_cast<unsigned>(from.size()));
            to.resize(from.size());
        }
        g_replacements.push_back({ from, to });
    }

    // 长的先匹配：否则 "vmware" 会先把 "vmware, inc." 拆掉
    std::stable_sort(g_replacements.begin(), g_replacements.end(),
        [](const Replacement& a, const Replacement& b) {
            return a.fromLower.size() > b.fromLower.size();
        });
}

void ApplyReplacementsInBuffer(char* buf, size_t len)
{
    if (!buf || !len) {
        return;
    }
    for (const auto& r : g_replacements) {
        const size_t fl = r.fromLower.size();
        if (fl == 0 || fl > len) {
            continue;
        }
        for (size_t i = 0; i + fl <= len; ) {
            bool match = true;
            for (size_t j = 0; j < fl; ++j) {
                unsigned char c = static_cast<unsigned char>(buf[i + j]);
                char lc = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c);
                if (lc != r.fromLower[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                for (size_t j = 0; j < fl; ++j) {
                    buf[i + j] = (j < r.to.size()) ? r.to[j] : ' ';
                }
                i += fl;
            } else {
                ++i;
            }
        }
    }
}

void ScrubVmKeywordsWide(wchar_t* buf, size_t capChars)
{
    if (!buf || capChars == 0) {
        return;
    }
    const size_t len = wcsnlen(buf, capChars);
    for (const auto& r : g_replacements) {
        const size_t fl = r.fromLower.size();
        if (fl == 0 || fl > len) {
            continue;
        }
        for (size_t i = 0; i + fl <= len; ) {
            bool match = true;
            for (size_t j = 0; j < fl; ++j) {
                wchar_t c = buf[i + j];
                if (c >= L'A' && c <= L'Z') {
                    c = static_cast<wchar_t>(c + 32);
                }
                if (c != static_cast<wchar_t>(static_cast<unsigned char>(r.fromLower[j]))) {
                    match = false;
                    break;
                }
            }
            if (match) {
                for (size_t j = 0; j < fl; ++j) {
                    const wchar_t ch = (j < r.to.size())
                        ? static_cast<wchar_t>(static_cast<unsigned char>(r.to[j])) : L' ';
                    buf[i + j] = ch;
                }
                i += fl;
            } else {
                ++i;
            }
        }
    }
}

void RewriteAnsiString(char* dst, size_t cap, const char* newStr)
{
    if (!dst || cap == 0 || !newStr) {
        return;
    }
    if (strlen(newStr) < cap) {
        strcpy_s(dst, cap, newStr);
    }
}

bool RewriteWideString(wchar_t* dst, size_t capChars, const wchar_t* newStr)
{
    if (!dst || capChars == 0 || !newStr) {
        return false;
    }
    if (wcslen(newStr) < capChars) {
        wcscpy_s(dst, capChars, newStr);
        return true;
    }
    return false;
}

void RewriteWideInPlace(wchar_t* dst, const wchar_t* newStr)
{
    if (!dst || !newStr) {
        return;
    }
    const size_t cur = wcslen(dst);
    const size_t nw = wcslen(newStr);
    if (nw <= cur) {
        memcpy(dst, newStr, (nw + 1) * sizeof(wchar_t));
    } else {
        // 装不下新串就只把关键字原地抹掉（等长替换，指针不变）
        ScrubVmKeywordsWide(dst, cur + 1);
    }
}

// ============================================================================
//  MinHook 排队
// ============================================================================

bool QueueHook(const char* moduleName, const char* functionName, LPVOID detour, LPVOID* original)
{
    HMODULE mod = GetModuleHandleA(moduleName);
    if (!mod) {
        LogLine(L"[hook] module %S not loaded", moduleName);
        return false;
    }
    LPVOID target = reinterpret_cast<LPVOID>(GetProcAddress(mod, functionName));
    if (!target) {
        LogLine(L"[hook] %S!%S not found", moduleName, functionName);
        return false;
    }

    MH_STATUS st = MH_CreateHook(target, detour, original);
    if (st != MH_OK) {
        if (st == MH_ERROR_ALREADY_CREATED) {
            LogLine(L"[hook] %S!%S already hooked by someone else, skip", moduleName, functionName);
        } else {
            LogLine(L"[hook] MH_CreateHook(%S!%S) failed status=%d", moduleName, functionName, static_cast<int>(st));
        }
        return false;
    }

    st = MH_QueueEnableHook(target);
    if (st != MH_OK) {
        LogLine(L"[hook] MH_QueueEnableHook(%S!%S) failed status=%d", moduleName, functionName, static_cast<int>(st));
        return false;
    }

    ++g_hookCount;
    return true;
}

// ============================================================================
//  配置解析
// ============================================================================

namespace {

std::wstring TrimW(const std::wstring& s)
{
    size_t b = 0;
    size_t e = s.size();
    while (b < e && (s[b] == L' ' || s[b] == L'\t' || s[b] == L'\r' || s[b] == L'\n')) {
        ++b;
    }
    while (e > b && (s[e - 1] == L' ' || s[e - 1] == L'\t' || s[e - 1] == L'\r' || s[e - 1] == L'\n')) {
        --e;
    }
    return s.substr(b, e - b);
}

std::wstring StripQuotes(std::wstring s)
{
    if (s.size() >= 2 &&
        ((s.front() == L'"' && s.back() == L'"') || (s.front() == L'\'' && s.back() == L'\''))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

bool ParseBool(const std::wstring& v)
{
    const std::wstring l = LowerW(v);
    return l == L"1" || l == L"true" || l == L"yes" || l == L"on";
}

DWORD ParseU32(const std::wstring& v)
{
    return static_cast<DWORD>(wcstoul(v.c_str(), nullptr, 10));
}

void ApplyConfigKey(Config& cfg, const std::wstring& key, const std::wstring& valIn)
{
    const std::wstring val = StripQuotes(valIn);

    if (key == L"enabled") {
        if (!ParseBool(val)) {
            cfg.cpuidHide = false;
            cfg.cpuidContinuous = false;
            cfg.registryHide = false;
            cfg.registrySpoof = false;
            cfg.fileHideDevices = false;
            cfg.fileHideDrivers = false;
            cfg.firmwareSanitize = false;
            cfg.moduleHide = false;
            cfg.windowHide = false;
            cfg.processHide = false;
            cfg.networkFixOui = false;
            cfg.networkSanitizeDesc = false;
            cfg.deviceSanitizeStorage = false;
            cfg.setupapiSanitize = false;
            cfg.driverHide = false;
            cfg.ntdllHook = false;
            cfg.antiDebug = false;
        }
    }
    // ---- CPUID ----
    else if (key == L"cpuid_hide") { cfg.cpuidHide = ParseBool(val); }
    else if (key == L"cpuid_continuous") { cfg.cpuidContinuous = ParseBool(val); }
    else if (key == L"cpuid_fastpath") { cfg.cpuidFastPath = ParseBool(val); }
    else if (key == L"exception_delay_cycles") { cfg.raiseDelayCycles = ParseU32(val); }
    else if (key == L"cpuid_hyperv_root") { cfg.cpuidHypervRoot = ParseBool(val); }
    else if (key == L"cpuid_hide_force") { cfg.cpuidHideForce = ParseBool(val); }
    else if (key == L"cpuid_defer_sections") {
        // 逗号分隔的节名前缀；none / 空 = 不延迟（注入时就补）
        cfg.cpuidDeferSections.clear();
        const std::wstring l = LowerW(val);
        if (!l.empty() && l != L"none") {
            size_t pos = 0;
            for (;;) {
                const size_t comma = l.find(L',', pos);
                const std::wstring item = TrimW(l.substr(pos, comma == std::wstring::npos ? std::wstring::npos : comma - pos));
                if (!item.empty()) {
                    cfg.cpuidDeferSections.push_back(item);
                }
                if (comma == std::wstring::npos) {
                    break;
                }
                pos = comma + 1;
            }
        }
    }
    else if (key == L"selftest_fake_hypervisor") { cfg.selftestFakeHypervisor = ParseBool(val); }
    else if (key == L"cpu_brand") { cfg.cpuBrand = val; }
    // ---- 注册表 ----
    else if (key == L"registry_hide") { cfg.registryHide = ParseBool(val); }
    else if (key == L"registry_spoof") { cfg.registrySpoof = ParseBool(val); }
    else if (key == L"bios_system_manufacturer") { cfg.biosManufacturer = val; }
    else if (key == L"bios_system_product") { cfg.biosProduct = val; }
    else if (key == L"bios_bios_vendor") { cfg.biosVendor = val; }
    else if (key == L"bios_bios_version") { cfg.biosVersion = val; }
    else if (key == L"disk_enum_0") { cfg.diskEnum0 = val; }
    else if (key == L"cpu_name") { cfg.cpuName = val; }
    // ---- 文件 ----
    else if (key == L"file_hide_devices") { cfg.fileHideDevices = ParseBool(val); }
    else if (key == L"file_hide_drivers") { cfg.fileHideDrivers = ParseBool(val); }
    // ---- 固件 ----
    else if (key == L"firmware_sanitize") { cfg.firmwareSanitize = ParseBool(val); }
    else if (key == L"firmware_replace") {
        // from=>to；没有 => 就当没写
        const size_t p = val.find(L"=>");
        if (p != std::wstring::npos) {
            std::wstring from = TrimW(val.substr(0, p));
            std::wstring to = TrimW(val.substr(p + 2));
            if (!from.empty()) {
                cfg.firmwareReplace.emplace_back(from, to);
            }
        }
    }
    // ---- 模块 / 窗口 / 进程 ----
    else if (key == L"module_hide") { cfg.moduleHide = ParseBool(val); }
    else if (key == L"window_hide") { cfg.windowHide = ParseBool(val); }
    else if (key == L"process_hide") { cfg.processHide = ParseBool(val); }
    // ---- 网络 ----
    else if (key == L"mac") { cfg.forceMac = val; }
    else if (key == L"network_fix_oui") { cfg.networkFixOui = ParseBool(val); }
    else if (key == L"network_sanitize_desc") { cfg.networkSanitizeDesc = ParseBool(val); }
    // ---- 系统信息 ----
    else if (key == L"cpus") { cfg.cpus = ParseU32(val); }
    else if (key == L"total_memory_mb") { cfg.totalMemoryMb = ParseU32(val); }
    else if (key == L"screen_width") { cfg.screenWidth = ParseU32(val); }
    else if (key == L"screen_height") { cfg.screenHeight = ParseU32(val); }
    else if (key == L"disk_min_total_gb") { cfg.minDiskTotalGb = ParseU32(val); }
    else if (key == L"wmi_spoof") { cfg.wmiSpoof = ParseBool(val); }
    // ---- 设备 / 驱动 ----
    else if (key == L"device_sanitize_storage") { cfg.deviceSanitizeStorage = ParseBool(val); }
    else if (key == L"setupapi_sanitize") { cfg.setupapiSanitize = ParseBool(val); }
    else if (key == L"driver_hide") { cfg.driverHide = ParseBool(val); }
    // ---- ntdll 层 ----
    else if (key == L"ntdll_hook") { cfg.ntdllHook = ParseBool(val); }
    else if (key == L"anti_debug") { cfg.antiDebug = ParseBool(val); }
}

} // namespace

void LoadConfig(const std::wstring& path, Config& cfg)
{
    cfg = Config();

    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        return; // 没有 ini 就用内置默认值
    }

    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (1 << 20)) {
        CloseHandle(f);
        return;
    }

    std::string data(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD got = 0;
    ReadFile(f, &data[0], static_cast<DWORD>(data.size()), &got, nullptr);
    CloseHandle(f);
    data.resize(got);

    if (data.size() >= 3 &&
        static_cast<unsigned char>(data[0]) == 0xEF &&
        static_cast<unsigned char>(data[1]) == 0xBB &&
        static_cast<unsigned char>(data[2]) == 0xBF) {
        data.erase(0, 3);
    }

    size_t pos = 0;
    while (pos <= data.size()) {
        const size_t nl = data.find('\n', pos);
        std::string line = (nl == std::string::npos) ? data.substr(pos) : data.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? data.size() + 1 : nl + 1;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        const std::wstring w = TrimW(WidenUtf8(line));
        if (w.empty() || w[0] == L';' || w[0] == L'#') {
            continue;
        }
        if (w.front() == L'[' && w.back() == L']') {
            continue; // 段名只做分组用，键名全局唯一
        }
        const size_t eq = w.find(L'=');
        if (eq == std::wstring::npos) {
            continue;
        }
        const std::wstring key = LowerW(TrimW(w.substr(0, eq)));
        const std::wstring val = TrimW(w.substr(eq + 1));
        ApplyConfigKey(cfg, key, val);
    }

    cfg.forceMacValid = ParseMac(cfg.forceMac, cfg.forceMacBytes);
}

// ============================================================================
//  自身模块隐身（al-khaser 的 DLL Injection Detection：枚举模块看到
//  注入的 antivm-hook.dll 就报 Injected library）
// ============================================================================
static const wchar_t kSelfFakePath[] = L"C:\\Windows\\System32\\sfc_os.dll";
static const wchar_t kSelfFakeBase[] = L"sfc_os.dll";

const wchar_t* SelfFakePathW()
{
    return kSelfFakePath;
}

const wchar_t* SelfFakeBaseNameW()
{
    return kSelfFakeBase;
}

const wchar_t* SelfFakeNtPathW()
{
    static wchar_t buf[MAX_PATH * 2] = {};
    static bool inited = false;
    if (!inited) {
        wchar_t dev[MAX_PATH] = {};
        if (QueryDosDeviceW(L"C:", dev, _countof(dev))) {
            swprintf_s(buf, L"%s\\Windows\\System32\\sfc_os.dll", dev);
            inited = true;
        }
    }
    return inited ? buf : kSelfFakePath;
}

bool IsAddressInSelfModule(const void* addr)
{
    if (!g_hSelf || !addr) {
        return false;
    }
    const BYTE* base = reinterpret_cast<const BYTE*>(g_hSelf);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const BYTE* p = static_cast<const BYTE*>(addr);
    return p >= base && p < base + nt->OptionalHeader.SizeOfImage;
}

struct SelfUString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct SelfLdrEntry {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    SelfUString FullDllName;
    SelfUString BaseDllName;
};

struct SelfPebLdr {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
};

// 把 PEB LDR 里自己的条目路径改成 System32 下一个普通 DLL 的名字：
// 直接读 PEB 链表的检测（al-khaser LDR_Direct / LdrEnumerateLoadedModules / ToolHelp）
// 会看到这个假路径；GetModuleFileName(Ex) 也走这条链，一并变假。
void HideSelfModuleLdr()
{
#ifdef _WIN64
    if (!g_hSelf) {
        return;
    }
    const BYTE* peb = reinterpret_cast<const BYTE*>(__readgsqword(0x60));
    if (!peb) {
        return;
    }
    auto* ldr = *reinterpret_cast<SelfPebLdr**>(const_cast<BYTE*>(peb + 0x18));
    if (!ldr) {
        return;
    }
    LIST_ENTRY* head = &ldr->InMemoryOrderModuleList;
    for (LIST_ENTRY* p = head->Flink; p && p != head; p = p->Flink) {
        auto* e = CONTAINING_RECORD(p, SelfLdrEntry, InMemoryOrderLinks);
        if (e->DllBase != reinterpret_cast<PVOID>(g_hSelf)) {
            continue;
        }
        SelfUString full = {};
        full.Buffer = const_cast<PWSTR>(kSelfFakePath);
        full.Length = static_cast<USHORT>(wcslen(kSelfFakePath) * sizeof(wchar_t));
        full.MaximumLength = static_cast<USHORT>(full.Length + sizeof(wchar_t));
        e->FullDllName = full;
        SelfUString baseName = {};
        baseName.Buffer = const_cast<PWSTR>(kSelfFakeBase);
        baseName.Length = static_cast<USHORT>(wcslen(kSelfFakeBase) * sizeof(wchar_t));
        baseName.MaximumLength = static_cast<USHORT>(baseName.Length + sizeof(wchar_t));
        e->BaseDllName = baseName;
        break;
    }
#endif
}

} // namespace Antivm
