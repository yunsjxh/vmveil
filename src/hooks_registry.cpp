//
// hooks_registry.cpp —— 注册表侧的虚拟机痕迹隐藏 / 值替换。
//
// 两层：
//   ① 打开 / 枚举：路径命中虚拟机组件（VMware / VirtualBox / VBox* / QEMU /
//      VirtIO / Xen / Parallels / 虚拟机 PCI 厂商号）⇒ 打开返回
//      ERROR_FILE_NOT_FOUND，枚举直接跳过该子键。
//   ② 值读取：BIOS / Control\SystemInformation / Disk\Enum / ProcessorNameString
//      这些「必须存在、但值会暴露虚拟机」的键放行，在 RegQueryValueEx /
//      RegGetValue / RegEnumValue 返回后原地改值。
//
// ★ 值替换只在调用方给的缓冲区里改（容量按入参的 *lpcbData 算），
//   替换串比容量长就截断并保持 NUL 结尾 —— 不会越界写调用方的缓冲区。
// ★ 键路径统一用 NtQueryKey(KeyNameInformation) 取真实路径：
//   hKey 是句柄时（尤其是调用方自己打开的父键再开子键），只靠 subKey
//   拿不到完整路径，判据会漏。
//

#include "antivm_common.h"

namespace Antivm {
namespace {

typedef LONG(WINAPI* RegOpenKeyExW_t)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG(WINAPI* RegOpenKeyExA_t)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
typedef LONG(WINAPI* RegOpenKeyW_t)(HKEY, LPCWSTR, PHKEY);
typedef LONG(WINAPI* RegOpenKeyA_t)(HKEY, LPCSTR, PHKEY);
typedef LONG(WINAPI* RegQueryValueExW_t)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG(WINAPI* RegQueryValueExA_t)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG(WINAPI* RegGetValueW_t)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
typedef LONG(WINAPI* RegGetValueA_t)(HKEY, LPCSTR, LPCSTR, DWORD, LPDWORD, PVOID, LPDWORD);
typedef LONG(WINAPI* RegEnumKeyExW_t)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPWSTR, LPDWORD, PFILETIME);
typedef LONG(WINAPI* RegEnumKeyExA_t)(HKEY, DWORD, LPSTR, LPDWORD, LPDWORD, LPSTR, LPDWORD, PFILETIME);
typedef LONG(WINAPI* RegEnumValueW_t)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG(WINAPI* RegEnumValueA_t)(HKEY, DWORD, LPSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD);

typedef NTSTATUS(NTAPI* NtQueryKey_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

RegOpenKeyExW_t pRegOpenKeyExW = nullptr;
RegOpenKeyExA_t pRegOpenKeyExA = nullptr;
RegOpenKeyW_t pRegOpenKeyW = nullptr;
RegOpenKeyA_t pRegOpenKeyA = nullptr;
RegQueryValueExW_t pRegQueryValueExW = nullptr;
RegQueryValueExA_t pRegQueryValueExA = nullptr;
RegGetValueW_t pRegGetValueW = nullptr;
RegGetValueA_t pRegGetValueA = nullptr;
RegEnumKeyExW_t pRegEnumKeyExW = nullptr;
RegEnumKeyExA_t pRegEnumKeyExA = nullptr;
RegEnumValueW_t pRegEnumValueW = nullptr;
RegEnumValueA_t pRegEnumValueA = nullptr;

NtQueryKey_t pNtQueryKey = nullptr;

constexpr ULONG kKeyNameInformation = 3;

// ---------------------------------------------------------------------------
// 路径解析
// ---------------------------------------------------------------------------

const wchar_t* RootName(HKEY h)
{
    if (h == HKEY_LOCAL_MACHINE) return L"HKLM";
    if (h == HKEY_CURRENT_USER) return L"HKCU";
    if (h == HKEY_CLASSES_ROOT) return L"HKCR";
    if (h == HKEY_USERS) return L"HKU";
    if (h == HKEY_CURRENT_CONFIG) return L"HKCC";
    return nullptr;
}

// 返回 NT 形式路径：\REGISTRY\MACHINE\...（失败返回空串）
std::wstring QueryKeyPathW(HKEY hKey)
{
    if (!pNtQueryKey || !hKey) {
        return L"";
    }
    // KEY_NAME_INFORMATION { ULONG NameLength; WCHAR Name[1]; }
    BYTE buf[2048] = {};
    ULONG retLen = 0;
    NTSTATUS st = pNtQueryKey(hKey, kKeyNameInformation, buf, sizeof(buf) - sizeof(wchar_t), &retLen);
    if (st < 0) {
        return L"";
    }
    ULONG nameLen = 0;
    memcpy(&nameLen, buf, sizeof(nameLen));
    const size_t maxBytes = sizeof(buf) - sizeof(ULONG);
    if (nameLen > maxBytes) {
        nameLen = static_cast<ULONG>(maxBytes);
    }
    const wchar_t* name = reinterpret_cast<const wchar_t*>(buf + sizeof(ULONG));
    return std::wstring(name, nameLen / sizeof(wchar_t));
}

std::wstring ResolvePath(HKEY root, const wchar_t* subKey)
{
    if (const wchar_t* rn = RootName(root)) {
        std::wstring s = rn;
        if (subKey && *subKey) {
            s += L"\\";
            s += subKey;
        }
        return s;
    }
    std::wstring base = QueryKeyPathW(root);
    if (subKey && *subKey) {
        if (!base.empty()) {
            base += L"\\";
        }
        base += subKey;
    }
    return base;
}

// ---------------------------------------------------------------------------
// 判据
// ---------------------------------------------------------------------------

} // namespace

// ★ 暴露给 hooks_ntdll.cpp：ntdll 层的 NtOpenKey/NtQueryValueKey 复用同一套判据
bool IsVmKeyPathLower(const std::wstring& lower)
{
    if (lower.empty()) {
        return false;
    }
    static const wchar_t* kMarkers[] = {
        L"vmware", L"virtualbox", L"vbox", L"qemu", L"virtio", L"viostor", L"vioscsi",
        L"vioserial", L"vioser", L"netkvm", L"pvpanic", L"vmtools", L"vgauth", L"vmci",
        L"vmhgfs", L"vmmouse", L"vmsrvc", L"vmusb", L"vmmemctl", L"vmrawdsk", L"vmx86",
        L"vmx_svga", L"vm3dmp", L"vmnet", L"vsock", L"vdagent", L"qxl", L"innotek",
        L"bochs", L"bhyve", L"prl_", L"xenvmm", L"xenbus", L"xenvif", L"xenvbd",
        L"ven_15ad", L"ven_80ee", L"ven_1af4", L"ven_1234", L"ven_1414", L"ven_5853",
        L"ven_1ab8", L"ven_1b36",
        // ACPI OEM ID 落在注册表里的键：HKLM\HARDWARE\ACPI\{DSDT,FADT,RSDT}\<OEMID>
        L"\\acpi\\dsdt\\xen", L"\\acpi\\fadt\\xen", L"\\acpi\\rsdt\\xen",
        L"balloon",
    };
    for (const wchar_t* m : kMarkers) {
        if (lower.find(m) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

namespace {

enum class SpoofKind { None, Bios, SystemInfo, DiskEnum, CpuName };

SpoofKind ClassifyKeyPathLower(const std::wstring& lower)
{
    if (lower.empty()) {
        return SpoofKind::None;
    }
    if (lower.find(L"\\hardware\\description\\system\\bios") != std::wstring::npos) {
        return SpoofKind::Bios;
    }
    if (lower.find(L"\\control\\systeminformation") != std::wstring::npos) {
        return SpoofKind::SystemInfo;
    }
    if (lower.find(L"\\services\\disk\\enum") != std::wstring::npos) {
        return SpoofKind::DiskEnum;
    }
    if (lower.find(L"\\hardware\\description\\system\\centralprocessor\\") != std::wstring::npos) {
        return SpoofKind::CpuName;
    }
    return SpoofKind::None;
}

bool IsAllDigits(const std::wstring& s)
{
    if (s.empty()) {
        return false;
    }
    for (wchar_t c : s) {
        if (c < L'0' || c > L'9') {
            return false;
        }
    }
    return true;
}

bool IsVmDiskString(const std::wstring& lower)
{
    if (IsVmKeywordW(lower)) {
        return true;
    }
    return lower.find(L"virtual disk") != std::wstring::npos ||
        lower.find(L"virtual hd") != std::wstring::npos ||
        lower.find(L"msft") != std::wstring::npos;
}

// 返回 true 表示需要把值改成 repl（宽字符）
bool ComputeWideReplacement(const std::wstring& lowerPath, const std::wstring& valueNameLower,
    const std::wstring& current, std::wstring& repl)
{
    if (!g_cfg.registrySpoof) {
        return false;
    }
    const SpoofKind kind = ClassifyKeyPathLower(lowerPath);
    switch (kind) {
    case SpoofKind::Bios:
        if (valueNameLower == L"systemmanufacturer" || valueNameLower == L"baseboardmanufacturer") {
            repl = g_cfg.biosManufacturer;
            return !repl.empty();
        }
        if (valueNameLower == L"systemproductname" || valueNameLower == L"baseboardproduct") {
            repl = g_cfg.biosProduct;
            return !repl.empty();
        }
        if (valueNameLower == L"biosvendor") {
            repl = g_cfg.biosVendor;
            return !repl.empty();
        }
        if (valueNameLower == L"biosversion") {
            repl = g_cfg.biosVersion;
            return !repl.empty();
        }
        return false;

    case SpoofKind::SystemInfo:
        if (valueNameLower == L"systemmanufacturer") {
            repl = g_cfg.biosManufacturer;
            return !repl.empty();
        }
        if (valueNameLower == L"systemproductname") {
            repl = g_cfg.biosProduct;
            return !repl.empty();
        }
        return false;

    case SpoofKind::DiskEnum:
        // 只改「值本身带虚拟机关键字」的项：真机上的硬盘型号原样放行
        if (IsAllDigits(valueNameLower) && !g_cfg.diskEnum0.empty() && IsVmDiskString(LowerW(current))) {
            repl = g_cfg.diskEnum0;
            return true;
        }
        return false;

    case SpoofKind::CpuName:
        if (valueNameLower == L"processornamestring" && !g_cfg.cpuName.empty() &&
            IsVmKeywordW(LowerW(current))) {
            repl = g_cfg.cpuName;
            return true;
        }
        return false;

    default:
        return false;
    }
}

// ---------------------------------------------------------------------------
// 值替换落地（W / A）
// ---------------------------------------------------------------------------

} // namespace

// ★ 暴露给 hooks_ntdll.cpp：ntdll 层的 NtQueryValueKey 值替换复用同一实现
void ApplyValueSpoofW(const std::wstring& lowerPath, const wchar_t* valueName, DWORD type,
    BYTE* data, DWORD capacity, DWORD* outBytes)
{
    if (!data || !outBytes || !valueName || !g_cfg.registrySpoof) {
        return;
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        return;
    }
    if (*outBytes < sizeof(wchar_t) || capacity < sizeof(wchar_t)) {
        return;
    }

    const size_t curCapChars = *outBytes / sizeof(wchar_t);
    const wchar_t* curPtr = reinterpret_cast<const wchar_t*>(data);
    std::wstring current(curPtr, wcsnlen(curPtr, curCapChars));

    std::wstring repl;
    if (!ComputeWideReplacement(lowerPath, LowerW(valueName), current, repl)) {
        return;
    }

    const size_t maxChars = capacity / sizeof(wchar_t);
    if (repl.size() >= maxChars) {
        repl.resize(maxChars - 1); // 装不下就截断，保持 NUL 结尾
    }
    const DWORD need = static_cast<DWORD>((repl.size() + 1) * sizeof(wchar_t));
    memcpy(data, repl.c_str(), need);
    *outBytes = need;
}

namespace {

void ApplyValueSpoofA(const std::wstring& lowerPath, const wchar_t* valueName, DWORD type,
    BYTE* data, DWORD capacity, DWORD* outBytes)
{
    if (!data || !outBytes || !valueName || !g_cfg.registrySpoof) {
        return;
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        return;
    }
    if (*outBytes == 0 || capacity == 0) {
        return;
    }

    const char* curPtr = reinterpret_cast<const char*>(data);
    std::string currentA(curPtr, strnlen(curPtr, *outBytes));
    std::wstring current = WidenAnsi(currentA.c_str());

    std::wstring repl;
    if (!ComputeWideReplacement(lowerPath, LowerW(valueName), current, repl)) {
        return;
    }

    std::string replA = NarrowAnsi(repl);
    if (replA.size() >= capacity) {
        replA.resize(capacity - 1);
    }
    memcpy(data, replA.c_str(), replA.size() + 1);
    *outBytes = static_cast<DWORD>(replA.size() + 1);
}

// ---------------------------------------------------------------------------
// 打开类
// ---------------------------------------------------------------------------

LONG WINAPI RegOpenKeyExW_Hook(HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult)
{
    if (g_cfg.registryHide) {
        const std::wstring lower = LowerW(ResolvePath(hKey, lpSubKey));
        if (IsVmKeyPathLower(lower)) {
            return ERROR_FILE_NOT_FOUND;
        }
    }
    return pRegOpenKeyExW(hKey, lpSubKey, ulOptions, samDesired, phkResult);
}

LONG WINAPI RegOpenKeyExA_Hook(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult)
{
    if (g_cfg.registryHide) {
        std::wstring sub = WidenAnsi(lpSubKey);
        const std::wstring lower = LowerW(ResolvePath(hKey, sub.c_str()));
        if (IsVmKeyPathLower(lower)) {
            return ERROR_FILE_NOT_FOUND;
        }
    }
    return pRegOpenKeyExA(hKey, lpSubKey, ulOptions, samDesired, phkResult);
}

LONG WINAPI RegOpenKeyW_Hook(HKEY hKey, LPCWSTR lpSubKey, PHKEY phkResult)
{
    if (g_cfg.registryHide) {
        const std::wstring lower = LowerW(ResolvePath(hKey, lpSubKey));
        if (IsVmKeyPathLower(lower)) {
            return ERROR_FILE_NOT_FOUND;
        }
    }
    return pRegOpenKeyW(hKey, lpSubKey, phkResult);
}

LONG WINAPI RegOpenKeyA_Hook(HKEY hKey, LPCSTR lpSubKey, PHKEY phkResult)
{
    if (g_cfg.registryHide) {
        std::wstring sub = WidenAnsi(lpSubKey);
        const std::wstring lower = LowerW(ResolvePath(hKey, sub.c_str()));
        if (IsVmKeyPathLower(lower)) {
            return ERROR_FILE_NOT_FOUND;
        }
    }
    return pRegOpenKeyA(hKey, lpSubKey, phkResult);
}

// ---------------------------------------------------------------------------
// 取值类
// ---------------------------------------------------------------------------

LONG WINAPI RegQueryValueExW_Hook(HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved,
    LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    std::wstring lower;
    if (g_cfg.registryHide || g_cfg.registrySpoof) {
        lower = LowerW(QueryKeyPathW(hKey));
        if (g_cfg.registryHide && IsVmKeyPathLower(lower)) {
            return ERROR_FILE_NOT_FOUND;
        }
    }

    const DWORD capacity = (lpData && lpcbData) ? *lpcbData : 0;
    const LONG rc = pRegQueryValueExW(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
    if (rc == ERROR_SUCCESS && lpData && lpcbData && lpType) {
        ApplyValueSpoofW(lower, lpValueName, *lpType, lpData, capacity, lpcbData);
    }
    return rc;
}

LONG WINAPI RegQueryValueExA_Hook(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved,
    LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    std::wstring lower;
    if (g_cfg.registryHide || g_cfg.registrySpoof) {
        lower = LowerW(QueryKeyPathW(hKey));
        if (g_cfg.registryHide && IsVmKeyPathLower(lower)) {
            return ERROR_FILE_NOT_FOUND;
        }
    }

    const DWORD capacity = (lpData && lpcbData) ? *lpcbData : 0;
    const LONG rc = pRegQueryValueExA(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
    if (rc == ERROR_SUCCESS && lpData && lpcbData && lpType) {
        const std::wstring valueName = WidenAnsi(lpValueName);
        ApplyValueSpoofA(lower, valueName.c_str(), *lpType, lpData, capacity, lpcbData);
    }
    return rc;
}

LONG WINAPI RegGetValueW_Hook(HKEY hkey, LPCWSTR lpSubKey, LPCWSTR lpValue, DWORD dwFlags,
    LPDWORD pdwType, PVOID pvData, LPDWORD pcbData)
{
    const std::wstring path = (lpSubKey && *lpSubKey) ? ResolvePath(hkey, lpSubKey) : QueryKeyPathW(hkey);
    const std::wstring lower = LowerW(path);
    if (g_cfg.registryHide && IsVmKeyPathLower(lower)) {
        return ERROR_FILE_NOT_FOUND;
    }

    const DWORD capacity = (pvData && pcbData) ? *pcbData : 0;
    const LONG rc = pRegGetValueW(hkey, lpSubKey, lpValue, dwFlags, pdwType, pvData, pcbData);
    if (rc == ERROR_SUCCESS && pvData && pcbData && pdwType) {
        ApplyValueSpoofW(lower, lpValue, *pdwType, static_cast<BYTE*>(pvData), capacity, pcbData);
    }
    return rc;
}

LONG WINAPI RegGetValueA_Hook(HKEY hkey, LPCSTR lpSubKey, LPCSTR lpValue, DWORD dwFlags,
    LPDWORD pdwType, PVOID pvData, LPDWORD pcbData)
{
    std::wstring sub = WidenAnsi(lpSubKey);
    const std::wstring path = (lpSubKey && *lpSubKey) ? ResolvePath(hkey, sub.c_str()) : QueryKeyPathW(hkey);
    const std::wstring lower = LowerW(path);
    if (g_cfg.registryHide && IsVmKeyPathLower(lower)) {
        return ERROR_FILE_NOT_FOUND;
    }

    const DWORD capacity = (pvData && pcbData) ? *pcbData : 0;
    const LONG rc = pRegGetValueA(hkey, lpSubKey, lpValue, dwFlags, pdwType, pvData, pcbData);
    if (rc == ERROR_SUCCESS && pvData && pcbData && pdwType) {
        const std::wstring valueName = WidenAnsi(lpValue);
        ApplyValueSpoofA(lower, valueName.c_str(), *pdwType, static_cast<BYTE*>(pvData), capacity, pcbData);
    }
    return rc;
}

// ---------------------------------------------------------------------------
// 枚举类
// ---------------------------------------------------------------------------

LONG WINAPI RegEnumKeyExW_Hook(HKEY hKey, DWORD dwIndex, LPWSTR lpName, LPDWORD lpcchName,
    LPDWORD lpReserved, LPWSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime)
{
    const std::wstring parent = QueryKeyPathW(hKey);
    const std::wstring parentLower = LowerW(parent);
    if (g_cfg.registryHide && IsVmKeyPathLower(parentLower)) {
        return ERROR_NO_MORE_ITEMS;
    }

    DWORD idx = dwIndex;
    for (;;) {
        const LONG rc = pRegEnumKeyExW(hKey, idx, lpName, lpcchName, lpReserved, lpClass, lpcchClass, lpftLastWriteTime);
        if (rc != ERROR_SUCCESS || !g_cfg.registryHide || !lpName) {
            return rc;
        }
        const std::wstring fullLower = parentLower + L"\\" + LowerW(std::wstring(lpName));
        if (!IsVmKeyPathLower(fullLower)) {
            return rc;
        }
        ++idx; // 命中虚拟机键：跳过，继续看下一个
    }
}

LONG WINAPI RegEnumKeyExA_Hook(HKEY hKey, DWORD dwIndex, LPSTR lpName, LPDWORD lpcchName,
    LPDWORD lpReserved, LPSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime)
{
    const std::wstring parent = QueryKeyPathW(hKey);
    const std::wstring parentLower = LowerW(parent);
    if (g_cfg.registryHide && IsVmKeyPathLower(parentLower)) {
        return ERROR_NO_MORE_ITEMS;
    }

    DWORD idx = dwIndex;
    for (;;) {
        const LONG rc = pRegEnumKeyExA(hKey, idx, lpName, lpcchName, lpReserved, lpClass, lpcchClass, lpftLastWriteTime);
        if (rc != ERROR_SUCCESS || !g_cfg.registryHide || !lpName) {
            return rc;
        }
        const std::wstring fullLower = parentLower + L"\\" + LowerW(WidenAnsi(lpName));
        if (!IsVmKeyPathLower(fullLower)) {
            return rc;
        }
        ++idx;
    }
}

LONG WINAPI RegEnumValueW_Hook(HKEY hKey, DWORD dwIndex, LPWSTR lpValueName, LPDWORD lpcchValueName,
    LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    const std::wstring lower = LowerW(QueryKeyPathW(hKey));
    if (g_cfg.registryHide && IsVmKeyPathLower(lower)) {
        return ERROR_NO_MORE_ITEMS;
    }

    const DWORD capacity = (lpData && lpcbData) ? *lpcbData : 0;
    const LONG rc = pRegEnumValueW(hKey, dwIndex, lpValueName, lpcchValueName, lpReserved, lpType, lpData, lpcbData);
    if (rc == ERROR_SUCCESS && lpData && lpcbData && lpType && lpValueName) {
        ApplyValueSpoofW(lower, lpValueName, *lpType, lpData, capacity, lpcbData);
    }
    return rc;
}

LONG WINAPI RegEnumValueA_Hook(HKEY hKey, DWORD dwIndex, LPSTR lpValueName, LPDWORD lpcchValueName,
    LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    const std::wstring lower = LowerW(QueryKeyPathW(hKey));
    if (g_cfg.registryHide && IsVmKeyPathLower(lower)) {
        return ERROR_NO_MORE_ITEMS;
    }

    const DWORD capacity = (lpData && lpcbData) ? *lpcbData : 0;
    const LONG rc = pRegEnumValueA(hKey, dwIndex, lpValueName, lpcchValueName, lpReserved, lpType, lpData, lpcbData);
    if (rc == ERROR_SUCCESS && lpData && lpcbData && lpType && lpValueName) {
        const std::wstring valueName = WidenAnsi(lpValueName);
        ApplyValueSpoofA(lower, valueName.c_str(), *lpType, lpData, capacity, lpcbData);
    }
    return rc;
}

} // namespace

int InstallRegistryHooks()
{
    const int before = g_hookCount;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        pNtQueryKey = reinterpret_cast<NtQueryKey_t>(GetProcAddress(ntdll, "NtQueryKey"));
    }

    QueueHook("advapi32.dll", "RegOpenKeyExW", reinterpret_cast<LPVOID>(RegOpenKeyExW_Hook), reinterpret_cast<LPVOID*>(&pRegOpenKeyExW));
    QueueHook("advapi32.dll", "RegOpenKeyExA", reinterpret_cast<LPVOID>(RegOpenKeyExA_Hook), reinterpret_cast<LPVOID*>(&pRegOpenKeyExA));
    QueueHook("advapi32.dll", "RegOpenKeyW", reinterpret_cast<LPVOID>(RegOpenKeyW_Hook), reinterpret_cast<LPVOID*>(&pRegOpenKeyW));
    QueueHook("advapi32.dll", "RegOpenKeyA", reinterpret_cast<LPVOID>(RegOpenKeyA_Hook), reinterpret_cast<LPVOID*>(&pRegOpenKeyA));
    QueueHook("advapi32.dll", "RegQueryValueExW", reinterpret_cast<LPVOID>(RegQueryValueExW_Hook), reinterpret_cast<LPVOID*>(&pRegQueryValueExW));
    QueueHook("advapi32.dll", "RegQueryValueExA", reinterpret_cast<LPVOID>(RegQueryValueExA_Hook), reinterpret_cast<LPVOID*>(&pRegQueryValueExA));
    QueueHook("advapi32.dll", "RegGetValueW", reinterpret_cast<LPVOID>(RegGetValueW_Hook), reinterpret_cast<LPVOID*>(&pRegGetValueW));
    QueueHook("advapi32.dll", "RegGetValueA", reinterpret_cast<LPVOID>(RegGetValueA_Hook), reinterpret_cast<LPVOID*>(&pRegGetValueA));
    QueueHook("advapi32.dll", "RegEnumKeyExW", reinterpret_cast<LPVOID>(RegEnumKeyExW_Hook), reinterpret_cast<LPVOID*>(&pRegEnumKeyExW));
    QueueHook("advapi32.dll", "RegEnumKeyExA", reinterpret_cast<LPVOID>(RegEnumKeyExA_Hook), reinterpret_cast<LPVOID*>(&pRegEnumKeyExA));
    QueueHook("advapi32.dll", "RegEnumValueW", reinterpret_cast<LPVOID>(RegEnumValueW_Hook), reinterpret_cast<LPVOID*>(&pRegEnumValueW));
    QueueHook("advapi32.dll", "RegEnumValueA", reinterpret_cast<LPVOID>(RegEnumValueA_Hook), reinterpret_cast<LPVOID*>(&pRegEnumValueA));

    return g_hookCount - before;
}

} // namespace Antivm
