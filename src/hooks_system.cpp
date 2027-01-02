//
// hooks_system.cpp —— 系统信息 / 设备枚举侧的虚拟机痕迹隐藏。
//
// 覆盖（都是各家保护器 / 反虚拟机检测的通用面，不针对某个壳）：
//   · GetSystemInfo / GetNativeSystemInfo / GetActiveProcessorCount /
//     GetMaximumProcessorCount：CPU 数（低配 VM 常只有 1~2 核）
//   · GlobalMemoryStatusEx / GlobalMemoryStatus / GetPhysicallyInstalledSystemMemory：内存大小
//   · GetSystemMetrics(SM_CXSCREEN/SM_CYSCREEN)：默认分辨率
//   · IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED)：虚拟机固件标志
//   · SetupDiGetDeviceRegistryProperty：设备描述 / 厂商里的 VMware / VirtualBox / VirtIO
//   · SetupDiGetDeviceInstanceId：PCI 厂商号 VEN_15AD(VMware) / VEN_80EE(VBox) /
//     VEN_1AF4(VirtIO) / VEN_1234(QEMU) / VEN_1414(Hyper-V) / VEN_5853(Xen) → VEN_8086
//   · EnumDisplayDevices(W/A)：显卡描述 / 设备 ID 里的 VMware SVGA / VirtualBox /
//     VEN_15AD 等（很多保护器不查 SetupAPI 而查显示适配器）
//
// ★ 所有「覆盖值」默认是 0（= 不改），只有 ini 里显式写了才生效。
//

#include "antivm_common.h"
#include <setupapi.h>
#include <intrin.h>

#ifndef PF_VIRT_FIRMWARE_ENABLED
#define PF_VIRT_FIRMWARE_ENABLED 21
#endif

namespace Antivm {
namespace {

typedef void(WINAPI* GetSystemInfo_t)(LPSYSTEM_INFO);
typedef BOOL(WINAPI* GlobalMemoryStatusEx_t)(LPMEMORYSTATUSEX);
typedef void(WINAPI* GlobalMemoryStatus_t)(LPMEMORYSTATUS);
typedef BOOL(WINAPI* GetPhysicallyInstalledSystemMemory_t)(PULONGLONG);
typedef int(WINAPI* GetSystemMetrics_t)(int);
typedef BOOL(WINAPI* IsProcessorFeaturePresent_t)(DWORD);
typedef DWORD(WINAPI* GetActiveProcessorCount_t)(WORD);
typedef DWORD(WINAPI* GetMaximumProcessorCount_t)(WORD);
typedef BOOL(WINAPI* SetupDiGetDeviceRegistryPropertyW_t)(HDEVINFO, PSP_DEVINFO_DATA, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
typedef BOOL(WINAPI* SetupDiGetDeviceRegistryPropertyA_t)(HDEVINFO, PSP_DEVINFO_DATA, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
typedef BOOL(WINAPI* SetupDiGetDeviceInstanceIdW_t)(HDEVINFO, PSP_DEVINFO_DATA, PWSTR, DWORD, PDWORD);
typedef BOOL(WINAPI* EnumDisplayDevicesW_t)(LPCWSTR, DWORD, PDISPLAY_DEVICEW, DWORD);
typedef BOOL(WINAPI* EnumDisplayDevicesA_t)(LPCSTR, DWORD, PDISPLAY_DEVICEA, DWORD);
typedef int(WINAPI* GetDeviceCaps_t)(HDC, int);
typedef BOOL(WINAPI* GetDiskFreeSpaceExW_t)(LPCWSTR, PULARGE_INTEGER, PULARGE_INTEGER, PULARGE_INTEGER);
typedef BOOL(WINAPI* GetDiskFreeSpaceExA_t)(LPCSTR, PULARGE_INTEGER, PULARGE_INTEGER, PULARGE_INTEGER);
typedef void(WINAPI* Sleep_t)(DWORD);
typedef DWORD(WINAPI* SleepEx_t)(DWORD, BOOL);

GetSystemInfo_t pGetSystemInfo = nullptr;
GetSystemInfo_t pGetNativeSystemInfo = nullptr;
GlobalMemoryStatusEx_t pGlobalMemoryStatusEx = nullptr;
GlobalMemoryStatus_t pGlobalMemoryStatus = nullptr;
GetPhysicallyInstalledSystemMemory_t pGetPhysicallyInstalledSystemMemory = nullptr;
GetSystemMetrics_t pGetSystemMetrics = nullptr;
IsProcessorFeaturePresent_t pIsProcessorFeaturePresent = nullptr;
GetActiveProcessorCount_t pGetActiveProcessorCount = nullptr;
GetMaximumProcessorCount_t pGetMaximumProcessorCount = nullptr;
SetupDiGetDeviceRegistryPropertyW_t pSetupDiGetDeviceRegistryPropertyW = nullptr;
SetupDiGetDeviceRegistryPropertyA_t pSetupDiGetDeviceRegistryPropertyA = nullptr;
SetupDiGetDeviceInstanceIdW_t pSetupDiGetDeviceInstanceIdW = nullptr;
EnumDisplayDevicesW_t pEnumDisplayDevicesW = nullptr;
EnumDisplayDevicesA_t pEnumDisplayDevicesA = nullptr;
GetDeviceCaps_t pGetDeviceCaps = nullptr;
GetDiskFreeSpaceExW_t pGetDiskFreeSpaceExW = nullptr;
GetDiskFreeSpaceExA_t pGetDiskFreeSpaceExA = nullptr;
Sleep_t pSleep = nullptr;
SleepEx_t pSleepEx = nullptr;

// ★ Sleep 醒来后先在「当前线程 / 当前核」上把 CPUID 跳板和热缓存摸热再返回。
//   原因：Pafish 的 rdtsc 计时循环是 `call 计时函数; Sleep(500);` 重复 10 次，
//   rdtsc 窗口夹在 cpuid 的 5 字节 JMP 前后；睡眠 500ms 后跳板所在缓存行对本核
//   已经冷了（本 VM 一次冷取指实测 1000~4000 周期，刚好越过 Pafish 的 1000 阈值）。
//   在 Sleep 返回前由同一个线程摸一遍，计时窗口里就只剩 ~10 条指令（十几周期）。
void WINAPI Sleep_Hook(DWORD ms)
{
    pSleep(ms);
    CpuidWarmTrampolines();
}

DWORD WINAPI SleepEx_Hook(DWORD ms, BOOL alertable)
{
    const DWORD r = pSleepEx(ms, alertable);
    CpuidWarmTrampolines();
    return r;
}

DWORD ClampedCpuCount()
{
    DWORD n = g_cfg.cpus;
    if (n > 64) {
        n = 64;
    }
    return n;
}

void OverrideCpuCount(LPSYSTEM_INFO si)
{
    if (!si || g_cfg.cpus == 0) {
        return;
    }
    const DWORD n = ClampedCpuCount();
    si->dwNumberOfProcessors = n;
    si->dwActiveProcessorMask = (n >= 64) ? ~static_cast<DWORD_PTR>(0)
        : ((static_cast<DWORD_PTR>(1) << n) - 1);
}

DWORD WINAPI GetActiveProcessorCount_Hook(WORD GroupNumber)
{
    if (g_cfg.cpus > 0) {
        // ALL_PROCESSOR_GROUPS(0xFFFF) / group 0 返回覆盖值；其它组返回 0
        if (GroupNumber == ALL_PROCESSOR_GROUPS || GroupNumber == 0) {
            return ClampedCpuCount();
        }
        return 0;
    }
    return pGetActiveProcessorCount(GroupNumber);
}

DWORD WINAPI GetMaximumProcessorCount_Hook(WORD GroupNumber)
{
    if (g_cfg.cpus > 0) {
        if (GroupNumber == ALL_PROCESSOR_GROUPS || GroupNumber == 0) {
            return ClampedCpuCount();
        }
        return 0;
    }
    return pGetMaximumProcessorCount(GroupNumber);
}

BOOL WINAPI IsProcessorFeaturePresent_Hook(DWORD ProcessorFeature)
{
    // 反虚拟机检查常问 PF_VIRT_FIRMWARE_ENABLED（21）：虚拟机 / 开了虚拟固件的机器返回 TRUE。
    // 隐藏虚拟机（cpuid_hide）时一并报 FALSE。
    if (ProcessorFeature == PF_VIRT_FIRMWARE_ENABLED && g_cfg.cpuidHide) {
        return FALSE;
    }
    return pIsProcessorFeaturePresent(ProcessorFeature);
}

void WINAPI GetSystemInfo_Hook(LPSYSTEM_INFO lpSystemInfo)
{
    pGetSystemInfo(lpSystemInfo);
    OverrideCpuCount(lpSystemInfo);
}

void WINAPI GetNativeSystemInfo_Hook(LPSYSTEM_INFO lpSystemInfo)
{
    pGetNativeSystemInfo(lpSystemInfo);
    OverrideCpuCount(lpSystemInfo);
}

BOOL WINAPI GlobalMemoryStatusEx_Hook(LPMEMORYSTATUSEX lpBuffer)
{
    const BOOL ok = pGlobalMemoryStatusEx(lpBuffer);
    if (!ok || !lpBuffer || g_cfg.totalMemoryMb == 0) {
        return ok;
    }

    const ULONGLONG total = static_cast<ULONGLONG>(g_cfg.totalMemoryMb) * 1024ULL * 1024ULL;
    const ULONGLONG oldTotal = lpBuffer->ullTotalPhys;

    lpBuffer->ullTotalPhys = total;
    if (lpBuffer->ullAvailPhys > total) {
        lpBuffer->ullAvailPhys = total * 3 / 4;
    }
    if (total > oldTotal) {
        const ULONGLONG delta = total - oldTotal;
        lpBuffer->ullTotalPageFile += delta;
        if (lpBuffer->ullAvailPageFile < lpBuffer->ullAvailPhys) {
            lpBuffer->ullAvailPageFile = lpBuffer->ullAvailPhys;
        }
    }
    if (total > 0) {
        const ULONGLONG used = (total > lpBuffer->ullAvailPhys) ? (total - lpBuffer->ullAvailPhys) : 0;
        lpBuffer->dwMemoryLoad = static_cast<DWORD>(used * 100 / total);
    }
    return ok;
}

BOOL WINAPI GetPhysicallyInstalledSystemMemory_Hook(PULONGLONG TotalMemoryInKilobytes)
{
    const BOOL ok = pGetPhysicallyInstalledSystemMemory(TotalMemoryInKilobytes);
    if (ok && TotalMemoryInKilobytes && g_cfg.totalMemoryMb > 0) {
        *TotalMemoryInKilobytes = static_cast<ULONGLONG>(g_cfg.totalMemoryMb) * 1024ULL;
    }
    return ok;
}

// 老 API（32 位字节字段）：超过 4GB 的值只能截到 0xFFFFFFFF（老代码本来就看不到 4GB 以上）
void WINAPI GlobalMemoryStatus_Hook(LPMEMORYSTATUS lpBuffer)
{
    pGlobalMemoryStatus(lpBuffer);
    if (!lpBuffer || g_cfg.totalMemoryMb == 0) {
        return;
    }
    const ULONGLONG total64 = static_cast<ULONGLONG>(g_cfg.totalMemoryMb) * 1024ULL * 1024ULL;
    const DWORD total = (total64 > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : static_cast<DWORD>(total64);
    lpBuffer->dwTotalPhys = total;
    if (lpBuffer->dwAvailPhys > total) {
        lpBuffer->dwAvailPhys = static_cast<DWORD>(static_cast<ULONGLONG>(total) * 3 / 4);
    }
    if (total > 0) {
        const DWORD used = (total > lpBuffer->dwAvailPhys)
            ? static_cast<DWORD>(total - lpBuffer->dwAvailPhys) : 0;
        lpBuffer->dwMemoryLoad = static_cast<DWORD>(static_cast<ULONGLONG>(used) * 100 / total);
    }
}

int WINAPI GetSystemMetrics_Hook(int nIndex)
{
    if (nIndex == SM_CXSCREEN && g_cfg.screenWidth > 0) {
        return static_cast<int>(g_cfg.screenWidth);
    }
    if (nIndex == SM_CYSCREEN && g_cfg.screenHeight > 0) {
        return static_cast<int>(g_cfg.screenHeight);
    }
    return pGetSystemMetrics(nIndex);
}

// gdi32!GetDeviceCaps(COLORMGMTCAPS)：虚拟机显示驱动常不报 CM_GAMMA_RAMP，
// VMAware GPU_CAPABILITIES 据此判虚拟显卡。补上一位就行（真实显卡都支持）。
int WINAPI GetDeviceCaps_Hook(HDC hdc, int nIndex)
{
    const int v = pGetDeviceCaps(hdc, nIndex);
    if (g_cfg.setupapiSanitize && nIndex == COLORMGMTCAPS) {
        return v | CM_GAMMA_RAMP;
    }
    return v;
}

// ---------------------------------------------------------------------------
// SetupAPI
// ---------------------------------------------------------------------------

// 本机 CPU 厂商（AuthenticAMD / GenuineIntel）。VMAware 的 CPU_HEURISTIC
// 会统计 PCI 设备的 VEN_ 号：VEN_8086 记 Intel，VEN_1022/VEN_1002 记 AMD，
// 然后和 CPUID 的厂商比。以前把虚拟机的 VEN_15AD 一律改成 8086，在 AMD 宿主机
// 上反而造出「CPU 报 AMD、芯片组像 Intel」的假象 ⇒ CPU_HEURISTIC 判虚拟机。
// 所以 VEN_ 替换目标要跟 CPU 厂商一致：AMD 主机改成 1022，其它改成 8086。
bool HostCpuIsAmd()
{
    static int cached = -1;
    if (cached < 0) {
        int r[4] = {};
        __cpuidex(r, 0, 0);
        cached = (r[1] == 0x68747541 && r[2] == 0x444D4163 && r[3] == 0x69746E65) ? 1 : 0;
    }
    return cached == 1;
}

const wchar_t* HostPciVendorW()
{
    return HostCpuIsAmd() ? L"1022" : L"8086";
}

const char* HostPciVendorA()
{
    return HostCpuIsAmd() ? "1022" : "8086";
}

const wchar_t* DeviceStringReplacement(DWORD prop)
{
    if (prop == SPDRP_MFG) {
        return HostCpuIsAmd() ? L"Advanced Micro Devices, Inc." : L"Intel Corporation";
    }
    return HostCpuIsAmd() ? L"AMD Radeon RX 6600" : L"Intel(R) UHD Graphics 630";
}

// 设备实例的硬件 ID 形如：
//   PCI\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00
//   HID\VID_0E0F&PID_0003&REV_0102&MI_00
// VMAware 的 devices() 从这些串里解析 VEN_/DEV_/SUBSYS_/VID_/PID_ 再查虚拟硬件表，
// 所以只改「描述」不够：这些 ID 也要改掉。VEN_/VID_ 等长换成真机厂商号；
// SUBSYS_ 只改后 4 位（子系统厂商号），避免撞表。
const wchar_t* const kHwVendorTokens[] = {
    L"VEN_15AD", L"VEN_80EE", L"VEN_1AF4", L"VEN_1234", L"VEN_1414",
    L"VEN_5853", L"VEN_1B36", L"VEN_1AB8",
};
const char* const kHwVendorTokensA[] = {
    "VEN_15AD", "VEN_80EE", "VEN_1AF4", "VEN_1234", "VEN_1414",
    "VEN_5853", "VEN_1B36", "VEN_1AB8",
};
const wchar_t* const kHwVidTokens[] = {
    L"VID_0E0F", L"VID_15AD", L"VID_80EE",
};
const char* const kHwVidTokensA[] = {
    "VID_0E0F", "VID_15AD", "VID_80EE",
};

bool EqualCiW(const wchar_t* a, const wchar_t* b, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'a' && ca <= L'z') ca = static_cast<wchar_t>(ca - 32);
        if (cb >= L'a' && cb <= L'z') cb = static_cast<wchar_t>(cb - 32);
        if (ca != cb) return false;
    }
    return true;
}

bool EqualCiA(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'a' && ca <= 'z') ca = static_cast<char>(ca - 32);
        if (cb >= 'a' && cb <= 'z') cb = static_cast<char>(cb - 32);
        if (ca != cb) return false;
    }
    return true;
}

bool IsVmSubsysVendorW(const wchar_t* tail4)
{
    static const wchar_t* kVend[] = { L"15AD", L"80EE", L"1AF4", L"1234", L"1414", L"5853", L"1B36", L"1AB8", L"0E0F" };
    for (const wchar_t* v : kVend) {
        if (EqualCiW(tail4, v, 4)) return true;
    }
    return false;
}

bool IsVmSubsysVendorA(const char* tail4)
{
    static const char* kVend[] = { "15AD", "80EE", "1AF4", "1234", "1414", "5853", "1B36", "1AB8", "0E0F" };
    for (const char* v : kVend) {
        if (EqualCiA(tail4, v, 4)) return true;
    }
    return false;
}

void ScrubHardwareIdWordsW(wchar_t* s)
{
    // 硬件 ID 里的厂牌字样（SCSI\Disk&Ven_VMware_&Prod_VMware_Virtual_S 之类）等长替换掉，
    // 不然 al-khaser 的 setupdi_diskdrive 只搜 HARDWAREID 里的 vbox/vmware/qemu/virtual 就报 VM。
    static const wchar_t* const kWords[][2] = {
        { L"vmware",     L"asus  " },
        { L"virtualbox", L"asus      " },
        { L"virtual",    L"desktop" },
        { L"innotek",    L"asustek" },
        { L"bochs",      L"asus " },
        { L"vbox",       L"asus" },
        { L"qemu",       L"asus" },
        { L"xen",        L"asu" },
    };
    const size_t len = wcslen(s);
    for (size_t i = 0; i < len; ++i) {
        for (const auto& w : kWords) {
            const size_t wl = wcslen(w[0]);
            if (i + wl <= len && EqualCiW(s + i, w[0], wl)) {
                memcpy(s + i, w[1], wl * sizeof(wchar_t));
                i += wl - 1;
                break;
            }
        }
    }
}

void ScrubHardwareIdWordsA(char* s)
{
    static const char* const kWords[][2] = {
        { "vmware",     "asus  " },
        { "virtualbox", "asus      " },
        { "virtual",    "desktop" },
        { "innotek",    "asustek" },
        { "bochs",      "asus " },
        { "vbox",       "asus" },
        { "qemu",       "asus" },
        { "xen",        "asu" },
    };
    const size_t len = strlen(s);
    for (size_t i = 0; i < len; ++i) {
        for (const auto& w : kWords) {
            const size_t wl = strlen(w[0]);
            if (i + wl <= len && EqualCiA(s + i, w[0], wl)) {
                memcpy(s + i, w[1], wl);
                i += wl - 1;
                break;
            }
        }
    }
}

void SanitizeHardwareIdW(wchar_t* s)
{
    if (!s) {
        return;
    }
    ScrubHardwareIdWordsW(s);
    const wchar_t* ven = HostCpuIsAmd() ? L"VEN_1022" : L"VEN_8086";
    const wchar_t* sub = HostCpuIsAmd() ? L"1022" : L"8086";
    const size_t len = wcslen(s);
    for (size_t i = 0; i < len; ++i) {
        if (i + 8 <= len) {
            bool hit = false;
            for (const wchar_t* t : kHwVendorTokens) {
                if (EqualCiW(s + i, t, 8)) {
                    memcpy(s + i, ven, 8 * sizeof(wchar_t));
                    i += 7;
                    hit = true;
                    break;
                }
            }
            if (hit) {
                continue;
            }
            for (const wchar_t* t : kHwVidTokens) {
                if (EqualCiW(s + i, t, 8)) {
                    memcpy(s + i, L"VID_046D", 8 * sizeof(wchar_t));
                    i += 7;
                    hit = true;
                    break;
                }
            }
            if (hit) {
                continue;
            }
        }
        if (i + 15 <= len && EqualCiW(s + i, L"SUBSYS_", 7) && IsVmSubsysVendorW(s + i + 11)) {
            memcpy(s + i + 11, sub, 4 * sizeof(wchar_t));
            i += 14;
        }
    }
}

void SanitizeHardwareIdA(char* s)
{
    if (!s) {
        return;
    }
    ScrubHardwareIdWordsA(s);
    const char* ven = HostCpuIsAmd() ? "VEN_1022" : "VEN_8086";
    const char* sub = HostCpuIsAmd() ? "1022" : "8086";
    const size_t len = strlen(s);
    for (size_t i = 0; i < len; ++i) {
        if (i + 8 <= len) {
            bool hit = false;
            for (const char* t : kHwVendorTokensA) {
                if (EqualCiA(s + i, t, 8)) {
                    memcpy(s + i, ven, 8);
                    i += 7;
                    hit = true;
                    break;
                }
            }
            if (hit) {
                continue;
            }
            for (const char* t : kHwVidTokensA) {
                if (EqualCiA(s + i, t, 8)) {
                    memcpy(s + i, "VID_046D", 8);
                    i += 7;
                    hit = true;
                    break;
                }
            }
            if (hit) {
                continue;
            }
        }
        if (i + 15 <= len && EqualCiA(s + i, "SUBSYS_", 7) && IsVmSubsysVendorA(s + i + 11)) {
            memcpy(s + i + 11, sub, 4);
            i += 14;
        }
    }
}

void SanitizeHardwareIdMultiSzW(BYTE* buf, DWORD bytes)
{
    wchar_t* p = reinterpret_cast<wchar_t*>(buf);
    wchar_t* end = reinterpret_cast<wchar_t*>(buf + bytes);
    while (p < end && *p) {
        SanitizeHardwareIdW(p);
        p += wcslen(p) + 1;
    }
}

void SanitizeHardwareIdMultiSzA(BYTE* buf, DWORD bytes)
{
    char* p = reinterpret_cast<char*>(buf);
    char* end = reinterpret_cast<char*>(buf + bytes);
    while (p < end && *p) {
        SanitizeHardwareIdA(p);
        p += strlen(p) + 1;
    }
}

BOOL WINAPI SetupDiGetDeviceRegistryPropertyW_Hook(HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData,
    DWORD Property, PDWORD PropertyRegDataType, PBYTE PropertyBuffer, DWORD PropertyBufferSize, PDWORD RequiredSize)
{
    const BOOL ok = pSetupDiGetDeviceRegistryPropertyW(DeviceInfoSet, DeviceInfoData, Property,
        PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);
    if (!ok || !g_cfg.setupapiSanitize || !PropertyBuffer || PropertyBufferSize < sizeof(wchar_t)) {
        return ok;
    }
    if (Property == SPDRP_HARDWAREID || Property == SPDRP_COMPATIBLEIDS) {
        const DWORD rt = PropertyRegDataType ? *PropertyRegDataType : 0;
        if (rt == REG_MULTI_SZ) {
            SanitizeHardwareIdMultiSzW(PropertyBuffer, PropertyBufferSize);
        } else if (rt == REG_SZ) {
            SanitizeHardwareIdW(reinterpret_cast<wchar_t*>(PropertyBuffer));
        }
        return ok;
    }
    if (Property != SPDRP_DEVICEDESC && Property != SPDRP_FRIENDLYNAME && Property != SPDRP_MFG) {
        return ok;
    }
    if (PropertyRegDataType && *PropertyRegDataType != REG_SZ) {
        return ok;
    }

    const size_t capChars = PropertyBufferSize / sizeof(wchar_t);
    wchar_t* s = reinterpret_cast<wchar_t*>(PropertyBuffer);
    const std::wstring cur(s, wcsnlen(s, capChars));
    if (!IsVmKeywordW(LowerW(cur))) {
        return ok;
    }

    const wchar_t* repl = DeviceStringReplacement(Property);
    if (RewriteWideString(s, capChars, repl)) {
        if (RequiredSize) {
            *RequiredSize = static_cast<DWORD>((wcslen(repl) + 1) * sizeof(wchar_t));
        }
    }
    return ok;
}

BOOL WINAPI SetupDiGetDeviceRegistryPropertyA_Hook(HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData,
    DWORD Property, PDWORD PropertyRegDataType, PBYTE PropertyBuffer, DWORD PropertyBufferSize, PDWORD RequiredSize)
{
    const BOOL ok = pSetupDiGetDeviceRegistryPropertyA(DeviceInfoSet, DeviceInfoData, Property,
        PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);
    if (!ok || !g_cfg.setupapiSanitize || !PropertyBuffer || PropertyBufferSize < 2) {
        return ok;
    }
    if (Property == SPDRP_HARDWAREID || Property == SPDRP_COMPATIBLEIDS) {
        const DWORD rt = PropertyRegDataType ? *PropertyRegDataType : 0;
        if (rt == REG_MULTI_SZ) {
            SanitizeHardwareIdMultiSzA(PropertyBuffer, PropertyBufferSize);
        } else if (rt == REG_SZ) {
            SanitizeHardwareIdA(reinterpret_cast<char*>(PropertyBuffer));
        }
        return ok;
    }
    if (Property != SPDRP_DEVICEDESC && Property != SPDRP_FRIENDLYNAME && Property != SPDRP_MFG) {
        return ok;
    }
    if (PropertyRegDataType && *PropertyRegDataType != REG_SZ) {
        return ok;
    }

    char* s = reinterpret_cast<char*>(PropertyBuffer);
    const std::string cur(s, strnlen(s, PropertyBufferSize));
    if (!IsVmKeywordW(LowerW(WidenAnsi(cur.c_str())))) {
        return ok;
    }

    const wchar_t* replW = DeviceStringReplacement(Property);
    const std::string replA = NarrowAnsi(replW);
    if (replA.size() < PropertyBufferSize) {
        memcpy(s, replA.c_str(), replA.size() + 1);
        if (RequiredSize) {
            *RequiredSize = static_cast<DWORD>(replA.size() + 1);
        }
    }
    return ok;
}

void RewriteVmPciVendorInPlace(wchar_t* s)
{
    // 虚拟机 PCI 厂商号，等长换成与 CPU 厂商一致的 PCI 厂商号（AMD→1022，其它→8086）
    static const wchar_t* kVendors[] = {
        L"VEN_15AD", L"VEN_80EE", L"VEN_1AF4", L"VEN_1234", L"VEN_1414", L"VEN_5853",
        L"VEN_1AB8", L"VEN_1B36",
    };
    const wchar_t* ven = HostCpuIsAmd() ? L"VEN_1022" : L"VEN_8086";
    const size_t len = wcslen(s);
    for (size_t i = 0; i + 8 <= len; ++i) {
        for (const wchar_t* v : kVendors) {
            bool match = true;
            for (size_t j = 0; j < 8; ++j) {
                wchar_t c = s[i + j];
                if (c >= L'a' && c <= L'z') {
                    c = static_cast<wchar_t>(c - 32);
                }
                if (c != v[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                memcpy(s + i, ven, 8 * sizeof(wchar_t));
                i += 7;
                break;
            }
        }
    }
}

void RewriteVmPciVendorAnsiInPlace(char* s)
{
    static const char* const kVendors[] = {
        "VEN_15AD", "VEN_80EE", "VEN_1AF4", "VEN_1234", "VEN_1414", "VEN_5853",
        "VEN_1AB8", "VEN_1B36",
    };
    const char* ven = HostCpuIsAmd() ? "VEN_1022" : "VEN_8086";
    const size_t len = strlen(s);
    for (size_t i = 0; i + 8 <= len; ++i) {
        for (const char* v : kVendors) {
            bool match = true;
            for (size_t j = 0; j < 8; ++j) {
                char c = s[i + j];
                if (c >= 'a' && c <= 'z') {
                    c = static_cast<char>(c - 32);
                }
                if (c != v[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                memcpy(s + i, ven, 8);
                i += 7;
                break;
            }
        }
    }
}

BOOL WINAPI SetupDiGetDeviceInstanceIdW_Hook(HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData,
    PWSTR DeviceInstanceId, DWORD DeviceInstanceIdSize, PDWORD RequiredSize)
{
    const BOOL ok = pSetupDiGetDeviceInstanceIdW(DeviceInfoSet, DeviceInfoData, DeviceInstanceId,
        DeviceInstanceIdSize, RequiredSize);
    if (ok && g_cfg.setupapiSanitize && DeviceInstanceId && DeviceInstanceIdSize > 0) {
        RewriteVmPciVendorInPlace(DeviceInstanceId);
    }
    return ok;
}

// ---------------------------------------------------------------------------
// EnumDisplayDevices(W/A)：显卡描述 / 设备 ID
//
// 很多保护器不查 SetupAPI，而是直接 EnumDisplayDevices 看显卡名：
//   "VMware SVGA 3D" / "VirtualBox Graphics Adapter" / "Red Hat QXL controller" /
//   "Microsoft Hyper-V Video" / "Standard VGA Graphics Adapter"，以及 DeviceID 里的
//   PCI\VEN_15AD&... / VEN_80EE&... / VEN_1AF4&...
// 这里把描述里的 VM 关键字整串换成常见真实显卡名，VEN 号等长换成 8086。
// ---------------------------------------------------------------------------
const wchar_t* DisplayReplacementW()
{
    return HostCpuIsAmd() ? L"AMD Radeon RX 6600" : L"Intel(R) UHD Graphics 630";
}

const char* DisplayReplacementA()
{
    return HostCpuIsAmd() ? "AMD Radeon RX 6600" : "Intel(R) UHD Graphics 630";
}

BOOL WINAPI EnumDisplayDevicesW_Hook(LPCWSTR lpDevice, DWORD iDevNum, PDISPLAY_DEVICEW lpDisplayDevice, DWORD dwFlags)
{
    const BOOL ok = pEnumDisplayDevicesW(lpDevice, iDevNum, lpDisplayDevice, dwFlags);
    if (!ok || !g_cfg.setupapiSanitize || !lpDisplayDevice) {
        return ok;
    }
    if (lpDisplayDevice->DeviceString[0] &&
        IsVmKeywordW(LowerW(lpDisplayDevice->DeviceString))) {
        RewriteWideInPlace(lpDisplayDevice->DeviceString, DisplayReplacementW());
    }
    if (lpDisplayDevice->DeviceID[0]) {
        RewriteVmPciVendorInPlace(lpDisplayDevice->DeviceID);
    }
    return ok;
}

BOOL WINAPI EnumDisplayDevicesA_Hook(LPCSTR lpDevice, DWORD iDevNum, PDISPLAY_DEVICEA lpDisplayDevice, DWORD dwFlags)
{
    const BOOL ok = pEnumDisplayDevicesA(lpDevice, iDevNum, lpDisplayDevice, dwFlags);
    if (!ok || !g_cfg.setupapiSanitize || !lpDisplayDevice) {
        return ok;
    }
    if (lpDisplayDevice->DeviceString[0] &&
        IsVmKeywordW(LowerW(WidenAnsi(lpDisplayDevice->DeviceString)))) {
        RewriteAnsiString(lpDisplayDevice->DeviceString, sizeof(lpDisplayDevice->DeviceString), DisplayReplacementA());
    }
    if (lpDisplayDevice->DeviceID[0]) {
        RewriteVmPciVendorAnsiInPlace(lpDisplayDevice->DeviceID);
    }
    return ok;
}

// 磁盘总容量小于 disk_min_total_gb 时向上补（Pafish 等按 C 盘 <=60GB 判沙箱/虚拟机）。
// 只改调用方缓冲区里的输出，不改真正的文件系统状态。
void InflateDiskSpace(PULARGE_INTEGER avail, PULARGE_INTEGER total, PULARGE_INTEGER freeBytes)
{
    if (g_cfg.minDiskTotalGb == 0 || !total) {
        return;
    }
    const ULONGLONG minTotal = static_cast<ULONGLONG>(g_cfg.minDiskTotalGb) * 1024ULL * 1024ULL * 1024ULL;
    const ULONGLONG t = total->QuadPart;
    if (t >= minTotal || t == 0) {
        return;
    }
    const ULONGLONG f = (freeBytes && freeBytes->QuadPart > 0 && freeBytes->QuadPart <= t) ? freeBytes->QuadPart : 0;
    const ULONGLONG used = f ? (t - f) : (t * 3 / 10);
    const ULONGLONG newFree = (minTotal > used) ? (minTotal - used) : (minTotal / 2);
    total->QuadPart = minTotal;
    if (freeBytes) {
        freeBytes->QuadPart = newFree;
    }
    if (avail) {
        avail->QuadPart = (avail->QuadPart > newFree && avail->QuadPart <= t) ? avail->QuadPart : newFree;
    }
}

BOOL WINAPI GetDiskFreeSpaceExW_Hook(LPCWSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller,
    PULARGE_INTEGER lpTotalNumberOfBytes, PULARGE_INTEGER lpTotalNumberOfFreeBytes)
{
    const BOOL ok = pGetDiskFreeSpaceExW(lpDirectoryName, lpFreeBytesAvailableToCaller,
        lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
    if (ok) {
        InflateDiskSpace(lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
    }
    return ok;
}

BOOL WINAPI GetDiskFreeSpaceExA_Hook(LPCSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller,
    PULARGE_INTEGER lpTotalNumberOfBytes, PULARGE_INTEGER lpTotalNumberOfFreeBytes)
{
    const BOOL ok = pGetDiskFreeSpaceExA(lpDirectoryName, lpFreeBytesAvailableToCaller,
        lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
    if (ok) {
        InflateDiskSpace(lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
    }
    return ok;
}

typedef BOOL(WINAPI* QueryInformationJobObject_t)(HANDLE, JOBOBJECTINFOCLASS, LPVOID, DWORD, PDWORD);
typedef BOOL(WINAPI* IsProcessInJob_t)(HANDLE, HANDLE, PBOOL);
QueryInformationJobObject_t pQueryInformationJobObject = nullptr;
IsProcessInJob_t pIsProcessInJob = nullptr;

// 沙箱/调试器常把目标进程放进 job；al-khaser 的 ProcessJob 还查 job 里有没有别的进程。
// 当前进程的 job 列表查询直接拒绝；IsProcessInJob 一律报「不在 job 里」。
BOOL WINAPI QueryInformationJobObject_Hook(HANDLE hJob, JOBOBJECTINFOCLASS infoClass,
    LPVOID info, DWORD len, PDWORD retLen)
{
    if (g_cfg.antiDebug && hJob == nullptr && infoClass == JobObjectBasicProcessIdList) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return pQueryInformationJobObject(hJob, infoClass, info, len, retLen);
}

BOOL WINAPI IsProcessInJob_Hook(HANDLE processHandle, HANDLE jobHandle, PBOOL result)
{
    if (g_cfg.antiDebug && result && (processHandle == GetCurrentProcess() || processHandle == nullptr)) {
        *result = FALSE;
        return TRUE;
    }
    return pIsProcessInJob(processHandle, jobHandle, result);
}

} // namespace

int InstallSystemHooks()
{
    const int before = g_hookCount;

    LoadLibraryW(L"gdi32.dll");
    QueueHook("gdi32.dll", "GetDeviceCaps", reinterpret_cast<LPVOID>(GetDeviceCaps_Hook), reinterpret_cast<LPVOID*>(&pGetDeviceCaps));
    QueueHook("kernel32.dll", "GetSystemInfo", reinterpret_cast<LPVOID>(GetSystemInfo_Hook), reinterpret_cast<LPVOID*>(&pGetSystemInfo));
    QueueHook("kernel32.dll", "GetNativeSystemInfo", reinterpret_cast<LPVOID>(GetNativeSystemInfo_Hook), reinterpret_cast<LPVOID*>(&pGetNativeSystemInfo));
    QueueHook("kernel32.dll", "GetActiveProcessorCount", reinterpret_cast<LPVOID>(GetActiveProcessorCount_Hook), reinterpret_cast<LPVOID*>(&pGetActiveProcessorCount));
    QueueHook("kernel32.dll", "GetMaximumProcessorCount", reinterpret_cast<LPVOID>(GetMaximumProcessorCount_Hook), reinterpret_cast<LPVOID*>(&pGetMaximumProcessorCount));
    QueueHook("kernel32.dll", "GlobalMemoryStatusEx", reinterpret_cast<LPVOID>(GlobalMemoryStatusEx_Hook), reinterpret_cast<LPVOID*>(&pGlobalMemoryStatusEx));
    QueueHook("kernel32.dll", "GlobalMemoryStatus", reinterpret_cast<LPVOID>(GlobalMemoryStatus_Hook), reinterpret_cast<LPVOID*>(&pGlobalMemoryStatus));
    QueueHook("kernel32.dll", "GetPhysicallyInstalledSystemMemory", reinterpret_cast<LPVOID>(GetPhysicallyInstalledSystemMemory_Hook), reinterpret_cast<LPVOID*>(&pGetPhysicallyInstalledSystemMemory));
    QueueHook("kernel32.dll", "IsProcessorFeaturePresent", reinterpret_cast<LPVOID>(IsProcessorFeaturePresent_Hook), reinterpret_cast<LPVOID*>(&pIsProcessorFeaturePresent));
    QueueHook("user32.dll", "GetSystemMetrics", reinterpret_cast<LPVOID>(GetSystemMetrics_Hook), reinterpret_cast<LPVOID*>(&pGetSystemMetrics));
    QueueHook("user32.dll", "EnumDisplayDevicesW", reinterpret_cast<LPVOID>(EnumDisplayDevicesW_Hook), reinterpret_cast<LPVOID*>(&pEnumDisplayDevicesW));
    QueueHook("user32.dll", "EnumDisplayDevicesA", reinterpret_cast<LPVOID>(EnumDisplayDevicesA_Hook), reinterpret_cast<LPVOID*>(&pEnumDisplayDevicesA));
    QueueHook("kernel32.dll", "GetDiskFreeSpaceExW", reinterpret_cast<LPVOID>(GetDiskFreeSpaceExW_Hook), reinterpret_cast<LPVOID*>(&pGetDiskFreeSpaceExW));
    QueueHook("kernel32.dll", "GetDiskFreeSpaceExA", reinterpret_cast<LPVOID>(GetDiskFreeSpaceExA_Hook), reinterpret_cast<LPVOID*>(&pGetDiskFreeSpaceExA));
    QueueHook("kernel32.dll", "Sleep", reinterpret_cast<LPVOID>(Sleep_Hook), reinterpret_cast<LPVOID*>(&pSleep));
    QueueHook("kernel32.dll", "SleepEx", reinterpret_cast<LPVOID>(SleepEx_Hook), reinterpret_cast<LPVOID*>(&pSleepEx));
    QueueHook("kernel32.dll", "QueryInformationJobObject", reinterpret_cast<LPVOID>(QueryInformationJobObject_Hook), reinterpret_cast<LPVOID*>(&pQueryInformationJobObject));
    QueueHook("kernel32.dll", "IsProcessInJob", reinterpret_cast<LPVOID>(IsProcessInJob_Hook), reinterpret_cast<LPVOID*>(&pIsProcessInJob));

    if (GetModuleHandleW(L"setupapi.dll")) {
        QueueHook("setupapi.dll", "SetupDiGetDeviceRegistryPropertyW", reinterpret_cast<LPVOID>(SetupDiGetDeviceRegistryPropertyW_Hook), reinterpret_cast<LPVOID*>(&pSetupDiGetDeviceRegistryPropertyW));
        QueueHook("setupapi.dll", "SetupDiGetDeviceRegistryPropertyA", reinterpret_cast<LPVOID>(SetupDiGetDeviceRegistryPropertyA_Hook), reinterpret_cast<LPVOID*>(&pSetupDiGetDeviceRegistryPropertyA));
        QueueHook("setupapi.dll", "SetupDiGetDeviceInstanceIdW", reinterpret_cast<LPVOID>(SetupDiGetDeviceInstanceIdW_Hook), reinterpret_cast<LPVOID*>(&pSetupDiGetDeviceInstanceIdW));
    }

    return g_hookCount - before;
}

} // namespace Antivm
