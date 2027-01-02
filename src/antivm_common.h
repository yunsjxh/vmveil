#pragma once

//
// antivm_common.h —— 反虚拟机检测 hook DLL 的公共声明。
//
// 思路与 R3ShieldCore 的 guard 一致：
//   注入器把 DLL 塞进目标进程 -> DLL 用 MinHook 挂住「检测会走到的 API」，
//   在 detour 里改写返回值 / 输出缓冲区；配置走 INI，默认全开。
//
// 与项目里的 guard 不同的一点：这里的 DLL 是独立小工具，不依赖引擎的
// Policy / 事件通道，所有开关都在 DLL 同目录的 antivm.ini（或 ANTIVM_CONFIG）。
//

#include <sdkddkver.h>
#ifndef WINVER
#define WINVER 0x0A00
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION NTDDI_WIN10
#endif

#include <windows.h>
#include <string>
#include <vector>

namespace Antivm {

struct Replacement {
    std::string fromLower; // 小写 ASCII 原文
    std::string to;        // 替换串（长度必须 <= fromLower，不足补空格）
};

struct Config {
    // ---- CPUID（int3 + VEH 仿真）----
    bool cpuidHide = true;                 // 清 hypervisor 位 + 清空 0x40000000+ 叶
                                           // （同时让 IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED)
                                           //  报 FALSE，并自动替换带 VM 字样的 CPU 品牌串）
    bool selftestFakeHypervisor = false;   // 自检：反过来伪造 VMware（验证拦截真的生效）
    std::wstring cpuBrand;                 // 处理器品牌串（48 字符内），空 = 不改
    bool cpuidContinuous = true;           // 持续拦截：新变成可执行的内存（解密/JIT）里出现的 CPUID 也补上
    bool cpuidHypervRoot = false;          // 模拟 Hyper-V 根分区（VMP 的「宿主机豁免」快路径）
    bool cpuidHideForce = false;           // [测试] 本机是 Hyper-V 根分区时也强制按「非根分区」清
                                           // bit31 + 0x40000000+（本机模拟 KVM 客机，复现物理机路径）
    // 延迟补丁：PE 节名匹配这些前缀的 CPUID 点注入时先不补（保住壳的 loader CRC），
    // 等壳自己把该段重新 NtProtectVirtualMemory 成可写/可执行后再补。
    // auto = 节名不是编译器/链接器标准节的一律当成壳的段（不写死保护器名字）
    std::vector<std::wstring> cpuidDeferSections{ L"auto" };
    // 高频 CPUID 站点热升级：被 VEH 命中很多次的 CPUID 站点（计时循环里的那种）
    // 改成 5 字节 JMP 跳到进程内跳板，热路径直接从缓存装结果，不进内核 ⇒
    // VMAware TIMER 的 cpuid/mfence 延迟比能回到真机水平
    bool cpuidFastPath = true;
    // ZwRaiseException(单步) 前的忙等 TSC 周期数（0 = 关）：把 VMAware TIMER 的
    // 「#DB 延迟 / ZwRaiseException 延迟」比值压到 2.5 以下（VM 里 #DB 被虚拟化
    // 放大，比值天生 2.6 左右贴着阈值）
    DWORD raiseDelayCycles = 1500;

    // ---- 注册表 ----
    bool registryHide = true;              // 隐藏虚拟机相关键
    bool registrySpoof = true;             // BIOS / Disk\Enum 等值替换
    std::wstring biosManufacturer = L"ASUSTeK COMPUTER INC.";
    std::wstring biosProduct = L"ROG STRIX B550-F GAMING";
    std::wstring biosVendor = L"American Megatrends Inc.";
    std::wstring biosVersion = L"3603";
    std::wstring diskEnum0 = L"ST1000DM010-2EP102";
    std::wstring cpuName;                  // ProcessorNameString 含 VM 关键字时替换；空 = 不改

    // ---- 文件 / 设备 ----
    bool fileHideDevices = true;           // \\.\VBox* / \\.\vmci / \\.\pipe\VBox* 等
    bool fileHideDrivers = true;           // VBoxGuest.sys / vmhgfs.sys / VMware Tools 目录等

    // ---- 固件表 ----
    bool firmwareSanitize = true;
    std::vector<std::pair<std::wstring, std::wstring>> firmwareReplace; // from=>to

    // ---- 模块 / 窗口 / 进程 / 服务 ----
    bool moduleHide = true;                // vmGuestLib.dll / VBoxHook.dll 等
    bool windowHide = true;                // FindWindow / EnumWindows 里的 VBoxTray / VMware
    bool processHide = true;               // 进程 / 模块 / 服务枚举里的虚拟机组件

    // ---- 网络 ----
    std::wstring forceMac;                 // 空 = 只换虚拟 OUI；非空 = 强制改写所有网卡
    BYTE forceMacBytes[6] = {};
    bool forceMacValid = false;
    bool networkFixOui = true;
    bool networkSanitizeDesc = true;

    // ---- 系统信息（0 = 不改）----
    DWORD cpus = 0;
    DWORD totalMemoryMb = 0;
    DWORD screenWidth = 0;
    DWORD screenHeight = 0;
    DWORD minDiskTotalGb = 512;            // 磁盘总容量低于这个值就向上补到它（0 = 不改）
    bool wmiSpoof = true;                  // WMI 查询结果（Win32_BIOS 等）里的 VM 字符串消毒

    // ---- 设备 / 驱动 ----
    bool deviceSanitizeStorage = true;     // DeviceIoControl 的 STORAGE_DEVICE_DESCRIPTOR
    bool setupapiSanitize = true;          // SetupDi* 设备描述 / 实例 ID + EnumDisplayDevices 显卡描述/ID
    bool driverHide = true;                // GetDeviceDriverBaseNameW 里的 VM 驱动改名

    // ---- ntdll 层（绕过 Win32 直接调 ntdll / 壳自带检测走这里）----
    bool ntdllHook = true;                 // NtOpenKey / NtCreateFile / NtQuerySystemInformation 等
    bool antiDebug = true;                 // NtQueryInformationProcess 调试类查询 / NtSystemDebugControl /
                                           // SystemKernelDebuggerInformation / Job 隐藏 / 父进程伪装 /
                                           // 自身模块隐身（sfc_os.dll）等反反调试 + 反注入检测项
};

extern Config g_cfg;
extern HMODULE g_hSelf;
extern int g_hookCount;

void LoadConfig(const std::wstring& path, Config& cfg);

// ---- 日志 ----
void LogInit(const std::wstring& path);
void LogLine(const wchar_t* fmt, ...);

// ---- 字符串 / 路径工具 ----
std::wstring LowerW(const std::wstring& s);
std::string LowerA(const std::string& s);
std::wstring WidenUtf8(const std::string& s);
std::wstring WidenAnsi(const char* s);
std::string NarrowAnsi(const std::wstring& w);
bool Contains(const std::wstring& lowerHay, const wchar_t* lowerNeedle);
bool IsVmKeywordW(const std::wstring& lower);
std::wstring ModuleDirW(HMODULE mod);
bool ParseMac(const std::wstring& s, BYTE out[6]);
bool IsVmMac(const BYTE* mac, size_t len);
std::string FormatMacDash(const BYTE mac[6]);

// ---- 替换表（固件 / 存储描述符共用）----
void BuildReplacements(const Config& cfg);
void ApplyReplacementsInBuffer(char* buf, size_t len);
void ScrubVmKeywordsWide(wchar_t* buf, size_t capChars);
void RewriteAnsiString(char* dst, size_t cap, const char* newStr);
bool RewriteWideString(wchar_t* dst, size_t capChars, const wchar_t* newStr);
void RewriteWideInPlace(wchar_t* dst, const wchar_t* newStr);

// ---- MinHook 排队（只 Create + QueueEnable，最后统一 MH_EnableHook）----
bool QueueHook(const char* moduleName, const char* functionName, LPVOID detour, LPVOID* original);

// ---- 自身模块隐身（DLL injection detection）----
void HideSelfModuleLdr();
bool IsAddressInSelfModule(const void* addr);
const wchar_t* SelfFakePathW();
const wchar_t* SelfFakeBaseNameW();
const wchar_t* SelfFakeNtPathW();

// ---- 各 hook 模块 ----
int InstallRegistryHooks();
int InstallFileHooks();
int InstallFirmwareHooks();
int InstallModuleHooks();
int InstallNetworkHooks();
int InstallSystemHooks();
int InstallNtdllHooks();
int InstallCpuidHooks();
void StartWmiSpoof();   // WMI vtable 补丁（后台线程，AntivmStart 末尾调）
void UninstallCpuidHooks();

// CPUID 拦截是否开启（任一策略：隐藏 / 自检 / 品牌串）
bool CpuidInterceptEnabled();
// hooks_ntdll.cpp 的 NtProtectVirtualMemory / NtAllocateVirtualMemory hook 调这里：
// 区域变成可执行就入队，后台 worker 去扫新出现的 0F A2（持续拦截）。
// wake=false 时只入队不立刻唤醒 worker：刚分配的页还是空的，立即扫没意义，而且
// worker 抢在目标线程写代码/注册 VEH 的中点跑扫描会把目标线程的访问违规放大成崩溃
// （VMAware eip_overflow 实测：NtAllocate 通知带唤醒 3/3 崩，不唤醒 5/5 通过）。
void CpuidNotifyExecutableRegion(void* base, SIZE_T size, DWORD newProtect, bool wake);
void CpuidWarmTrampolines();
// hooks_ntdll.cpp 的 NtFlushInstructionCache hook 调这里：目标刚往可执行页写完
// 代码并刷新指令缓存（壳解密 / JIT 的典型收尾）时同步扫一遍该区域，不等 worker
// 的 120ms 热区轮询 —— 否则代码写完到跳过去执行之间只有几微秒，热区轮询必输。
void CpuidScanRegionNow(void* base, SIZE_T size);

// hooks_file.cpp 暴露给 hooks_module.cpp（GetDeviceDriverBaseName 用）
bool IsVmDriverFileNameLower(const std::wstring& lowerBase);

// hooks_registry.cpp 暴露给 hooks_ntdll.cpp（ntdll 层的键隐藏 / 值替换复用同一套判据）
bool IsVmKeyPathLower(const std::wstring& lower);
void ApplyValueSpoofW(const std::wstring& lowerPath, const wchar_t* valueName, DWORD type,
    BYTE* data, DWORD capacity, DWORD* outBytes);

// hooks_file.cpp 暴露给 hooks_ntdll.cpp
bool IsVmPathBlockedW(const wchar_t* path);
void SanitizeStorageDescriptorEx(BYTE* out, DWORD outBytes);

} // namespace Antivm
