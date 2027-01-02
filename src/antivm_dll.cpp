//
// antivm_dll.cpp —— 反虚拟机检测 hook DLL 入口与导出。
//
// 加载流程（由 antivm-inject.exe 驱动，刻意不在 DllMain 里干活）：
//   1) CreateRemoteThread(LoadLibraryW) 把本 DLL 载入目标进程 —— DllMain 只做
//      DisableThreadLibraryCalls，不碰 MinHook / 堆 / 线程挂起（loader lock 安全）。
//   2) 注入器在目标里找本模块基址，算出 AntivmStart 的 RVA，再开一个远程线程
//      调用它。这个线程不在 DllMain 里，可以放心初始化 MinHook、挂 VEH、扫内存。
//   3) AntivmStart 返回「装上的 hook 总数」（MinHook 条数 + CPUID 补丁点）。
//   4) AntivmUninstall 还原 CPUID 字节、关掉 MinHook 全部 detour（用于回滚 / 自检）。
//
// 配置路径：环境变量 ANTIVM_CONFIG 优先，其次 <DLL 目录>\antivm.ini；
//           都没有就用内置默认值。日志固定写 <DLL 目录>\antivm-hook.log。
//

#include "antivm_common.h"
#include "MinHook.h"

namespace Antivm {
namespace {
volatile LONG g_started = 0; // 0 = 未开始，1 = 已开始
int g_cpuidSites = 0;
}
}

extern "C" __declspec(dllexport) DWORD WINAPI AntivmStart(DWORD reserved);
extern "C" __declspec(dllexport) DWORD WINAPI AntivmUninstall(void);
extern "C" __declspec(dllexport) DWORD WINAPI AntivmPing(void);

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    UNREFERENCED_PARAMETER(reserved);
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        Antivm::g_hSelf = hModule;
    }
    return TRUE;
}

extern "C" __declspec(dllexport) DWORD WINAPI AntivmStart(DWORD reserved)
{
    using namespace Antivm;
    UNREFERENCED_PARAMETER(reserved);

    if (InterlockedCompareExchange(&g_started, 1, 0) != 0) {
        return static_cast<DWORD>(g_hookCount + g_cpuidSites);
    }

    // 自己的模块基址：不依赖 DllMain 的 hModule 参数（导出被直接调用时也能拿到）
    HMODULE self = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&AntivmStart), &self) && self) {
        g_hSelf = self;
    }

    const std::wstring dir = ModuleDirW(g_hSelf);

    wchar_t envPath[MAX_PATH * 2] = {};
    const DWORD envLen = GetEnvironmentVariableW(L"ANTIVM_CONFIG", envPath, _countof(envPath));
    const std::wstring cfgPath = (envLen > 0 && envLen < _countof(envPath))
        ? std::wstring(envPath) : (dir + L"\\antivm.ini");

    LoadConfig(cfgPath, g_cfg);
    LogInit(dir + L"\\antivm-hook.log");
    LogLine(L"[antivm] start pid=%lu config=%s", GetCurrentProcessId(), cfgPath.c_str());
    LogLine(L"[antivm] cfg: cpuid=%d selftest=%d cont=%d hypervroot=%d force=%d defer=%zu brand=%s fastpath=%d raise_delay=%lu | reg=%d/%d | file=%d/%d | fw=%d | mod=%d win=%d proc=%d | net=%d/%d mac=%s | sys cpus=%lu mem=%luMB screen=%lux%lu | dev=%d/%d/%d | ntdll=%d antidebug=%d",
        g_cfg.cpuidHide ? 1 : 0, g_cfg.selftestFakeHypervisor ? 1 : 0, g_cfg.cpuidContinuous ? 1 : 0,
        g_cfg.cpuidHypervRoot ? 1 : 0, g_cfg.cpuidHideForce ? 1 : 0, g_cfg.cpuidDeferSections.size(), g_cfg.cpuBrand.c_str(),
        g_cfg.cpuidFastPath ? 1 : 0, g_cfg.raiseDelayCycles,
        g_cfg.registryHide ? 1 : 0, g_cfg.registrySpoof ? 1 : 0,
        g_cfg.fileHideDevices ? 1 : 0, g_cfg.fileHideDrivers ? 1 : 0,
        g_cfg.firmwareSanitize ? 1 : 0,
        g_cfg.moduleHide ? 1 : 0, g_cfg.windowHide ? 1 : 0, g_cfg.processHide ? 1 : 0,
        g_cfg.networkFixOui ? 1 : 0, g_cfg.networkSanitizeDesc ? 1 : 0, g_cfg.forceMac.c_str(),
        g_cfg.cpus, g_cfg.totalMemoryMb, g_cfg.screenWidth, g_cfg.screenHeight,
        g_cfg.deviceSanitizeStorage ? 1 : 0, g_cfg.setupapiSanitize ? 1 : 0, g_cfg.driverHide ? 1 : 0,
        g_cfg.ntdllHook ? 1 : 0, g_cfg.antiDebug ? 1 : 0);

    BuildReplacements(g_cfg);

    const MH_STATUS mh = MH_Initialize();
    if (mh == MH_OK) {
        LogLine(L"[antivm] hooks: registry=%d", InstallRegistryHooks());
        LogLine(L"[antivm] hooks: file=%d", InstallFileHooks());
        LogLine(L"[antivm] hooks: firmware=%d", InstallFirmwareHooks());
        LogLine(L"[antivm] hooks: module=%d", InstallModuleHooks());
        LogLine(L"[antivm] hooks: network=%d", InstallNetworkHooks());
        LogLine(L"[antivm] hooks: system=%d", InstallSystemHooks());
        LogLine(L"[antivm] hooks: ntdll=%d", InstallNtdllHooks());

        // 统一使能：前面各组只 Create + QueueEnable，这里一次性把补丁打上
        const MH_STATUS en = MH_EnableHook(MH_ALL_HOOKS);
        LogLine(L"[antivm] MH_EnableHook=%d queued=%d", static_cast<int>(en), g_hookCount);
    } else {
        LogLine(L"[antivm] MH_Initialize failed status=%d", static_cast<int>(mh));
    }

    g_cpuidSites = InstallCpuidHooks();
    LogLine(L"[antivm] ready: minhook=%d cpuid_sites=%d", g_hookCount, g_cpuidSites);
    StartWmiSpoof();
    CpuidWarmTrampolines(); // 初始就把 leaf 0 装进热缓存、把跳板/site 行摸热
    HideSelfModuleLdr();    // 把 PEB LDR 里自己的路径改成 System32\sfc_os.dll
    LogLine(L"[antivm] self module hidden as %s", SelfFakePathW());
    return static_cast<DWORD>(g_hookCount + g_cpuidSites);
}

extern "C" __declspec(dllexport) DWORD WINAPI AntivmUninstall(void)
{
    using namespace Antivm;

    UninstallCpuidHooks();
    if (MH_DisableHook(MH_ALL_HOOKS) == MH_OK) {
        MH_RemoveHook(MH_ALL_HOOKS);
    }
    MH_Uninitialize();
    LogLine(L"[antivm] uninstalled (pid=%lu)", GetCurrentProcessId());
    return 1;
}

extern "C" __declspec(dllexport) DWORD WINAPI AntivmPing(void)
{
    return 0x414E5449; // "ANTI"
}
