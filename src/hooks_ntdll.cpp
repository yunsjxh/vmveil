//
// hooks_ntdll.cpp —— ntdll 层 hook（绕过 Win32 直接调 ntdll 的检测走这里）。
//
// 为什么要有这一层：
//   壳（VMP / Themida 等）的检测常常不走 kernel32/advapi32 的导出函数，
//   而是直接调 ntdll 的 Nt* 系统调用桩（甚至自己拼 syscall）。
//   Win32 层的 RegOpenKeyEx / CreateFile 钩子对这种调用完全看不到，
//   所以这里把同一套「隐藏 / 改值」判据下沉到 ntdll：
//
//   · 注册表：NtOpenKey / NtOpenKeyEx / NtCreateKey（隐藏 VM 键）
//             NtQueryValueKey（隐藏 + BIOS/Disk/CPU 值替换）
//             NtEnumerateKey / NtEnumerateValueKey（枚举跳过 / 值替换）
//   · 文件设备：NtCreateFile / NtOpenFile / NtQueryAttributesFile（隐藏 VM 驱动/设备）
//             NtDeviceIoControlFile（STORAGE_DEVICE_DESCRIPTOR 消毒）
//   · 系统信息：NtQuerySystemInformation（进程/内核模块枚举里隐藏 VM 组件；
//             SystemFirmwareTableInformation(76) 的固件表消毒；
//             SystemKernelDebuggerInformation(35) 反调试）
//             NtQueryInformationProcess（反调试：DebugPort/DebugObjectHandle/DebugFlags）
//             NtQueryInformationThread（ThreadHideFromDebugger 原样透传，保证 Set 后查得到）
//             NtSystemDebugControl（一律 STATUS_DEBUGGER_INACTIVE）
//
// ★ 判据完全复用 hooks_registry.cpp / hooks_file.cpp 的实现（IsVmKeyPathLower /
//   ApplyValueSpoofW / IsVmPathBlockedW / SanitizeStorageDescriptorEx），
//   避免「Win32 层拦了、ntdll 层口径不一致」两套判据打架。
// ★ 防重入：动态 TLS（TlsAlloc 槽）InHookNow()。hook 内部调 NtQueryKey(原函数) 等不会被自己再拦一遍。
//

#include "antivm_common.h"
#include <winioctl.h>
#include <cstddef>
#include <intrin.h>

namespace Antivm {
namespace {

// ---------------------------------------------------------------------------
// 原生结构 / 原型
// ---------------------------------------------------------------------------

struct NtUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

// IO_STATUS_BLOCK（不引 winternl.h，避免和其它定义打架）
struct NtIoStatusBlock {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};

struct NtObjectAttributes {
    ULONG Length;
    HANDLE RootDirectory;
    NtUnicodeString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

constexpr NTSTATUS kStObjectNameNotFound = static_cast<NTSTATUS>(0xC0000034u);
constexpr NTSTATUS kStNoMoreEntries = static_cast<NTSTATUS>(0x8000001Au);
constexpr NTSTATUS kStPortNotSet = static_cast<NTSTATUS>(0xC0000353u);
constexpr NTSTATUS kStDebuggerInactive = static_cast<NTSTATUS>(0xC0000354u);

typedef NTSTATUS(NTAPI* NtOpenKey_t)(PHANDLE, ACCESS_MASK, const NtObjectAttributes*);
typedef NTSTATUS(NTAPI* NtOpenKeyEx_t)(PHANDLE, ACCESS_MASK, const NtObjectAttributes*, ULONG);
typedef NTSTATUS(NTAPI* NtCreateKey_t)(PHANDLE, ACCESS_MASK, const NtObjectAttributes*, ULONG,
    NtUnicodeString*, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtQueryValueKey_t)(HANDLE, const NtUnicodeString*, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtEnumerateKey_t)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtEnumerateValueKey_t)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtQueryKey_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtCreateFile_t)(PHANDLE, ACCESS_MASK, const NtObjectAttributes*, NtIoStatusBlock*,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI* NtOpenFile_t)(PHANDLE, ACCESS_MASK, const NtObjectAttributes*, NtIoStatusBlock*,
    ULONG, ULONG);
typedef NTSTATUS(NTAPI* NtQueryAttributesFile_t)(const NtObjectAttributes*, PVOID);
typedef NTSTATUS(NTAPI* NtDeviceIoControlFile_t)(HANDLE, HANDLE, PVOID, PVOID, NtIoStatusBlock*, ULONG,
    PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI* NtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtQueryInformationThread_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtSystemDebugControl_t)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtProtectVirtualMemory_t)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtAllocateVirtualMemory_t)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS(NTAPI* NtMapViewOfSection_t)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T,
    PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef NTSTATUS(NTAPI* NtFlushInstructionCache_t)(HANDLE, PVOID, SIZE_T);
typedef NTSTATUS(NTAPI* NtPowerInformation_t)(ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI* NtQueryDirectoryObject_t)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef NTSTATUS(NTAPI* NtYieldExecution_t)(void);
typedef NTSTATUS(NTAPI* ZwRaiseException_t)(PEXCEPTION_RECORD, PCONTEXT, BOOLEAN);

NtYieldExecution_t pNtYieldExecution = nullptr;

NtOpenKey_t pNtOpenKey = nullptr;
NtOpenKeyEx_t pNtOpenKeyEx = nullptr;
NtCreateKey_t pNtCreateKey = nullptr;
NtQueryValueKey_t pNtQueryValueKey = nullptr;
NtEnumerateKey_t pNtEnumerateKey = nullptr;
NtEnumerateValueKey_t pNtEnumerateValueKey = nullptr;
NtQueryKey_t pNtQueryKey = nullptr;
NtCreateFile_t pNtCreateFile = nullptr;
NtOpenFile_t pNtOpenFile = nullptr;
NtQueryAttributesFile_t pNtQueryAttributesFile = nullptr;
NtDeviceIoControlFile_t pNtDeviceIoControlFile = nullptr;
NtQuerySystemInformation_t pNtQuerySystemInformation = nullptr;
NtQueryInformationProcess_t pNtQueryInformationProcess = nullptr;
NtQueryInformationThread_t pNtQueryInformationThread = nullptr;
NtSystemDebugControl_t pNtSystemDebugControl = nullptr;
NtProtectVirtualMemory_t pNtProtectVirtualMemory = nullptr;
NtAllocateVirtualMemory_t pNtAllocateVirtualMemory = nullptr;
NtMapViewOfSection_t pNtMapViewOfSection = nullptr;
NtFlushInstructionCache_t pNtFlushInstructionCache = nullptr;
NtPowerInformation_t pNtPowerInformation = nullptr;
NtQueryDirectoryObject_t pNtQueryDirectoryObject = nullptr;
ZwRaiseException_t pZwRaiseException = nullptr;

// 防重入标记必须用动态 TLS（TEB TlsSlots），不能用 thread_local：
// 被注入进程里有些线程没走 loader 的静态 TLS 初始化（ThreadLocalStoragePointer
// 为 NULL），一读 __declspec(thread) 变量就 AV（pafish 退出时踩过：ntdll 的线程
// 调 NtQuerySystemInformation → hook 里读 g_inHook → 崩在 antivm-hook.dll）。
DWORD g_tlsInHook = TLS_OUT_OF_INDEXES;

bool InHookNow()
{
    return g_tlsInHook != TLS_OUT_OF_INDEXES && TlsGetValue(g_tlsInHook) != nullptr;
}

struct HookGuard {
    bool prev;
    HookGuard() : prev(false) {
        if (g_tlsInHook != TLS_OUT_OF_INDEXES) {
            prev = TlsGetValue(g_tlsInHook) != nullptr;
            TlsSetValue(g_tlsInHook, reinterpret_cast<void*>(1));
        }
    }
    ~HookGuard() {
        if (g_tlsInHook != TLS_OUT_OF_INDEXES) {
            TlsSetValue(g_tlsInHook, prev ? reinterpret_cast<void*>(1) : nullptr);
        }
    }
};

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

std::wstring UsToString(const NtUnicodeString* us)
{
    if (!us || !us->Buffer || us->Length == 0) {
        return L"";
    }
    return std::wstring(us->Buffer, us->Length / sizeof(wchar_t));
}

const wchar_t* PredefinedRootName(HANDLE h)
{
    if (h == HKEY_LOCAL_MACHINE) return L"HKLM";
    if (h == HKEY_CURRENT_USER) return L"HKCU";
    if (h == HKEY_CLASSES_ROOT) return L"HKCR";
    if (h == HKEY_USERS) return L"HKU";
    if (h == HKEY_CURRENT_CONFIG) return L"HKCC";
    return nullptr;
}

// 用原函数 NtQueryKey(KeyNameInformation) 取真实路径（\REGISTRY\MACHINE\...）
std::wstring QueryKeyPathRaw(HANDLE h)
{
    if (!pNtQueryKey || !h) {
        return L"";
    }
    BYTE buf[2048] = {};
    ULONG retLen = 0;
    const NTSTATUS st = pNtQueryKey(h, 3, buf, sizeof(buf) - sizeof(wchar_t), &retLen);
    if (st < 0) {
        return L"";
    }
    ULONG nameLen = 0;
    memcpy(&nameLen, buf, sizeof(nameLen));
    const size_t maxBytes = sizeof(buf) - sizeof(ULONG);
    if (nameLen > maxBytes) {
        nameLen = static_cast<ULONG>(maxBytes);
    }
    return std::wstring(reinterpret_cast<const wchar_t*>(buf + sizeof(ULONG)), nameLen / sizeof(wchar_t));
}

// ObjectAttributes -> 键路径（绝对 NT 路径 / 预定义根 + 子键 / 真实句柄 + 子键）
std::wstring KeyPathFromObject(const NtObjectAttributes* oa)
{
    if (!oa) {
        return L"";
    }
    const std::wstring name = UsToString(oa->ObjectName);
    if (name.empty()) {
        return L"";
    }
    const HANDLE root = oa->RootDirectory;
    if (!root) {
        return name; // \REGISTRY\MACHINE\... 绝对路径
    }
    if (const wchar_t* rn = PredefinedRootName(root)) {
        std::wstring s = rn;
        s += L"\\";
        s += name;
        return s;
    }
    std::wstring base = QueryKeyPathRaw(root);
    if (!base.empty()) {
        base += L"\\";
        base += name;
        return base;
    }
    return name;
}

// ---------------------------------------------------------------------------
// 注册表判据
// ---------------------------------------------------------------------------

bool RegistryKeyHidden(const NtObjectAttributes* oa)
{
    if (!g_cfg.registryHide) {
        return false;
    }
    const std::wstring lower = LowerW(KeyPathFromObject(oa));
    return !lower.empty() && IsVmKeyPathLower(lower);
}

bool RegistryHandleHidden(HANDLE hKey, std::wstring* lowerOut)
{
    const std::wstring lower = LowerW(QueryKeyPathRaw(hKey));
    if (lowerOut) {
        *lowerOut = lower;
    }
    return g_cfg.registryHide && !lower.empty() && IsVmKeyPathLower(lower);
}

// ---------------------------------------------------------------------------
// 文件 / 设备判据
// ---------------------------------------------------------------------------

// NT 路径（\??\C:\... / \??\VBoxGuest / \Device\VBoxGuest / 相对路径）-> 是否命中 VM 痕迹
bool IsVmNtPathBlocked(const wchar_t* ntPath)
{
    if (!ntPath || !*ntPath) {
        return false;
    }
    std::wstring s = LowerW(ntPath);
    for (auto& c : s) {
        if (c == L'/') {
            c = L'\\';
        }
    }
    if (s.rfind(L"\\??\\", 0) == 0) {
        const std::wstring rest = s.substr(4);
        const bool drive = rest.size() >= 2 && rest[1] == L':';
        const bool volume = rest.rfind(L"volume{", 0) == 0;
        const bool unc = rest.rfind(L"unc\\", 0) == 0;
        if (drive || volume || unc) {
            s = rest; // \??\C:\... -> c:\...
        } else {
            s = L"\\\\.\\" + rest; // \??\VBoxGuest -> \\.\vboxguest（设备符号链接）
        }
    } else if (s.rfind(L"\\\\?\\", 0) == 0) {
        s = s.substr(4);
    }

    if (s.rfind(L"\\device\\", 0) == 0) {
        // 设备命名空间：\Device\VBoxGuest / \Device\hgfs / \Device\vmci ...
        if (IsVmKeywordW(s)) {
            return true;
        }
        static const wchar_t* kDevKw[] = {
            L"hgfs", L"vsock", L"vgauth", L"vmx_svga", L"vm3dmp", L"vmx86", L"vmnet", L"vmtools",
        };
        for (const wchar_t* k : kDevKw) {
            if (s.find(k) != std::wstring::npos) {
                return true;
            }
        }
        return false;
    }

    // 其余交给 Win32 层同一套判据：\\.\ 设备前缀 + 驱动文件基名 + 目录标记
    return IsVmPathBlockedW(s.c_str());
}

bool FileBlockedByObject(const NtObjectAttributes* oa)
{
    if (!g_cfg.fileHideDevices && !g_cfg.fileHideDrivers) {
        return false;
    }
    if (!oa) {
        return false;
    }
    const std::wstring name = UsToString(oa->ObjectName);
    if (name.empty()) {
        return false;
    }
    return IsVmNtPathBlocked(name.c_str());
}

// ---------------------------------------------------------------------------
// 注册表 hook
// ---------------------------------------------------------------------------

NTSTATUS NTAPI NtOpenKey_Hook(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, const NtObjectAttributes* ObjectAttributes)
{
    if (InHookNow()) {
        return pNtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
    }
    HookGuard guard;
    if (RegistryKeyHidden(ObjectAttributes)) {
        if (KeyHandle) {
            *KeyHandle = nullptr;
        }
        return kStObjectNameNotFound;
    }
    return pNtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
}

NTSTATUS NTAPI NtOpenKeyEx_Hook(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, const NtObjectAttributes* ObjectAttributes, ULONG OpenOptions)
{
    if (InHookNow()) {
        return pNtOpenKeyEx(KeyHandle, DesiredAccess, ObjectAttributes, OpenOptions);
    }
    HookGuard guard;
    if (RegistryKeyHidden(ObjectAttributes)) {
        if (KeyHandle) {
            *KeyHandle = nullptr;
        }
        return kStObjectNameNotFound;
    }
    return pNtOpenKeyEx(KeyHandle, DesiredAccess, ObjectAttributes, OpenOptions);
}

NTSTATUS NTAPI NtCreateKey_Hook(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, const NtObjectAttributes* ObjectAttributes,
    ULONG TitleIndex, NtUnicodeString* Class, ULONG CreateOptions, PULONG Disposition)
{
    if (InHookNow()) {
        return pNtCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions, Disposition);
    }
    HookGuard guard;
    if (RegistryKeyHidden(ObjectAttributes)) {
        if (KeyHandle) {
            *KeyHandle = nullptr;
        }
        return kStObjectNameNotFound;
    }
    return pNtCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions, Disposition);
}

// KEY_VALUE_PARTIAL_INFORMATION { ULONG TitleIndex; ULONG Type; ULONG DataLength; UCHAR Data[1]; }
constexpr ULONG kKeyValuePartialInformation = 2;
// KEY_VALUE_FULL_INFORMATION { ULONG TitleIndex; ULONG Type; ULONG DataOffset; ULONG DataLength; ULONG NameLength; WCHAR Name[1]; }
constexpr ULONG kKeyValueFullInformation = 1;

NTSTATUS NTAPI NtQueryValueKey_Hook(HANDLE KeyHandle, const NtUnicodeString* ValueName, ULONG KeyValueInformationClass,
    PVOID KeyValueInformation, ULONG Length, PULONG ResultLength)
{
    if (InHookNow()) {
        return pNtQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    }
    HookGuard guard;

    std::wstring keyLower;
    if (RegistryHandleHidden(KeyHandle, &keyLower)) {
        return kStObjectNameNotFound;
    }

    const NTSTATUS st = pNtQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    if (st < 0 || !KeyValueInformation || !g_cfg.registrySpoof) {
        return st;
    }

    const std::wstring valueName = UsToString(ValueName);
    BYTE* info = static_cast<BYTE*>(KeyValueInformation);

    if (KeyValueInformationClass == kKeyValuePartialInformation) {
        if (Length < 12) {
            return st;
        }
        ULONG type = 0, dataLen = 0;
        memcpy(&type, info + 4, 4);
        memcpy(&dataLen, info + 8, 4);
        if (dataLen == 0 || dataLen > Length - 12) {
            return st;
        }
        DWORD outBytes = dataLen;
        ApplyValueSpoofW(keyLower, valueName.c_str(), type, info + 12, Length - 12, &outBytes);
        if (outBytes != dataLen) {
            memcpy(info + 8, &outBytes, 4);
            if (ResultLength) {
                *ResultLength = 12 + outBytes;
            }
        }
    } else if (KeyValueInformationClass == kKeyValueFullInformation) {
        if (Length < 20) {
            return st;
        }
        ULONG type = 0, dataOff = 0, dataLen = 0;
        memcpy(&type, info + 4, 4);
        memcpy(&dataOff, info + 8, 4);
        memcpy(&dataLen, info + 12, 4);
        if (dataOff < 20 || dataOff >= Length || dataLen == 0 || dataLen > Length - dataOff) {
            return st;
        }
        DWORD outBytes = dataLen;
        ApplyValueSpoofW(keyLower, valueName.c_str(), type, info + dataOff, Length - dataOff, &outBytes);
        if (outBytes != dataLen) {
            memcpy(info + 12, &outBytes, 4);
            if (ResultLength) {
                *ResultLength = dataOff + outBytes;
            }
        }
    }
    return st;
}

// 从 NtEnumerateKey 返回的 KEY_*_INFORMATION 里取子键名；不支持的类返回 false
bool EnumKeyNameFromInfo(ULONG cls, const BYTE* info, ULONG len, std::wstring& nameOut)
{
    ULONG nameLen = 0;
    ULONG nameOff = 0;
    if (cls == 0) { // KEY_BASIC_INFORMATION
        if (len < 8) return false;
        memcpy(&nameLen, info + 4, 4);
        nameOff = 8;
    } else if (cls == 1) { // KEY_NODE_INFORMATION
        if (len < 16) return false;
        memcpy(&nameLen, info + 4, 4);
        nameOff = 16;
    } else if (cls == 2) { // KEY_FULL_INFORMATION
        if (len < 52) return false;
        memcpy(&nameLen, info + 48, 4);
        nameOff = 52;
    } else {
        return false;
    }
    if (nameLen > len - nameOff) {
        nameLen = len - nameOff;
    }
    nameOut.assign(reinterpret_cast<const wchar_t*>(info + nameOff), nameLen / sizeof(wchar_t));
    return true;
}

NTSTATUS NTAPI NtEnumerateKey_Hook(HANDLE KeyHandle, ULONG Index, ULONG KeyInformationClass,
    PVOID KeyInformation, ULONG Length, PULONG ResultLength)
{
    if (InHookNow()) {
        return pNtEnumerateKey(KeyHandle, Index, KeyInformationClass, KeyInformation, Length, ResultLength);
    }
    HookGuard guard;

    std::wstring parentLower;
    if (RegistryHandleHidden(KeyHandle, &parentLower)) {
        return kStNoMoreEntries;
    }
    if (!g_cfg.registryHide) {
        return pNtEnumerateKey(KeyHandle, Index, KeyInformationClass, KeyInformation, Length, ResultLength);
    }

    ULONG idx = Index;
    for (;;) {
        const NTSTATUS st = pNtEnumerateKey(KeyHandle, idx, KeyInformationClass, KeyInformation, Length, ResultLength);
        if (st < 0 || !KeyInformation) {
            return st;
        }
        std::wstring name;
        if (!EnumKeyNameFromInfo(KeyInformationClass, static_cast<const BYTE*>(KeyInformation), Length, name)) {
            return st;
        }
        const std::wstring fullLower = parentLower + L"\\" + LowerW(name);
        if (!IsVmKeyPathLower(fullLower)) {
            return st;
        }
        ++idx; // 命中虚拟机子键：跳过，继续看下一个
    }
}

NTSTATUS NTAPI NtEnumerateValueKey_Hook(HANDLE KeyHandle, ULONG Index, ULONG KeyValueInformationClass,
    PVOID KeyValueInformation, ULONG Length, PULONG ResultLength)
{
    if (InHookNow()) {
        return pNtEnumerateValueKey(KeyHandle, Index, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    }
    HookGuard guard;

    std::wstring keyLower;
    if (RegistryHandleHidden(KeyHandle, &keyLower)) {
        return kStNoMoreEntries;
    }

    const NTSTATUS st = pNtEnumerateValueKey(KeyHandle, Index, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    if (st < 0 || !KeyValueInformation || !g_cfg.registrySpoof) {
        return st;
    }

    // KeyValuePartialInformation 不含值名，没法判值名 -> 只处理 FullInformation
    if (KeyValueInformationClass == kKeyValueFullInformation) {
        if (Length < 20) {
            return st;
        }
        BYTE* info = static_cast<BYTE*>(KeyValueInformation);
        ULONG type = 0, dataOff = 0, dataLen = 0, nameLen = 0;
        memcpy(&type, info + 4, 4);
        memcpy(&dataOff, info + 8, 4);
        memcpy(&dataLen, info + 12, 4);
        memcpy(&nameLen, info + 16, 4);
        if (dataOff < 20 || dataOff >= Length || dataLen == 0 || dataLen > Length - dataOff) {
            return st;
        }
        if (nameLen > Length - 20) {
            nameLen = Length - 20;
        }
        const std::wstring vname(reinterpret_cast<const wchar_t*>(info + 20), nameLen / sizeof(wchar_t));
        DWORD outBytes = dataLen;
        ApplyValueSpoofW(keyLower, vname.c_str(), type, info + dataOff, Length - dataOff, &outBytes);
        if (outBytes != dataLen) {
            memcpy(info + 12, &outBytes, 4);
            if (ResultLength) {
                *ResultLength = dataOff + outBytes;
            }
        }
    }
    return st;
}

// ---------------------------------------------------------------------------
// 文件 / 设备 hook
// ---------------------------------------------------------------------------

NTSTATUS NTAPI NtCreateFile_Hook(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, const NtObjectAttributes* ObjectAttributes,
    NtIoStatusBlock* IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)
{
    if (InHookNow()) {
        return pNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
            FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength);
    }
    HookGuard guard;
    if (FileBlockedByObject(ObjectAttributes)) {
        if (FileHandle) {
            *FileHandle = nullptr;
        }
        return kStObjectNameNotFound;
    }
    return pNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
        FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength);
}

NTSTATUS NTAPI NtOpenFile_Hook(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, const NtObjectAttributes* ObjectAttributes,
    NtIoStatusBlock* IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions)
{
    if (InHookNow()) {
        return pNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions);
    }
    HookGuard guard;
    if (FileBlockedByObject(ObjectAttributes)) {
        if (FileHandle) {
            *FileHandle = nullptr;
        }
        return kStObjectNameNotFound;
    }
    return pNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions);
}

NTSTATUS NTAPI NtQueryAttributesFile_Hook(const NtObjectAttributes* ObjectAttributes, PVOID FileInformation)
{
    if (InHookNow()) {
        return pNtQueryAttributesFile(ObjectAttributes, FileInformation);
    }
    HookGuard guard;
    if (FileBlockedByObject(ObjectAttributes)) {
        return kStObjectNameNotFound;
    }
    return pNtQueryAttributesFile(ObjectAttributes, FileInformation);
}

NTSTATUS NTAPI NtDeviceIoControlFile_Hook(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
    NtIoStatusBlock* IoStatusBlock, ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength)
{
    if (InHookNow()) {
        return pNtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
            IoControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);
    }
    HookGuard guard;
    const NTSTATUS st = pNtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
        IoControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);

    if (st >= 0 && g_cfg.deviceSanitizeStorage && OutputBuffer &&
        IoControlCode == IOCTL_STORAGE_QUERY_PROPERTY && InputBuffer && InputBufferLength >= 8) {
        const auto* q = reinterpret_cast<const STORAGE_PROPERTY_QUERY*>(InputBuffer);
        if (q->PropertyId == StorageDeviceProperty) {
            DWORD got = IoStatusBlock ? static_cast<DWORD>(IoStatusBlock->Information) : OutputBufferLength;
            if (got > OutputBufferLength) {
                got = OutputBufferLength;
            }
            SanitizeStorageDescriptorEx(static_cast<BYTE*>(OutputBuffer), got);
        }
    }
    return st;
}

// ---------------------------------------------------------------------------
// NtQuerySystemInformation：进程 / 内核模块枚举隐藏
// ---------------------------------------------------------------------------

// SYSTEM_PROCESS_INFORMATION 头部到 ImageName（x64 布局，偏移 56）
struct SpiHeader {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    NtUnicodeString ImageName;
};
static_assert(offsetof(SpiHeader, ImageName) == 56, "SYSTEM_PROCESS_INFORMATION layout mismatch");

bool IsVmProcessImageName(const NtUnicodeString& us)
{
    const std::wstring name = UsToString(&us);
    if (name.empty()) {
        return false;
    }
    std::wstring lower = LowerW(name);
    const size_t p = lower.find_last_of(L"\\/");
    if (p != std::wstring::npos) {
        lower = lower.substr(p + 1);
    }
    return IsVmKeywordW(lower);
}

// 原地压缩：把 VM 进程项从链表里摘掉（修正前一项的 NextEntryOffset 与内联 ImageName 指针）
void FilterProcessList(BYTE* base, ULONG len, PULONG retLen)
{
    ULONG readPos = 0;
    ULONG writePos = 0;
    ULONG prevStart = 0;
    bool havePrev = false;

    while (readPos + sizeof(SpiHeader) <= len) {
        auto* e = reinterpret_cast<SpiHeader*>(base + readPos);
        const ULONG nextOffset = e->NextEntryOffset;
        const ULONG size = nextOffset ? nextOffset : (len - readPos);
        if (size < sizeof(SpiHeader) || readPos + size > len) {
            break;
        }
        const bool hide = IsVmProcessImageName(e->ImageName);
        if (!hide) {
            PWSTR oldBuf = e->ImageName.Buffer;
            const ptrdiff_t delta = static_cast<ptrdiff_t>(writePos) - static_cast<ptrdiff_t>(readPos);
            if (writePos != readPos) {
                memmove(base + writePos, base + readPos, size);
            }
            auto* ne = reinterpret_cast<SpiHeader*>(base + writePos);
            if (oldBuf && delta != 0) {
                const BYTE* oldPtr = reinterpret_cast<const BYTE*>(oldBuf);
                if (oldPtr >= base + readPos && oldPtr < base + readPos + size) {
                    ne->ImageName.Buffer = reinterpret_cast<PWSTR>(const_cast<BYTE*>(oldPtr) + delta);
                }
            }
            if (havePrev) {
                reinterpret_cast<SpiHeader*>(base + prevStart)->NextEntryOffset = writePos - prevStart;
            }
            prevStart = writePos;
            havePrev = true;
            writePos += size;
        }
        if (nextOffset == 0) {
            break;
        }
        readPos += size;
    }
    if (havePrev) {
        reinterpret_cast<SpiHeader*>(base + prevStart)->NextEntryOffset = 0;
    }
    if (retLen) {
        *retLen = writePos;
    }
}

// RTL_PROCESS_MODULE_INFORMATION（x64：296 字节）
struct RtlProcessModuleInfoLite {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
};
static_assert(sizeof(RtlProcessModuleInfoLite) == 296, "RTL_PROCESS_MODULE_INFORMATION layout mismatch");

bool IsVmKernelModulePath(const char* fullPath, USHORT offsetToFileName)
{
    if (!fullPath || !*fullPath) {
        return false;
    }
    const std::string s(fullPath);
    const std::wstring lower = LowerW(WidenAnsi(s.c_str()));
    if (IsVmKeywordW(lower)) {
        return true;
    }
    std::string base;
    if (offsetToFileName < s.size()) {
        base = s.substr(offsetToFileName);
    } else {
        const size_t p = s.find_last_of("\\/");
        base = (p == std::string::npos) ? s : s.substr(p + 1);
    }
    const std::wstring baseLower = LowerW(WidenAnsi(base.c_str()));
    if (IsVmDriverFileNameLower(baseLower)) {
        return true;
    }
    static const wchar_t* kMods[] = {
        L"vmguestlib.dll", L"vmguestlibjava.dll", L"vboxhook.dll", L"vboxhook64.dll",
        L"vboxhook32.dll", L"vmtools.dll", L"vgauthproviders.dll",
    };
    for (const wchar_t* m : kMods) {
        if (baseLower == m) {
            return true;
        }
    }
    // VMP loader.cc L1869-1895：遍历 SystemModuleInformation 找这几个调试器驱动名
    // （sice/siwvid/ntice/iceext/syser），命中就判调试器。正常机器本来就没有，兜底滤掉。
    if (g_cfg.antiDebug) {
        static const wchar_t* kDbgDrivers[] = {
            L"sice.sys", L"siwvid.sys", L"ntice.sys", L"iceext.sys", L"syser.sys",
        };
        for (const wchar_t* d : kDbgDrivers) {
            if (baseLower == d) {
                return true;
            }
        }
    }
    return false;
}

void FilterModuleList(BYTE* base, ULONG len, PULONG retLen)
{
    if (len < sizeof(ULONG) + sizeof(RtlProcessModuleInfoLite)) {
        return;
    }
    ULONG count = 0;
    memcpy(&count, base, sizeof(ULONG));
    // x64 下 RTL_PROCESS_MODULES 的 Modules 数组按 8 字节对齐（offset 8）；
    // 用长度反推一次，防止某些版本按 4 字节紧排
    size_t arrOff = 8;
    if (count > (len - 8) / sizeof(RtlProcessModuleInfoLite)) {
        arrOff = 4;
    }
    const ULONG maxCount = static_cast<ULONG>((len - arrOff) / sizeof(RtlProcessModuleInfoLite));
    if (count > maxCount) {
        count = maxCount;
    }
    BYTE* arr = base + arrOff;
    ULONG out = 0;
    for (ULONG i = 0; i < count; ++i) {
        auto* m = reinterpret_cast<RtlProcessModuleInfoLite*>(arr + static_cast<size_t>(i) * sizeof(RtlProcessModuleInfoLite));
        char path[257] = {};
        memcpy(path, m->FullPathName, 256);
        const USHORT nameOff = m->OffsetToFileName;
        if (IsVmKernelModulePath(path, nameOff)) {
            continue;
        }
        auto* dst = reinterpret_cast<RtlProcessModuleInfoLite*>(arr + static_cast<size_t>(out) * sizeof(RtlProcessModuleInfoLite));
        if (dst != m) {
            memmove(dst, m, sizeof(RtlProcessModuleInfoLite));
        }
        dst->LoadOrderIndex = static_cast<USHORT>(out);
        ++out;
    }
    memcpy(base, &out, sizeof(ULONG));
    if (retLen) {
        *retLen = static_cast<ULONG>(arrOff + static_cast<size_t>(out) * sizeof(RtlProcessModuleInfoLite));
    }
}

constexpr ULONG kSystemProcessInformation = 5;
constexpr ULONG kSystemModuleInformation = 11;
constexpr ULONG kSystemKernelDebuggerInformation = 35;
constexpr ULONG kSystemFirmwareTableInformation = 76;

struct SystemKernelDebuggerInfo {
    BOOLEAN KernelDebuggerEnabled;
    BOOLEAN KernelDebuggerNotPresent;
};

NTSTATUS NTAPI NtQuerySystemInformation_Hook(ULONG SystemInformationClass, PVOID SystemInformation,
    ULONG SystemInformationLength, PULONG ReturnLength)
{
    if (InHookNow()) {
        return pNtQuerySystemInformation(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
    }
    HookGuard guard;
    const NTSTATUS st = pNtQuerySystemInformation(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
    if (st < 0 || !SystemInformation) {
        return st;
    }
    if (SystemInformationClass == kSystemKernelDebuggerInformation && g_cfg.antiDebug &&
        SystemInformationLength >= sizeof(SystemKernelDebuggerInfo)) {
        // VMP loader.cc L1854-1859：NT_SUCCESS && DebuggerEnabled && !DebuggerNotPresent ⇒ 判调试器
        auto* kd = static_cast<SystemKernelDebuggerInfo*>(SystemInformation);
        kd->KernelDebuggerEnabled = FALSE;
        kd->KernelDebuggerNotPresent = TRUE;
        return st;
    }
    if (SystemInformationClass == kSystemFirmwareTableInformation && g_cfg.firmwareSanitize) {
        // SYSTEM_FIRMWARE_TABLE_INFORMATION { ULONG ProviderSignature; ULONG TableID;
        //   ULONG TableBufferLength; UCHAR TableBuffer[]; } —— 壳直调 ntdll 读固件表
        //   （RSMB / ACPI）时绕过 kernel32 的 GetSystemFirmwareTable，这里补上同一套消毒
        if (SystemInformationLength >= 12) {
            ULONG tblLen = 0;
            memcpy(&tblLen, static_cast<BYTE*>(SystemInformation) + 8, sizeof(tblLen));
            if (tblLen > 0 && tblLen <= SystemInformationLength - 12) {
                ApplyReplacementsInBuffer(static_cast<char*>(SystemInformation) + 12, tblLen);
            }
        }
        return st;
    }
    if (SystemInformationClass == kSystemProcessInformation && g_cfg.processHide) {
        FilterProcessList(static_cast<BYTE*>(SystemInformation), SystemInformationLength, ReturnLength);
    } else if (SystemInformationClass == kSystemModuleInformation && g_cfg.driverHide) {
        FilterModuleList(static_cast<BYTE*>(SystemInformation), SystemInformationLength, ReturnLength);
    }
    return st;
}

// ---------------------------------------------------------------------------
// NtQueryInformationProcess：反调试（调试类查询一律返回「未调试」）
// ---------------------------------------------------------------------------

constexpr ULONG kProcessDebugPort = 7;
constexpr ULONG kProcessDebugObjectHandle = 30;
constexpr ULONG kProcessDebugFlags = 31;
constexpr ULONG kProcessBasicInformation = 0;

struct NtProcessBasicInfo {
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

DWORD ExplorerShellPid()
{
    static DWORD cached = 0;
    if (cached == 0) {
        HWND hwnd = GetShellWindow();
        if (!hwnd) {
            hwnd = FindWindowW(L"Shell_TrayWnd", nullptr);
        }
        if (hwnd) {
            DWORD pid = 0;
            GetWindowThreadProcessId(hwnd, &pid);
            if (pid) {
                cached = pid;
            }
        }
    }
    return cached;
}

NTSTATUS NTAPI NtQueryInformationProcess_Hook(HANDLE ProcessHandle, ULONG ProcessInformationClass,
    PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength)
{
    if (InHookNow()) {
        return pNtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
    }
    HookGuard guard;
    // 父进程伪装成 explorer.exe（al-khaser ParentProcess 直接读 PEB 的父 PID 再比对
    // 父进程映像路径；调试器 / 注入器拉起的进程父进程不是 shell）。只改当前进程的。
    if (g_cfg.antiDebug && ProcessInformationClass == kProcessBasicInformation &&
        ProcessInformation && ProcessInformationLength >= sizeof(NtProcessBasicInfo) &&
        ProcessHandle == GetCurrentProcess()) {
        const NTSTATUS st = pNtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
        if (st >= 0) {
            const DWORD ppid = ExplorerShellPid();
            if (ppid) {
                reinterpret_cast<NtProcessBasicInfo*>(ProcessInformation)->InheritedFromUniqueProcessId = ppid;
            }
        }
        return st;
    }
    if (g_cfg.antiDebug && ProcessInformation) {
        if (ProcessInformationClass == kProcessDebugPort && ProcessInformationLength >= sizeof(ULONG_PTR)) {
            *reinterpret_cast<ULONG_PTR*>(ProcessInformation) = 0;
            if (ReturnLength) {
                *ReturnLength = sizeof(ULONG_PTR);
            }
            return 0;
        }
        if (ProcessInformationClass == kProcessDebugObjectHandle && ProcessInformationLength >= sizeof(HANDLE)) {
            *reinterpret_cast<HANDLE*>(ProcessInformation) = nullptr;
            if (ReturnLength) {
                *ReturnLength = sizeof(HANDLE);
            }
            return kStPortNotSet; // STATUS_PORT_NOT_SET = 没有调试对象
        }
        if (ProcessInformationClass == kProcessDebugFlags && ProcessInformationLength >= sizeof(ULONG)) {
            *reinterpret_cast<ULONG*>(ProcessInformation) = 1; // 1 = 未被调试
            if (ReturnLength) {
                *ReturnLength = sizeof(ULONG);
            }
            return 0;
        }
    }
    return pNtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
}

// ---------------------------------------------------------------------------
// 反调试的通用补面（各家壳都会用的几条）
// ---------------------------------------------------------------------------

constexpr ULONG kThreadHideFromDebugger = 17;

NTSTATUS NTAPI NtQueryInformationThread_Hook(HANDLE ThreadHandle, ULONG ThreadInformationClass,
    PVOID ThreadInformation, ULONG ThreadInformationLength, PULONG ReturnLength)
{
    // ThreadHideFromDebugger 的查询必须照实返回内核状态（且长度/对齐检查也得由内核做）：
    // 伪装成「永远 FALSE」会被 al-khaser 当成坏 hook 抓出来（它先调
    // NtSetInformationThread 藏线程，再查该线程应为 TRUE；还给错长度/错对齐的指针看返回码）。
    // 真正的调用方自己 Set 之后查到 TRUE 是正常 OS 语义，不需要压。
    return pNtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);
}

NTSTATUS NTAPI NtYieldExecution_Hook()
{
    if (g_cfg.antiDebug) {
        // al-khaser 连续调 32 次，统计「返回值 != STATUS_NO_YIELD_PERFORMED」的次数，
        // 超过 3 次就判被调试。返回 STATUS_NO_YIELD_PERFORMED(0x40000024) 让它一次都不计。
        return 0x40000024L;
    }
    return pNtYieldExecution();
}

NTSTATUS NTAPI NtSystemDebugControl_Hook(ULONG ControlCode, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength)
{
    if (InHookNow()) {
        return pNtSystemDebugControl(ControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, ReturnLength);
    }
    HookGuard guard;
    // 没有内核调试器时该调用本就返回 STATUS_DEBUGGER_INACTIVE；
    // 反调试代码拿它当「有没有内核调试器」的探针，这里钉死同一个值。
    if (g_cfg.antiDebug) {
        if (ReturnLength) {
            *ReturnLength = 0;
        }
        return kStDebuggerInactive;
    }
    return pNtSystemDebugControl(ControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, ReturnLength);
}

// ---------------------------------------------------------------------------
// CPUID 持续拦截的三个通知点（不是检测面，是给 hooks_cpuid.cpp 喂「新代码页」）
//
// 一次性扫描只能盖住注入时已经存在的代码。壳 / JIT 把代码解密到 RW 页后
// 调 NtProtectVirtualMemory 改成 RX（或者直接 VirtualAlloc RWX 再往里写，
// 或者映射一个 SEC_IMAGE 节进来），这些页里的 CPUID 必须补上，否则 VMP 那种
// 「运行时解密一段含 CPUID 的代码」照样能读到真值。
// 这里只负责通知，扫描 / 补丁全在 hooks_cpuid.cpp 的 worker 里。
// ---------------------------------------------------------------------------

NTSTATUS NTAPI NtProtectVirtualMemory_Hook(HANDLE ProcessHandle, PVOID* BaseAddress,
    PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect)
{
    if (InHookNow()) {
        return pNtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
    }
    HookGuard guard;
    const NTSTATUS st = pNtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
    if (st >= 0 && BaseAddress && RegionSize) {
        // 内核会把 BaseAddress / RegionSize 改成页对齐后的实际范围，读出来才对
        CpuidNotifyExecutableRegion(*BaseAddress, *RegionSize, NewProtect, /*wake=*/true);
    }
    return st;
}

NTSTATUS NTAPI NtAllocateVirtualMemory_Hook(HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits,
    PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect)
{
    if (InHookNow()) {
        return pNtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);
    }
    HookGuard guard;
    const NTSTATUS st = pNtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);
    if (st >= 0 && BaseAddress && RegionSize) {
        // 刚分配的页是空的，别立刻唤醒 worker 去扫（会和目标线程写代码/注册 VEH 抢跑）；
        // 入队 + 热区轮询 / NtFlushInstructionCache 同步扫兜底
        CpuidNotifyExecutableRegion(*BaseAddress, *RegionSize, Protect, /*wake=*/false);
    }
    return st;
}

// 注入之后才 LoadLibrary / 映射进来的模块（SEC_IMAGE 的节）也走这里 ——
// 它们的代码页在注入时还不存在，同样要靠持续拦截补 CPUID
NTSTATUS NTAPI NtMapViewOfSection_Hook(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress,
    ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize,
    ULONG InheritDisposition, ULONG AllocationType, ULONG Win32Protect)
{
    if (InHookNow()) {
        return pNtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize,
            SectionOffset, ViewSize, InheritDisposition, AllocationType, Win32Protect);
    }
    HookGuard guard;
    const NTSTATUS st = pNtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize,
        SectionOffset, ViewSize, InheritDisposition, AllocationType, Win32Protect);
    if (st >= 0 && BaseAddress && ViewSize) {
        CpuidNotifyExecutableRegion(*BaseAddress, *ViewSize, Win32Protect, /*wake=*/true);
    }
    return st;
}

// 目标往可执行页写完代码后刷新指令缓存（壳解密 / JIT 收尾）⇒ 同步扫一遍该区域，
// 不等 worker 的 120ms 热区轮询（代码写完到跳过去执行只隔几微秒，轮询必输）
NTSTATUS NTAPI NtFlushInstructionCache_Hook(HANDLE ProcessHandle, PVOID BaseAddress, SIZE_T Length)
{
    if (InHookNow()) {
        return pNtFlushInstructionCache(ProcessHandle, BaseAddress, Length);
    }
    HookGuard guard;
    const NTSTATUS st = pNtFlushInstructionCache(ProcessHandle, BaseAddress, Length);
    if (st >= 0 && BaseAddress && Length) {
        CpuidScanRegionNow(BaseAddress, Length);
    }
    return st;
}

// ---------------------------------------------------------------------------
// 系统电源能力：VM 常报「只有 S1 + S5、没有 S3/S4/HiberFile」的虚拟机模式。
// VMAware POWER_CAPABILITIES 据此判 VM；真实笔记本/台式机都有 S3 和 S4。
// ---------------------------------------------------------------------------
NTSTATUS NTAPI NtPowerInformation_Hook(ULONG InformationLevel, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength)
{
    if (InHookNow()) {
        return pNtPowerInformation(InformationLevel, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);
    }
    HookGuard guard;
    const NTSTATUS st = pNtPowerInformation(InformationLevel, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);
    if (st >= 0 && g_cfg.cpuidHide && OutputBuffer && InformationLevel == SystemPowerCapabilities &&
        OutputBufferLength >= sizeof(SYSTEM_POWER_CAPABILITIES)) {
        auto* caps = static_cast<SYSTEM_POWER_CAPABILITIES*>(OutputBuffer);
        caps->SystemS3 = TRUE;
        caps->SystemS4 = TRUE;
        caps->HiberFilePresent = TRUE;
    }
    return st;
}

// ---------------------------------------------------------------------------
// 内核对象目录：Hyper-V 相关设备 \Device\VmGenerationCounter / VmGid 会被
// VMAware KERNEL_OBJECTS 枚举到。NtQueryDirectoryObject 每次只返回一条时
// 把命中项跳过，继续取下一条，直到拿到非虚拟对象。
// ---------------------------------------------------------------------------
struct ObjectDirectoryInfo {
    NtUnicodeString Name;
    NtUnicodeString TypeName;
};

bool IsHiddenKernelObjectName(const BYTE* buf, ULONG len, const NtUnicodeString* name)
{
    if (!name || !name->Buffer || name->Length == 0 || (name->Length & 1)) {
        return false;
    }
    const BYTE* p = reinterpret_cast<const BYTE*>(name->Buffer);
    if (p < buf + sizeof(ObjectDirectoryInfo) || p + name->Length > buf + len) {
        return false; // 指针不在返回缓冲区内，别跟着读
    }
    const size_t n = name->Length / sizeof(wchar_t);
    static const wchar_t* const kHidden[] = {
        L"VmGenerationCounter", L"VmGid", L"VmHostEntropy", L"VmBus",
        // Hyper-V 相关（al-khaser 查 \GLOBAL?? 和 \Driver 里的这些名字）
        L"VDRVROOT", L"VMBusHID", L"vmbus", L"vmgid", L"IndirectKmd",
        L"HyperVideo", L"hyperkbd",
    };
    for (const wchar_t* h : kHidden) {
        if (n == wcslen(h) && _wcsnicmp(name->Buffer, h, n) == 0) {
            return true;
        }
    }
    // VMBUS#... 这类带实例后缀的全局符号链接
    if (n >= 6 && _wcsnicmp(name->Buffer, L"VMBUS#", 6) == 0) {
        return true;
    }
    return false;
}

NTSTATUS NTAPI NtQueryDirectoryObject_Hook(HANDLE DirectoryHandle, PVOID Buffer, ULONG BufferLength,
    BOOLEAN ReturnSingleEntry, BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength)
{
    if (InHookNow()) {
        return pNtQueryDirectoryObject(DirectoryHandle, Buffer, BufferLength, ReturnSingleEntry, RestartScan, Context, ReturnLength);
    }
    HookGuard guard;
    if (!g_cfg.ntdllHook || !g_cfg.cpuidHide || !ReturnSingleEntry || !Buffer || !Context ||
        BufferLength < sizeof(ObjectDirectoryInfo)) {
        return pNtQueryDirectoryObject(DirectoryHandle, Buffer, BufferLength, ReturnSingleEntry, RestartScan, Context, ReturnLength);
    }
    for (int attempt = 0; attempt < 64; ++attempt) {
        const BOOLEAN restart = (attempt == 0) ? RestartScan : FALSE;
        const NTSTATUS st = pNtQueryDirectoryObject(DirectoryHandle, Buffer, BufferLength, TRUE, restart, Context, ReturnLength);
        if (st < 0) {
            return st;
        }
        const auto* info = static_cast<const ObjectDirectoryInfo*>(Buffer);
        if (!IsHiddenKernelObjectName(static_cast<const BYTE*>(Buffer), BufferLength, &info->Name)) {
            return st;
        }
    }
    return kStNoMoreEntries;
}

// ---------------------------------------------------------------------------
// 计时侧：ZwRaiseException 前忙等一小段。
// VMAware TIMER 用「#DB 延迟 / ZwRaiseException 延迟」比值判 VM（阈值 2.5）：
// 真机 ~2.0；VM 里 #DB 被虚拟化放大，比值天生 2.6 左右、贴着阈值。这里在单步
// 异常真正进内核之前先烧掉 raiseDelayCycles 个 TSC 周期，把分母拉大。只对
// EXCEPTION_SINGLE_STEP 生效，其他 RaiseException 调用完全不受影响。
// ---------------------------------------------------------------------------
NTSTATUS NTAPI ZwRaiseException_Hook(PEXCEPTION_RECORD er, PCONTEXT ctx, BOOLEAN firstChance)
{
    if (g_cfg.raiseDelayCycles && er && er->ExceptionCode == 0x80000004u /* EXCEPTION_SINGLE_STEP */) {
        const unsigned long long start = __rdtsc();
        while (__rdtsc() - start < g_cfg.raiseDelayCycles) {
            _mm_pause();
        }
    }
    return pZwRaiseException(er, ctx, firstChance);
}

} // namespace

int InstallNtdllHooks()
{
    const int before = g_hookCount;

    if (g_tlsInHook == TLS_OUT_OF_INDEXES) {
        const DWORD idx = TlsAlloc();
        if (idx != TLS_OUT_OF_INDEXES) {
            InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&g_tlsInHook),
                static_cast<LONG>(idx), static_cast<LONG>(TLS_OUT_OF_INDEXES));
        }
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        LogLine(L"[ntdll] ntdll.dll not loaded");
        return 0;
    }

    if (g_cfg.ntdllHook) {
        // 路径解析 / 值替换辅助用原函数，不要被自己的 hook 影响
        pNtQueryKey = reinterpret_cast<NtQueryKey_t>(GetProcAddress(ntdll, "NtQueryKey"));

        QueueHook("ntdll.dll", "NtOpenKey", reinterpret_cast<LPVOID>(NtOpenKey_Hook), reinterpret_cast<LPVOID*>(&pNtOpenKey));
        QueueHook("ntdll.dll", "NtOpenKeyEx", reinterpret_cast<LPVOID>(NtOpenKeyEx_Hook), reinterpret_cast<LPVOID*>(&pNtOpenKeyEx));
        QueueHook("ntdll.dll", "NtCreateKey", reinterpret_cast<LPVOID>(NtCreateKey_Hook), reinterpret_cast<LPVOID*>(&pNtCreateKey));
        QueueHook("ntdll.dll", "NtQueryValueKey", reinterpret_cast<LPVOID>(NtQueryValueKey_Hook), reinterpret_cast<LPVOID*>(&pNtQueryValueKey));
        QueueHook("ntdll.dll", "NtEnumerateKey", reinterpret_cast<LPVOID>(NtEnumerateKey_Hook), reinterpret_cast<LPVOID*>(&pNtEnumerateKey));
        QueueHook("ntdll.dll", "NtEnumerateValueKey", reinterpret_cast<LPVOID>(NtEnumerateValueKey_Hook), reinterpret_cast<LPVOID*>(&pNtEnumerateValueKey));
        QueueHook("ntdll.dll", "NtCreateFile", reinterpret_cast<LPVOID>(NtCreateFile_Hook), reinterpret_cast<LPVOID*>(&pNtCreateFile));
        QueueHook("ntdll.dll", "NtOpenFile", reinterpret_cast<LPVOID>(NtOpenFile_Hook), reinterpret_cast<LPVOID*>(&pNtOpenFile));
        QueueHook("ntdll.dll", "NtQueryAttributesFile", reinterpret_cast<LPVOID>(NtQueryAttributesFile_Hook), reinterpret_cast<LPVOID*>(&pNtQueryAttributesFile));
        QueueHook("ntdll.dll", "NtDeviceIoControlFile", reinterpret_cast<LPVOID>(NtDeviceIoControlFile_Hook), reinterpret_cast<LPVOID*>(&pNtDeviceIoControlFile));
        QueueHook("ntdll.dll", "NtQuerySystemInformation", reinterpret_cast<LPVOID>(NtQuerySystemInformation_Hook), reinterpret_cast<LPVOID*>(&pNtQuerySystemInformation));
        QueueHook("ntdll.dll", "NtPowerInformation", reinterpret_cast<LPVOID>(NtPowerInformation_Hook), reinterpret_cast<LPVOID*>(&pNtPowerInformation));
        QueueHook("ntdll.dll", "NtQueryDirectoryObject", reinterpret_cast<LPVOID>(NtQueryDirectoryObject_Hook), reinterpret_cast<LPVOID*>(&pNtQueryDirectoryObject));
        if (g_cfg.antiDebug) {
            QueueHook("ntdll.dll", "NtQueryInformationProcess", reinterpret_cast<LPVOID>(NtQueryInformationProcess_Hook), reinterpret_cast<LPVOID*>(&pNtQueryInformationProcess));
            QueueHook("ntdll.dll", "NtQueryInformationThread", reinterpret_cast<LPVOID>(NtQueryInformationThread_Hook), reinterpret_cast<LPVOID*>(&pNtQueryInformationThread));
            QueueHook("ntdll.dll", "NtYieldExecution", reinterpret_cast<LPVOID>(NtYieldExecution_Hook), reinterpret_cast<LPVOID*>(&pNtYieldExecution));
            QueueHook("ntdll.dll", "NtSystemDebugControl", reinterpret_cast<LPVOID>(NtSystemDebugControl_Hook), reinterpret_cast<LPVOID*>(&pNtSystemDebugControl));
        }
    }

    // CPUID 持续拦截：这几个 hook 不看 ntdll_hook 开关（它是 CPUID 的策略），
    // 只看 cpuid_continuous + CPUID 拦截是否开着
    if (g_cfg.cpuidContinuous && CpuidInterceptEnabled()) {
        QueueHook("ntdll.dll", "NtProtectVirtualMemory", reinterpret_cast<LPVOID>(NtProtectVirtualMemory_Hook), reinterpret_cast<LPVOID*>(&pNtProtectVirtualMemory));
        QueueHook("ntdll.dll", "NtAllocateVirtualMemory", reinterpret_cast<LPVOID>(NtAllocateVirtualMemory_Hook), reinterpret_cast<LPVOID*>(&pNtAllocateVirtualMemory));
        QueueHook("ntdll.dll", "NtMapViewOfSection", reinterpret_cast<LPVOID>(NtMapViewOfSection_Hook), reinterpret_cast<LPVOID*>(&pNtMapViewOfSection));
        QueueHook("ntdll.dll", "NtFlushInstructionCache", reinterpret_cast<LPVOID>(NtFlushInstructionCache_Hook), reinterpret_cast<LPVOID*>(&pNtFlushInstructionCache));
    }

    // 计时侧：给单步异常的 ZwRaiseException 加一点忙等（压 #DB/api 延迟比）。
    // 和 ntdll_hook 开关无关，由 exception_delay_cycles 单独控制（0 = 关）
    if (g_cfg.raiseDelayCycles > 0) {
        QueueHook("ntdll.dll", "ZwRaiseException", reinterpret_cast<LPVOID>(ZwRaiseException_Hook),
            reinterpret_cast<LPVOID*>(&pZwRaiseException));
    }

    return g_hookCount - before;
}

} // namespace Antivm
