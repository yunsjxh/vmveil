//
// hooks_file.cpp —— 文件 / 设备 / 存储描述符侧的虚拟机痕迹隐藏。
//
// 覆盖：
//   · 设备对象：\\.\VBox*、\\.\pipe\VBox*、\\.\vmci、\\.\vmware*、\\.\hgfs、\\.\vsock …
//   · 驱动 / 安装目录：VBoxGuest.sys、vmhgfs.sys、viostor.sys、VMware Tools 目录 …
//   · CreateFile / GetFileAttributes / GetFileAttributesEx / FindFirstFile*
//   · DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY)：把 STORAGE_DEVICE_DESCRIPTOR
//     里的 VendorId / ProductId（"VBOX HARDDISK"、"VMware Virtual disk"）原地改写。
//
// ★ 只按「路径」判，不碰句柄；路径匹配前统一转小写、把 '/' 归一成 '\'、
//   去掉 \\?\ 与 \??\ 前缀（否则 \\?\C:\...\VBoxGuest.sys 会漏）。
//

#include "antivm_common.h"
#include <winioctl.h>

namespace Antivm {
namespace {

typedef HANDLE(WINAPI* CreateFileW_t)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef HANDLE(WINAPI* CreateFileA_t)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef DWORD(WINAPI* GetFileAttributesW_t)(LPCWSTR);
typedef DWORD(WINAPI* GetFileAttributesA_t)(LPCSTR);
typedef BOOL(WINAPI* GetFileAttributesExW_t)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
typedef BOOL(WINAPI* GetFileAttributesExA_t)(LPCSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
typedef HANDLE(WINAPI* FindFirstFileW_t)(LPCWSTR, LPWIN32_FIND_DATAW);
typedef HANDLE(WINAPI* FindFirstFileA_t)(LPCSTR, LPWIN32_FIND_DATAA);
typedef HANDLE(WINAPI* FindFirstFileExW_t)(LPCWSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD);
typedef BOOL(WINAPI* DeviceIoControl_t)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);

CreateFileW_t pCreateFileW = nullptr;
CreateFileA_t pCreateFileA = nullptr;
GetFileAttributesW_t pGetFileAttributesW = nullptr;
GetFileAttributesA_t pGetFileAttributesA = nullptr;
GetFileAttributesExW_t pGetFileAttributesExW = nullptr;
GetFileAttributesExA_t pGetFileAttributesExA = nullptr;
FindFirstFileW_t pFindFirstFileW = nullptr;
FindFirstFileA_t pFindFirstFileA = nullptr;
FindFirstFileExW_t pFindFirstFileExW = nullptr;
DeviceIoControl_t pDeviceIoControl = nullptr;

// ---------------------------------------------------------------------------
// 路径归一化
// ---------------------------------------------------------------------------

std::wstring NormalizePathForMatch(const wchar_t* path)
{
    if (!path) {
        return L"";
    }
    std::wstring s(path);
    for (auto& c : s) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c + 32);
        } else if (c == L'/') {
            c = L'\\';
        }
    }
    if (s.rfind(L"\\\\?\\", 0) == 0) {
        s.erase(0, 4);
        // \\?\UNC\server\share -> \\server\share（不关心，直接保留剩余部分做匹配）
    } else if (s.rfind(L"\\??\\", 0) == 0) {
        s.erase(0, 4);
    }
    return s;
}

// ---------------------------------------------------------------------------
// 判据
// ---------------------------------------------------------------------------

bool IsVmDevicePathLower(const std::wstring& lower)
{
    static const wchar_t* kPrefixes[] = {
        L"\\\\.\\vbox", L"\\\\.\\pipe\\vbox", L"\\\\.\\vmci", L"\\\\.\\vmware",
        L"\\\\.\\vmx", L"\\\\.\\hgfs", L"\\\\.\\vsock", L"\\\\.\\vmtools",
        L"\\\\.\\vgauth", L"\\\\.\\qemu", L"\\\\.\\virtio", L"\\\\.\\vioser",
        L"\\\\.\\vdagent", L"\\\\.\\global\\vbox", L"\\\\.\\global\\vmware",
        L"\\\\.\\global\\vmci", L"\\\\.\\global\\hgfs",
    };
    for (const wchar_t* p : kPrefixes) {
        if (lower.rfind(p, 0) == 0) {
            return true;
        }
    }
    return false;
}

const wchar_t* const kDriverFiles[] = {
    L"vboxguest.sys", L"vboxsf.sys", L"vboxmouse.sys", L"vboxvideo.sys", L"vboxwddm.sys",
    L"vboxusb.sys", L"vboxusbmon.sys", L"vboxdrv.sys", L"vboxnetlwf.sys", L"vboxnetadp.sys",
    L"vboxnetadp6.sys", L"vboxmrxnp.sys",
    L"vmmouse.sys", L"vmhgfs.sys", L"vmci.sys", L"vsock.sys", L"vmx86.sys", L"vm3dmp.sys",
    L"vm3dmp_loader.sys", L"vmusb.sys", L"vmusbmouse.sys", L"vmgencounter.sys",
    L"vmrawdsk.sys", L"vmmemctl.sys", L"vmstorfl.sys", L"vms3cap.sys", L"vmgid.sys", L"vmnet.sys",
    L"vmnetadapter.sys", L"vmnetbridge.sys", L"vnetwfp.sys",
    L"vioscsi.sys", L"viostor.sys", L"vioserial.sys", L"vioser.sys", L"netkvm.sys",
    L"balloon.sys", L"pvpanic.sys", L"viogpudo.sys", L"vioinput.sys", L"viorng.sys",
    L"viofs.sys", L"viomem.sys", L"qemufwcfg.sys", L"qxl.sys", L"vdagent.sys",
};

const wchar_t* const kDirMarkers[] = {
    L"\\drivers\\vbox\\", L"\\drivers\\vmware\\", L"\\drivers\\virtio\\",
    L"\\program files\\oracle\\virtualbox guest additions\\",
    L"\\program files (x86)\\oracle\\virtualbox guest additions\\",
    L"\\program files\\vmware\\", L"\\program files (x86)\\vmware\\",
    L"\\programdata\\vmware\\", L"\\programdata\\oracle\\virtualbox guest additions\\",
    L"\\windows\\system32\\drivers\\etc\\vbox",
};

bool IsVmDriverPathLower(const std::wstring& lower)
{
    // 基名匹配（不管在哪个目录）
    const size_t pos = lower.find_last_of(L"\\");
    const std::wstring base = (pos == std::wstring::npos) ? lower : lower.substr(pos + 1);
    if (IsVmDriverFileNameLower(base)) {
        return true;
    }
    for (const wchar_t* d : kDirMarkers) {
        if (lower.find(d) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

bool BlockedByPath(const wchar_t* path)
{
    const std::wstring lower = NormalizePathForMatch(path);
    if (lower.empty()) {
        return false;
    }
    if (g_cfg.fileHideDevices && IsVmDevicePathLower(lower)) {
        return true;
    }
    if (g_cfg.fileHideDrivers && IsVmDriverPathLower(lower)) {
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// 存储描述符
// ---------------------------------------------------------------------------

void SanitizeStorageDescriptor(BYTE* out, DWORD outBytes)
{
    if (!out || outBytes < 32) {
        return;
    }
    auto* d = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(out);
    // 结构体自报 Size 更可靠；异常值就按调用方给的输出长度算
    if (d->Size >= 32 && d->Size <= outBytes) {
        outBytes = d->Size;
    }

    const DWORD offsets[4] = {
        d->VendorIdOffset, d->ProductIdOffset, d->ProductRevisionOffset, d->SerialNumberOffset
    };
    for (DWORD off : offsets) {
        if (off == 0 || off >= outBytes) {
            continue;
        }
        char* s = reinterpret_cast<char*>(out) + off;
        const size_t maxLen = outBytes - off;
        const size_t len = strnlen(s, maxLen);
        if (len) {
            ApplyReplacementsInBuffer(s, len); // 等长替换，NUL 位置不变
        }
    }
}

// ---------------------------------------------------------------------------
// Hook 实现
// ---------------------------------------------------------------------------

HANDLE WINAPI CreateFileW_Hook(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    if (BlockedByPath(lpFileName)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return pCreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
        dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

HANDLE WINAPI CreateFileA_Hook(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    const std::wstring w = WidenAnsi(lpFileName);
    if (BlockedByPath(w.c_str())) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return pCreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
        dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

DWORD WINAPI GetFileAttributesW_Hook(LPCWSTR lpFileName)
{
    if (BlockedByPath(lpFileName)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    }
    return pGetFileAttributesW(lpFileName);
}

DWORD WINAPI GetFileAttributesA_Hook(LPCSTR lpFileName)
{
    const std::wstring w = WidenAnsi(lpFileName);
    if (BlockedByPath(w.c_str())) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    }
    return pGetFileAttributesA(lpFileName);
}

BOOL WINAPI GetFileAttributesExW_Hook(LPCWSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation)
{
    if (BlockedByPath(lpFileName)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    return pGetFileAttributesExW(lpFileName, fInfoLevelId, lpFileInformation);
}

BOOL WINAPI GetFileAttributesExA_Hook(LPCSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation)
{
    const std::wstring w = WidenAnsi(lpFileName);
    if (BlockedByPath(w.c_str())) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    return pGetFileAttributesExA(lpFileName, fInfoLevelId, lpFileInformation);
}

HANDLE WINAPI FindFirstFileW_Hook(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData)
{
    if (BlockedByPath(lpFileName)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return pFindFirstFileW(lpFileName, lpFindFileData);
}

HANDLE WINAPI FindFirstFileA_Hook(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData)
{
    const std::wstring w = WidenAnsi(lpFileName);
    if (BlockedByPath(w.c_str())) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return pFindFirstFileA(lpFileName, lpFindFileData);
}

HANDLE WINAPI FindFirstFileExW_Hook(LPCWSTR lpFileName, FINDEX_INFO_LEVELS fInfoLevelId,
    LPVOID lpFindFileData, FINDEX_SEARCH_OPS fSearchOp, LPVOID lpSearchFilter, DWORD dwAdditionalFlags)
{
    if (BlockedByPath(lpFileName)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return pFindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
}

BOOL WINAPI DeviceIoControl_Hook(HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer,
    DWORD nInBufferSize, LPVOID lpOutBuffer, DWORD nOutBufferSize, LPDWORD lpBytesReturned,
    LPOVERLAPPED lpOverlapped)
{
    const BOOL ok = pDeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
        lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped);

    if (ok && g_cfg.deviceSanitizeStorage && lpOutBuffer &&
        dwIoControlCode == IOCTL_STORAGE_QUERY_PROPERTY &&
        lpInBuffer && nInBufferSize >= 8) {
        const auto* q = reinterpret_cast<const STORAGE_PROPERTY_QUERY*>(lpInBuffer);
        if (q->PropertyId == StorageDeviceProperty) {
            DWORD got = lpBytesReturned ? *lpBytesReturned : nOutBufferSize;
            if (got > nOutBufferSize) {
                got = nOutBufferSize;
            }
            SanitizeStorageDescriptor(static_cast<BYTE*>(lpOutBuffer), got);
        }
    }
    // Pafish：PhysicalDrive0 的 IOCTL_DISK_GET_LENGTH_INFO 容量 <=60GB 判沙箱/虚拟机
    if (ok && g_cfg.minDiskTotalGb > 0 && lpOutBuffer &&
        dwIoControlCode == IOCTL_DISK_GET_LENGTH_INFO &&
        nOutBufferSize >= sizeof(GET_LENGTH_INFORMATION)) {
        auto* li = reinterpret_cast<GET_LENGTH_INFORMATION*>(lpOutBuffer);
        const ULONGLONG minTotal = static_cast<ULONGLONG>(g_cfg.minDiskTotalGb) * 1024ULL * 1024ULL * 1024ULL;
        if (li->Length.QuadPart > 0 && li->Length.QuadPart < minTotal) {
            li->Length.QuadPart = minTotal;
        }
    }
    return ok;
}

} // namespace

// ★ 暴露给 hooks_ntdll.cpp：ntdll 层的 NtCreateFile/NtOpenFile/NtQueryAttributesFile 复用同一判据
bool IsVmPathBlockedW(const wchar_t* path)
{
    return BlockedByPath(path);
}

// ★ 暴露给 hooks_ntdll.cpp：NtDeviceIoControlFile 的 STORAGE_DEVICE_DESCRIPTOR 消毒
void SanitizeStorageDescriptorEx(BYTE* out, DWORD outBytes)
{
    SanitizeStorageDescriptor(out, outBytes);
}

bool IsVmDriverFileNameLower(const std::wstring& lowerBase)
{
    for (const wchar_t* f : kDriverFiles) {
        if (lowerBase == f) {
            return true;
        }
    }
    return false;
}

int InstallFileHooks()
{
    const int before = g_hookCount;

    QueueHook("kernel32.dll", "CreateFileW", reinterpret_cast<LPVOID>(CreateFileW_Hook), reinterpret_cast<LPVOID*>(&pCreateFileW));
    QueueHook("kernel32.dll", "CreateFileA", reinterpret_cast<LPVOID>(CreateFileA_Hook), reinterpret_cast<LPVOID*>(&pCreateFileA));
    QueueHook("kernel32.dll", "GetFileAttributesW", reinterpret_cast<LPVOID>(GetFileAttributesW_Hook), reinterpret_cast<LPVOID*>(&pGetFileAttributesW));
    QueueHook("kernel32.dll", "GetFileAttributesA", reinterpret_cast<LPVOID>(GetFileAttributesA_Hook), reinterpret_cast<LPVOID*>(&pGetFileAttributesA));
    QueueHook("kernel32.dll", "GetFileAttributesExW", reinterpret_cast<LPVOID>(GetFileAttributesExW_Hook), reinterpret_cast<LPVOID*>(&pGetFileAttributesExW));
    QueueHook("kernel32.dll", "GetFileAttributesExA", reinterpret_cast<LPVOID>(GetFileAttributesExA_Hook), reinterpret_cast<LPVOID*>(&pGetFileAttributesExA));
    QueueHook("kernel32.dll", "FindFirstFileW", reinterpret_cast<LPVOID>(FindFirstFileW_Hook), reinterpret_cast<LPVOID*>(&pFindFirstFileW));
    QueueHook("kernel32.dll", "FindFirstFileA", reinterpret_cast<LPVOID>(FindFirstFileA_Hook), reinterpret_cast<LPVOID*>(&pFindFirstFileA));
    QueueHook("kernel32.dll", "FindFirstFileExW", reinterpret_cast<LPVOID>(FindFirstFileExW_Hook), reinterpret_cast<LPVOID*>(&pFindFirstFileExW));
    QueueHook("kernel32.dll", "DeviceIoControl", reinterpret_cast<LPVOID>(DeviceIoControl_Hook), reinterpret_cast<LPVOID*>(&pDeviceIoControl));

    return g_hookCount - before;
}

} // namespace Antivm
