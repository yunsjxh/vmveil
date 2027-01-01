//
// hooks_firmware.cpp —— 固件表（SMBIOS / ACPI）内容消毒。
//
// 检测工具最常用的一招：
//   GetSystemFirmwareTable('RSMB', 0, ...) 读原始 SMBIOS 表，在字符串表里找
//   "VMware, Inc." / "VirtualBox" / "innotek GmbH" / "QEMU" / "BOCHS" / "Xen"。
//   或者用 EnumSystemFirmwareTables('ACPI', ...) 枚举 ACPI 表，再读表里的
//   OEMID（"VBOX__"、"VMWARE"）。
//
// 这里不重建表结构，只做「等长原地替换」：把 VM 关键字换成真实厂商串，
// 不足补空格。字符串表偏移 / 索引全都不动，表结构仍然合法。
//

#include "antivm_common.h"

namespace Antivm {
namespace {

typedef UINT(WINAPI* GetSystemFirmwareTable_t)(DWORD, DWORD, PVOID, DWORD);
typedef UINT(WINAPI* EnumSystemFirmwareTables_t)(DWORD, PVOID, DWORD);

GetSystemFirmwareTable_t pGetSystemFirmwareTable = nullptr;
EnumSystemFirmwareTables_t pEnumSystemFirmwareTables = nullptr;

constexpr DWORD FourCC(char a, char b, char c, char d)
{
    return static_cast<DWORD>(static_cast<BYTE>(a)) |
        (static_cast<DWORD>(static_cast<BYTE>(b)) << 8) |
        (static_cast<DWORD>(static_cast<BYTE>(c)) << 16) |
        (static_cast<DWORD>(static_cast<BYTE>(d)) << 24);
}

bool IsVmFirmwareSignature(DWORD id)
{
    return id == FourCC('V', 'B', 'O', 'X') ||
        id == FourCC('B', 'O', 'C', 'H') ||
        id == FourCC('Q', 'E', 'M', 'U') ||
        id == FourCC('V', 'M', 'W', ' ') ||
        id == FourCC('X', 'E', 'N', 'V');
}

UINT WINAPI GetSystemFirmwareTable_Hook(DWORD provider, DWORD tableId, PVOID buffer, DWORD bufferSize)
{
    const UINT n = pGetSystemFirmwareTable(provider, tableId, buffer, bufferSize);
    // 只有「缓冲区真的被填了」才消毒：n 是所需大小时缓冲区里没有数据
    if (buffer && n > 0 && n <= bufferSize && g_cfg.firmwareSanitize) {
        ApplyReplacementsInBuffer(static_cast<char*>(buffer), n);
    }
    return n;
}

UINT WINAPI EnumSystemFirmwareTables_Hook(DWORD provider, PVOID buffer, DWORD bufferSize)
{
    const UINT n = pEnumSystemFirmwareTables(provider, buffer, bufferSize);
    if (!g_cfg.firmwareSanitize || n == 0) {
        return n;
    }

    if (!buffer) {
        // 调用方在问「需要多大」：按过滤后的条数返回，避免它再分配大 buffer 后发现条数对不上
        if (n > 64) {
            return n;
        }
        DWORD tmp[64] = {};
        const UINT got = pEnumSystemFirmwareTables(provider, tmp, sizeof(tmp));
        if (got == 0 || got > 64) {
            return n;
        }
        UINT kept = 0;
        for (UINT i = 0; i < got; ++i) {
            if (!IsVmFirmwareSignature(tmp[i])) {
                ++kept;
            }
        }
        return kept * static_cast<UINT>(sizeof(DWORD));
    }

    // buffer 里是 n 字节的 DWORD 签名数组：原地过滤
    DWORD* ids = static_cast<DWORD*>(buffer);
    const UINT count = n / static_cast<UINT>(sizeof(DWORD));
    UINT out = 0;
    for (UINT i = 0; i < count; ++i) {
        if (!IsVmFirmwareSignature(ids[i])) {
            ids[out++] = ids[i];
        }
    }
    return out * static_cast<UINT>(sizeof(DWORD));
}

} // namespace

int InstallFirmwareHooks()
{
    const int before = g_hookCount;

    QueueHook("kernel32.dll", "GetSystemFirmwareTable",
        reinterpret_cast<LPVOID>(GetSystemFirmwareTable_Hook),
        reinterpret_cast<LPVOID*>(&pGetSystemFirmwareTable));
    QueueHook("kernel32.dll", "EnumSystemFirmwareTables",
        reinterpret_cast<LPVOID>(EnumSystemFirmwareTables_Hook),
        reinterpret_cast<LPVOID*>(&pEnumSystemFirmwareTables));

    return g_hookCount - before;
}

} // namespace Antivm
