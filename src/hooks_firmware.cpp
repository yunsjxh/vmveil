//
// hooks_firmware.cpp —— 固件表（SMBIOS / ACPI）内容消毒。
//
// 检测工具最常用的一招：
//   GetSystemFirmwareTable('RSMB', 0, ...) 读原始 SMBIOS 表，在字符串表里找
//   "VMware, Inc." / "VirtualBox" / "innotek GmbH" / "QEMU" / "BOCHS" / "Xen"。
//   或者用 EnumSystemFirmwareTables('ACPI', ...) 枚举 ACPI 表，再读表里的
//   OEMID（"VBOX__"、"VMWARE"）或 FACP 的 PM Profile。
//
// 这里不重建表结构，只做「等长原地替换」+ 几处 al-khaser 风格的补全：
//   · 字符串替换：把 VM 关键字换成真实厂商串（不足补空格），偏移全不动。
//   · ACPI：隐藏 WAET 表、补一张 WSMT 表；FACP 的 PM Profile 为 0 时改成 Desktop；
//     每张 ACPI 表尾部追加 Windows 实机 DSDT 常见的 PNP 设备标识串（检测工具会搜
//     这些串判断表是不是被裁剪过的虚拟机表）。
//

#include "antivm_common.h"
#include <vector>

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

constexpr DWORD Multichar(char a, char b, char c, char d)
{
    return (static_cast<DWORD>(static_cast<BYTE>(a)) << 24) |
        (static_cast<DWORD>(static_cast<BYTE>(b)) << 16) |
        (static_cast<DWORD>(static_cast<BYTE>(c)) << 8) |
        static_cast<DWORD>(static_cast<BYTE>(d));
}

constexpr DWORD kProviderAcpi = Multichar('A', 'C', 'P', 'I'); // 0x41435049
constexpr DWORD kTableFacp = FourCC('F', 'A', 'C', 'P');       // 0x50434146
constexpr DWORD kTableWsmt = FourCC('W', 'S', 'M', 'T');
constexpr DWORD kTableWaet = FourCC('W', 'A', 'E', 'T');

// 实机 ACPI 表里常见的 PNP 设备标识（检测工具逐表搜索，缺了就认为表被过度裁剪）
static const char kAcpiPnpBlock[] =
    "PNP0000\0PNP0C0C\0PNP0C0E\0PNP0C14\0PNP0D80\0";
constexpr UINT kAcpiPnpLen = 40;

// 合成的最小 WSMT 表（只要求非空、签名为 WSMT；其余字节留 0）
constexpr UINT kFakeWsmtSize = 0x40;

bool IsVmFirmwareSignature(DWORD id)
{
    return id == FourCC('V', 'B', 'O', 'X') ||
        id == FourCC('B', 'O', 'C', 'H') ||
        id == FourCC('Q', 'E', 'M', 'U') ||
        id == FourCC('V', 'M', 'W', ' ') ||
        id == FourCC('X', 'E', 'N', 'V');
}

void BuildFakeWsmt(BYTE* buf)
{
    memset(buf, 0, kFakeWsmtSize);
    memcpy(buf, "WSMT", 4);
    buf[8] = 1;                                        // Revision
    *reinterpret_cast<DWORD*>(buf + 4) = kFakeWsmtSize; // Length
}

UINT WINAPI GetSystemFirmwareTable_Hook(DWORD provider, DWORD tableId, PVOID buffer, DWORD bufferSize)
{
    const bool isAcpi = g_cfg.firmwareSanitize && provider == kProviderAcpi;
    const UINT n = pGetSystemFirmwareTable(provider, tableId, buffer, bufferSize);

    if (!isAcpi) {
        // 只有「缓冲区真的被填了」才消毒：n 是所需大小时缓冲区里没有数据
        if (buffer && n > 0 && n <= bufferSize && g_cfg.firmwareSanitize) {
            ApplyReplacementsInBuffer(static_cast<char*>(buffer), n);
        }
        return n;
    }

    const bool isWsmt = (tableId == kTableWsmt);
    const UINT baseN = n ? n : (isWsmt ? kFakeWsmtSize : 0);
    if (baseN == 0) {
        return n;
    }
    const UINT extra = kAcpiPnpLen;
    const UINT total = baseN + extra;

    // 问大小 / 缓冲区不够：返回补全后的总大小（不是 0，避免调用方误以为表不存在）
    if (!buffer) {
        return total;
    }
    if (n > bufferSize) {
        return total; // 真实表比调用方缓冲大
    }
    if (bufferSize < total) {
        // 先把真实表填进去（调用方会按返回值扩容再来一次）；WSMT 合成表此时不填
        return total;
    }

    BYTE* bytes = static_cast<BYTE*>(buffer);
    if (n == 0) {
        BuildFakeWsmt(bytes);
    } else {
        ApplyReplacementsInBuffer(reinterpret_cast<char*>(bytes), n);
    }
    if (tableId == kTableFacp && baseN > 45 && bytes[45] == 0) {
        bytes[45] = 1; // PM Profile: 0 (Unspecified, QEMU 硬编码) -> 1 (Desktop)
    }
    memcpy(bytes + baseN, kAcpiPnpBlock, extra);
    return total;
}

UINT WINAPI EnumSystemFirmwareTables_Hook(DWORD provider, PVOID buffer, DWORD bufferSize)
{
    const UINT n = pEnumSystemFirmwareTables(provider, buffer, bufferSize);
    if (!g_cfg.firmwareSanitize) {
        return n;
    }
    const bool isAcpi = (provider == kProviderAcpi);

    // ---- 非 ACPI（RSMB 等）：只过滤虚拟机表签名，沿用旧逻辑 ----
    if (!isAcpi) {
        if (n == 0) {
            return n;
        }
        if (!buffer) {
            if (n > 64 * sizeof(DWORD)) {
                return n;
            }
            DWORD tmp[64] = {};
            const UINT got = pEnumSystemFirmwareTables(provider, tmp, sizeof(tmp));
            if (got == 0 || got > sizeof(tmp)) {
                return n;
            }
            UINT kept = 0;
            for (UINT i = 0; i < got / sizeof(DWORD); ++i) {
                if (!IsVmFirmwareSignature(tmp[i])) {
                    ++kept;
                }
            }
            return kept * static_cast<UINT>(sizeof(DWORD));
        }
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

    // ---- ACPI：过滤 WAET + 保证列表里有 WSMT ----
    DWORD tmp[256] = {};
    const UINT rawBytes = pEnumSystemFirmwareTables(provider, tmp, sizeof(tmp));
    if (rawBytes == 0 || rawBytes > sizeof(tmp)) {
        return n; // 拿不到列表就原样返回
    }
    const UINT rawCount = rawBytes / static_cast<UINT>(sizeof(DWORD));
    DWORD outIds[257] = {};
    UINT outCount = 0;
    bool hasWsmt = false;
    for (UINT i = 0; i < rawCount; ++i) {
        const DWORD id = tmp[i];
        if (id == kTableWaet || IsVmFirmwareSignature(id)) {
            continue;
        }
        if (id == kTableWsmt) {
            hasWsmt = true;
        }
        outIds[outCount++] = id;
    }
    if (!hasWsmt && outCount < 257) {
        outIds[outCount++] = kTableWsmt;
    }
    const UINT outBytes = outCount * static_cast<UINT>(sizeof(DWORD));
    if (!buffer) {
        return outBytes;
    }
    if (bufferSize < outBytes) {
        return outBytes; // 所需大小；调用方应扩容重试
    }
    memcpy(buffer, outIds, outBytes);
    return outBytes;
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
