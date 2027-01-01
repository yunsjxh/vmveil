//
// hooks_network.cpp —— 网卡 MAC / 描述字符串侧的虚拟机痕迹隐藏。
//
// 虚拟机网卡的 OUI 是公开特征：
//   VMware 00:0C:29 / 00:50:56 / 00:05:69 / 00:1C:14
//   VirtualBox 08:00:27     QEMU/KVM 52:54:00     Hyper-V 00:15:5D
//   Parallels 00:1C:42      Xen 00:16:3E
// 这里在 GetAdaptersInfo / GetAdaptersAddresses 返回后原地改写：
//   · 命中虚拟 OUI 的网卡 → 换成真实 OUI（保留后 3 字节，避免多网卡撞 MAC）
//   · 配置了 mac= 则强制改写所有网卡（自检用）
//   · 描述里带 VMware / VirtualBox / Red Hat VirtIO 的 → 换成常见真实网卡名
//
// ★ 只改调用方给的缓冲区里的字段；不改链表 Next 指针、不改长度字段。
//

// ★ winsock2.h 必须在 windows.h 之前：iptypes.h 里 IP_ADAPTER_ADDRESSES 整块
//   被 `#ifdef _WINSOCK2API_` 包着，不先引 winsock2 就只剩 IP_ADAPTER_INFO。
#include <winsock2.h>
#include <ws2tcpip.h>

#include "antivm_common.h"
#include <iphlpapi.h>

namespace Antivm {
namespace {

typedef ULONG(WINAPI* GetAdaptersInfo_t)(PIP_ADAPTER_INFO, PULONG);
typedef ULONG(WINAPI* GetAdaptersAddresses_t)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);

GetAdaptersInfo_t pGetAdaptersInfo = nullptr;
GetAdaptersAddresses_t pGetAdaptersAddresses = nullptr;

constexpr char kGenericAdapterDesc[] = "Intel(R) Ethernet Connection I219-V";
constexpr wchar_t kGenericAdapterDescW[] = L"Intel(R) Ethernet Connection I219-V";

// 返回 true 表示要把 mac[0..5] 改写成 out
bool ComputeMac(const BYTE* mac, size_t len, BYTE out[6])
{
    if (g_cfg.forceMacValid) {
        memcpy(out, g_cfg.forceMacBytes, 6);
        return true;
    }
    if (g_cfg.networkFixOui && IsVmMac(mac, len)) {
        out[0] = 0x00;
        out[1] = 0x1B;
        out[2] = 0x21; // Intel OUI
        out[3] = (len > 3) ? mac[3] : 0x11;
        out[4] = (len > 4) ? mac[4] : 0x22;
        out[5] = (len > 5) ? mac[5] : 0x33;
        return true;
    }
    return false;
}

ULONG WINAPI GetAdaptersInfo_Hook(PIP_ADAPTER_INFO info, PULONG size)
{
    const ULONG rc = pGetAdaptersInfo(info, size);
    if (rc != ERROR_SUCCESS || !info) {
        return rc;
    }

    for (PIP_ADAPTER_INFO a = info; a; a = a->Next) {
        if (a->AddressLength >= 3 && a->AddressLength <= sizeof(a->Address)) {
            BYTE newMac[6] = {};
            if (ComputeMac(a->Address, a->AddressLength, newMac)) {
                const size_t n = (a->AddressLength < 6) ? a->AddressLength : 6;
                memcpy(a->Address, newMac, n);
            }
        }
        if (g_cfg.networkSanitizeDesc && a->Description[0]) {
            const std::wstring lower = LowerW(WidenAnsi(a->Description));
            if (IsVmKeywordW(lower)) {
                RewriteAnsiString(a->Description, sizeof(a->Description), kGenericAdapterDesc);
            }
        }
    }
    return rc;
}

ULONG WINAPI GetAdaptersAddresses_Hook(ULONG family, ULONG flags, PVOID reserved,
    PIP_ADAPTER_ADDRESSES addrs, PULONG size)
{
    const ULONG rc = pGetAdaptersAddresses(family, flags, reserved, addrs, size);
    if (rc != ERROR_SUCCESS || !addrs) {
        return rc;
    }

    for (PIP_ADAPTER_ADDRESSES a = addrs; a; a = a->Next) {
        if (a->PhysicalAddressLength >= 3 && a->PhysicalAddressLength <= sizeof(a->PhysicalAddress)) {
            BYTE newMac[6] = {};
            if (ComputeMac(a->PhysicalAddress, a->PhysicalAddressLength, newMac)) {
                const size_t n = (a->PhysicalAddressLength < 6) ? a->PhysicalAddressLength : 6;
                memcpy(a->PhysicalAddress, newMac, n);
            }
        }
        if (g_cfg.networkSanitizeDesc) {
            // Description / FriendlyName 是指向同一块返回缓冲区的指针：
            // 新串不比原串长才整串覆盖，否则只做等长关键字替换（不能改长度，否则越界）
            if (a->Description && a->Description[0] &&
                IsVmKeywordW(LowerW(a->Description))) {
                RewriteWideInPlace(a->Description, kGenericAdapterDescW);
            }
            if (a->FriendlyName && a->FriendlyName[0] &&
                IsVmKeywordW(LowerW(a->FriendlyName))) {
                RewriteWideInPlace(a->FriendlyName, kGenericAdapterDescW);
            }
        }
    }
    return rc;
}

} // namespace

int InstallNetworkHooks()
{
    const int before = g_hookCount;

    QueueHook("iphlpapi.dll", "GetAdaptersInfo", reinterpret_cast<LPVOID>(GetAdaptersInfo_Hook), reinterpret_cast<LPVOID*>(&pGetAdaptersInfo));
    QueueHook("iphlpapi.dll", "GetAdaptersAddresses", reinterpret_cast<LPVOID>(GetAdaptersAddresses_Hook), reinterpret_cast<LPVOID*>(&pGetAdaptersAddresses));

    return g_hookCount - before;
}

} // namespace Antivm
