//
// hooks_wmi.cpp —— WMI 查询结果（Win32_BIOS / Win32_ComputerSystem …）里的虚拟机字符串消毒。
//
// 为什么不用 MinHook：WMI 返回的行对象是 fastprox.dll 里的 IWbemClassObject 实例，
// 读属性走它的 vtable（Get 在槽位 4）。vtable 在 DLL 只读数据里，不是函数入口，
// 挂不到；只能运行时改槽位：自己发一次最小 WMI 查询 → 拿到 IWbemClassObject* →
// 读它的 vtable → 把 Get 换成包装函数。同一进程的所有行对象共用这张表，改一次即可。
//
// 覆盖：SerialNumber / Manufacturer / Model / Caption / Name 等字符串属性，命中
// VM 关键字（VMware / VirtualBox / QEMU / innotek …）或 VEN_15AD 这类 PCI 厂商号就换掉。
//
// ★ 两个坑（wmi_probe3.exe 实测）：
//   1) patch 必须同步做完再放目标进程跑，否则和目标第一次 WMI 查询有竞态。
//   2) 必须把 fastprox.dll 钉住（GetModuleHandleExW PIN）：AntivmStart 跑在注入
//      线程的 COM 公寓里，该线程返回 → 公寓销毁 → fastprox 引用计数归零被卸载，
//      主线程查询 WMI 时又从磁盘重新映射回来（同基址），改过的 vtable 槽被原值覆盖。
//      用 PIN 之后模块不卸载，槽位才留得住（否则 wmi_probe3 仍读到 VMware-…）。
//
// ★ 只在自己的线程里 CoInitializeEx + CoSetProxyBlanket（不走进程级
//   CoInitializeSecurity，免得别人再调 CoInitializeSecurity 拿到 RPC_E_TOO_LATE）。
//

#include "antivm_common.h"
#include <objbase.h>
#include <wbemidl.h>
#include <string>

namespace Antivm {
namespace {

typedef HRESULT(STDMETHODCALLTYPE* WmiClassGet_t)(IWbemClassObject*, LPCWSTR, long, VARIANT*, CIMTYPE*, long*);

WmiClassGet_t g_realWmiGet = nullptr;
bool g_wmiPatched = false;

// 把字符串里所有 vmware/vbox/... 关键字替换成 repl（大小写不敏感，简单循环）
std::wstring ReplaceVmWords(const std::wstring& src)
{
    static const wchar_t* const kWords[] = {
        L"vmware", L"virtualbox", L"vbox", L"qemu", L"innotek", L"bochs",
        L"parallels", L"virtio", L"xen", L"kvm", L"hyper-v", L"microsoft hv",
    };
    std::wstring out = src;
    for (int guard = 0; guard < 8; ++guard) {
        std::wstring low = LowerW(out);
        size_t bestPos = std::wstring::npos;
        size_t bestLen = 0;
        for (const wchar_t* w : kWords) {
            const size_t p = low.find(w);
            if (p != std::wstring::npos && (bestPos == std::wstring::npos || p < bestPos)) {
                bestPos = p;
                bestLen = wcslen(w);
            }
        }
        if (bestPos == std::wstring::npos) {
            break;
        }
        out.replace(bestPos, bestLen, L"ASUS");
    }
    return out;
}

std::wstring PickWmiReplacement(const std::wstring& prop, const std::wstring& low, const std::wstring& orig)
{
    if (_wcsicmp(prop.c_str(), L"SerialNumber") == 0) {
        return L"5CD1234ABCD";
    }
    if (_wcsicmp(prop.c_str(), L"Manufacturer") == 0) {
        return g_cfg.biosManufacturer;
    }
    if (_wcsicmp(prop.c_str(), L"Model") == 0 || _wcsicmp(prop.c_str(), L"SystemFamily") == 0 ||
        _wcsicmp(prop.c_str(), L"SystemProductName") == 0) {
        return g_cfg.biosProduct;
    }
    if (low.find(L"pnpid") != std::wstring::npos || low.find(L"deviceid") != std::wstring::npos) {
        std::wstring out = orig;
        static const wchar_t* const kVen[] = { L"VEN_15AD", L"VEN_80EE", L"VEN_1234", L"VEN_1AF4", L"VEN_1414", L"VEN_5853" };
        std::wstring lowOut = LowerW(out);
        for (const wchar_t* v : kVen) {
            std::wstring lv = LowerW(v);
            size_t pos = 0;
            while ((pos = lowOut.find(lv, pos)) != std::wstring::npos) {
                out.replace(pos, lv.size(), L"VEN_8086");
                lowOut.replace(pos, lv.size(), L"ven_8086");
                pos += 8;
            }
        }
        if (out != orig) {
            return out;
        }
        return ReplaceVmWords(orig);
    }
    if (low.find(L"svga") != std::wstring::npos || low.find(L"video") != std::wstring::npos ||
        low.find(L"display") != std::wstring::npos || low.find(L"gpu") != std::wstring::npos) {
        return L"NVIDIA GeForce GTX 1660 SUPER";
    }
    if (low.find(L"disk") != std::wstring::npos || low.find(L"harddrive") != std::wstring::npos) {
        return g_cfg.diskEnum0.empty() ? L"ST1000DM010-2EP102" : g_cfg.diskEnum0;
    }
    if (low.find(L"network") != std::wstring::npos || low.find(L"ethernet") != std::wstring::npos ||
        low.find(L"vmxnet") != std::wstring::npos) {
        return L"Intel(R) Ethernet Connection I219-V";
    }
    if (low.find(L"platform") != std::wstring::npos || low.find(L"virtual") != std::wstring::npos) {
        return g_cfg.biosProduct;
    }
    return ReplaceVmWords(orig);
}

bool LooksVmWmiString(const std::wstring& low)
{
    if (IsVmKeywordW(low)) {
        return true;
    }
    static const wchar_t* const kVen[] = { L"ven_15ad", L"ven_80ee", L"ven_1234", L"ven_1af4", L"ven_1414", L"ven_5853" };
    for (const wchar_t* v : kVen) {
        if (low.find(v) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

void SanitizeWmiBstr(LPCWSTR prop, BSTR* bstr)
{
    if (!prop || !bstr || !*bstr) {
        return;
    }
    std::wstring s(*bstr);
    std::wstring low = LowerW(s);
    if (!LooksVmWmiString(low)) {
        return;
    }
    const std::wstring rep = PickWmiReplacement(prop, low, s);
    if (rep.empty() || rep == s) {
        return;
    }
    BSTR nb = SysAllocString(rep.c_str());
    if (nb) {
        SysFreeString(*bstr);
        *bstr = nb;
    }
}

HRESULT STDMETHODCALLTYPE WmiClassGet_Hook(IWbemClassObject* self, LPCWSTR name, long flags,
    VARIANT* val, CIMTYPE* type, long* flavor)
{
    const HRESULT hr = g_realWmiGet(self, name, flags, val, type, flavor);
    if (SUCCEEDED(hr) && g_cfg.wmiSpoof && val && name) {
        __try {
            if (val->vt == VT_BSTR) {
                SanitizeWmiBstr(name, &val->bstrVal);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    return hr;
}

} // namespace

// 同步执行：必须赶在 AntivmStart 返回（目标继续跑）之前把 vtable 改好。
void StartWmiSpoof()
{
    if (!g_cfg.wmiSpoof || g_wmiPatched) {
        return;
    }
    const HRESULT co = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool coInit = SUCCEEDED(co);
    if (!coInit && co != RPC_E_CHANGED_MODE) {
        LogLine(L"[wmi] CoInitializeEx failed hr=0x%lX", static_cast<unsigned long>(co));
        return;
    }

    IWbemLocator* loc = nullptr;
    IWbemServices* svc = nullptr;
    IEnumWbemClassObject* en = nullptr;
    BSTR ns = nullptr;
    BSTR lang = nullptr;
    BSTR q = nullptr;
    bool ok = false;

    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_IWbemLocator, reinterpret_cast<void**>(&loc));
    if (SUCCEEDED(hr) && loc) {
        ns = SysAllocString(L"\\\\.\\root\\cimv2");
        if (ns) {
            hr = loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0L, nullptr, nullptr, &svc);
        }
        if (SUCCEEDED(hr) && svc) {
            CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
            lang = SysAllocString(L"WQL");
            q = SysAllocString(L"SELECT SerialNumber FROM Win32_BIOS");
            if (lang && q) {
                hr = svc->ExecQuery(lang, q, WBEM_FLAG_BIDIRECTIONAL, nullptr, &en);
            }
        }
        if (SUCCEEDED(hr) && en) {
            IWbemClassObject* row = nullptr;
            ULONG u = 0;
            hr = en->Next(0xFFFFFFFFu, 1, &row, &u);
            if (SUCCEEDED(hr) && row && u == 1) {
                void** vt = *reinterpret_cast<void***>(row);
                if (vt && vt[4]) {
                    void* origGet = vt[4];
                    g_realWmiGet = reinterpret_cast<WmiClassGet_t>(origGet);
                    DWORD old = 0;
                    if (VirtualProtect(&vt[4], sizeof(void*), PAGE_READWRITE, &old)) {
                        vt[4] = reinterpret_cast<void*>(&WmiClassGet_Hook);
                        DWORD tmp = 0;
                        VirtualProtect(&vt[4], sizeof(void*), old, &tmp);
                        ok = true;
                    }
                    // ★ 钉住 fastprox.dll：AntivmStart 线程的 COM 公寓随线程退出销毁，
                    //   不钉的话 fastprox 会被卸载、主线程查询时重新映射、槽位被还原。
                    HMODULE pinned = nullptr;
                    GetModuleHandleExW(
                        GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                        reinterpret_cast<LPCWSTR>(origGet), &pinned);
                    LogLine(L"[wmi] IWbemClassObject::Get hooked orig=%p vt=%p fastprox=%p",
                        origGet, vt, pinned);
                }
                row->Release();
            }
        }
    }
    if (en) {
        en->Release();
    }
    if (svc) {
        svc->Release();
    }
    if (loc) {
        loc->Release();
    }
    if (ns) {
        SysFreeString(ns);
    }
    if (lang) {
        SysFreeString(lang);
    }
    if (q) {
        SysFreeString(q);
    }
    if (coInit) {
        CoUninitialize();
    }
    g_wmiPatched = ok;
    if (!ok) {
        LogLine(L"[wmi] vtable hook skipped (hr=0x%lX)", static_cast<unsigned long>(hr));
    }
}

} // namespace Antivm
