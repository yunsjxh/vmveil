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

// ---- WMI 数值属性修正（al-khaser 的 WMI 检查用）----
// Win32_Processor.NumberOfCores 在 1 核虚机上 < 2 ⇒ 判虚拟机；Win32_LogicalDisk.Size
// < 80GB 也判虚拟机。GetSystemFirmwareTable 那些走别的 hook，这里只改 WMI 属性。
void FixWmiProp(LPCWSTR prop, VARIANT* val)
{
    if (!prop || !val) {
        return;
    }
    // NumberOfCores / NumberOfLogicalProcessors >= 2
    if (_wcsicmp(prop, L"NumberOfCores") == 0 || _wcsicmp(prop, L"NumberOfLogicalProcessors") == 0) {
        LONGLONG v = -1;
        if (val->vt == VT_I4) v = val->lVal;
        else if (val->vt == VT_UI4) v = static_cast<LONGLONG>(val->ulVal);
        else if (val->vt == VT_I2) v = val->iVal;
        else if (val->vt == VT_UI2) v = val->uiVal;
        if (v >= 0 && v < 2) {
            val->vt = VT_I4;
            val->lVal = 2;
        }
        return;
    }
    // Size（Win32_LogicalDisk / Win32_DiskDrive 的 uint64 属性是 VT_BSTR 十进制串）< 80GiB ⇒ 补到 512GiB
    if (_wcsicmp(prop, L"Size") == 0) {
        constexpr unsigned long long kMinSize = 80ULL * 1024ULL * 1024ULL * 1024ULL;
        constexpr unsigned long long kBumpTo = 512ULL * 1024ULL * 1024ULL * 1024ULL;
        if (val->vt == VT_BSTR && val->bstrVal) {
            const wchar_t* s = val->bstrVal;
            bool digits = *s != 0;
            unsigned long long x = 0;
            for (const wchar_t* p = s; *p; ++p) {
                if (*p < L'0' || *p > L'9') { digits = false; break; }
                x = x * 10 + static_cast<unsigned long long>(*p - L'0');
                if (x > 0xFFFFFFFFFFFFULL) { digits = false; break; }
            }
            if (digits && x > 0 && x < kMinSize) {
                wchar_t buf[32] = {};
                swprintf_s(buf, L"%llu", kBumpTo);
                BSTR nb = SysAllocString(buf);
                if (nb) {
                    SysFreeString(val->bstrVal);
                    val->bstrVal = nb;
                }
            }
        }
    }
}

// ---- 假 WMI 行对象 / 枚举器（al-khaser 检查 Win32_Fan / Win32_VoltageProbe / CIM_* 等
//      在虚拟机里返回 0 行就判虚拟机；我们在 ExecQuery 里直接回一个假行）----

struct FakeRow {
    void** vt;
    volatile LONG ref;
};
struct FakeEnum {
    void** vt;
    volatile LONG ref;
    int served;
};

void* g_fakeRowVt[64];
void* g_fakeEnumVt[64];
FakeRow g_fakeRow;
bool g_fakeVtReady = false;

HRESULT STDMETHODCALLTYPE FakeRow_QI(FakeRow*, REFIID, void** ppv)
{
    if (ppv) *ppv = nullptr;
    return E_NOINTERFACE;
}
ULONG STDMETHODCALLTYPE FakeRow_AddRef(FakeRow* self) { return (ULONG)InterlockedIncrement(&self->ref); }
ULONG STDMETHODCALLTYPE FakeRow_Release(FakeRow* self) { return (ULONG)InterlockedDecrement(&self->ref); }
HRESULT STDMETHODCALLTYPE FakeRow_Get(FakeRow*, LPCWSTR name, long, VARIANT* val, CIMTYPE* type, long* flavor)
{
    if (flavor) *flavor = 0;
    if (type) *type = CIM_STRING;
    if (val) {
        VariantInit(val);
        if (name && _wcsicmp(name, L"Name") == 0) {
            val->vt = VT_BSTR;
            val->bstrVal = SysAllocString(L"Generic");
        }
    }
    return S_OK;
}
HRESULT STDMETHODCALLTYPE FakeRow_NotImpl() { return E_NOTIMPL; }

HRESULT STDMETHODCALLTYPE FakeEnum_QI(FakeEnum* self, REFIID, void** ppv)
{
    if (!ppv) return E_POINTER;
    InterlockedIncrement(&self->ref);
    *ppv = self;
    return S_OK;
}
ULONG STDMETHODCALLTYPE FakeEnum_AddRef(FakeEnum* self) { return (ULONG)InterlockedIncrement(&self->ref); }
ULONG STDMETHODCALLTYPE FakeEnum_Release(FakeEnum* self)
{
    const ULONG r = (ULONG)InterlockedDecrement(&self->ref);
    if (r == 0) {
        HeapFree(GetProcessHeap(), 0, self);
    }
    return r;
}
HRESULT STDMETHODCALLTYPE FakeEnum_Next(FakeEnum* self, long, ULONG uCount, IWbemClassObject** apObjects, ULONG* puReturned)
{
    if (puReturned) *puReturned = 0;
    if (!self->served && uCount >= 1 && apObjects) {
        self->served = 1;
        FakeRow_AddRef(&g_fakeRow);
        apObjects[0] = reinterpret_cast<IWbemClassObject*>(&g_fakeRow);
        if (puReturned) *puReturned = 1;
        return S_OK;
    }
    return WBEM_S_FALSE;
}
HRESULT STDMETHODCALLTYPE FakeEnum_Reset(FakeEnum* self) { self->served = 0; return S_OK; }
HRESULT STDMETHODCALLTYPE FakeEnum_NotImpl() { return E_NOTIMPL; }

void InitFakeVt()
{
    if (g_fakeVtReady) {
        return;
    }
    for (int i = 0; i < 64; ++i) {
        g_fakeRowVt[i] = reinterpret_cast<void*>(&FakeRow_NotImpl);
        g_fakeEnumVt[i] = reinterpret_cast<void*>(&FakeEnum_NotImpl);
    }
    g_fakeRowVt[0] = reinterpret_cast<void*>(&FakeRow_QI);
    g_fakeRowVt[1] = reinterpret_cast<void*>(&FakeRow_AddRef);
    g_fakeRowVt[2] = reinterpret_cast<void*>(&FakeRow_Release);
    g_fakeRowVt[4] = reinterpret_cast<void*>(&FakeRow_Get);
    g_fakeRow.vt = g_fakeRowVt;
    g_fakeEnumVt[0] = reinterpret_cast<void*>(&FakeEnum_QI);
    g_fakeEnumVt[1] = reinterpret_cast<void*>(&FakeEnum_AddRef);
    g_fakeEnumVt[2] = reinterpret_cast<void*>(&FakeEnum_Release);
    g_fakeEnumVt[3] = reinterpret_cast<void*>(&FakeEnum_Reset);
    g_fakeEnumVt[4] = reinterpret_cast<void*>(&FakeEnum_Next);
    g_fakeVtReady = true;
}

FakeEnum* MakeFakeEnum()
{
    InitFakeVt();
    auto* e = static_cast<FakeEnum*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(FakeEnum)));
    if (!e) {
        return nullptr;
    }
    e->vt = g_fakeEnumVt;
    e->ref = 1;
    e->served = 0;
    return e;
}

bool IsFakeWmiClassQuery(const wchar_t* query)
{
    if (!query || !*query) {
        return false;
    }
    std::wstring low = LowerW(query);
    static const wchar_t* const kClasses[] = {
        L"win32_fan",
        L"win32_voltageprobe",
        L"win32_perfformatteddata_counters_thermalzoneinformation",
        L"msacpi_thermalzonetemperature",
        L"cim_sensor",
        L"cim_numericsensor",
        L"cim_temperaturesensor",
        L"cim_voltagesensor",
    };
    for (const wchar_t* c : kClasses) {
        if (low.find(c) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

typedef HRESULT(STDMETHODCALLTYPE* WmiExecQuery_t)(IWbemServices*, BSTR, BSTR, long, IWbemContext*, IEnumWbemClassObject**);
WmiExecQuery_t g_realWmiExecQuery = nullptr;

HRESULT STDMETHODCALLTYPE WmiExecQuery_Hook(IWbemServices* self, BSTR lang, BSTR query, long flags,
    IWbemContext* ctx, IEnumWbemClassObject** ppEnum)
{
    const HRESULT hr = g_realWmiExecQuery(self, lang, query, flags, ctx, ppEnum);
    if (g_cfg.wmiSpoof && query && ppEnum && IsFakeWmiClassQuery(query)) {
        if (SUCCEEDED(hr) && *ppEnum) {
            (*ppEnum)->Release();
            *ppEnum = nullptr;
        }
        FakeEnum* fe = MakeFakeEnum();
        if (fe) {
            *ppEnum = reinterpret_cast<IEnumWbemClassObject*>(fe);
            return S_OK;
        }
    }
    return hr;
}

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
            FixWmiProp(name, val);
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
        // IWbemServices::ExecQuery（vtable 槽 20，fastprox.dll 共享表）：
        // 拦 Win32_Fan / Win32_VoltageProbe / CIM_* 这些在虚拟机里返 0 行的查询，回假行。
        if (svc) {
            void** svt = *reinterpret_cast<void***>(svc);
            if (svt && svt[20]) {
                g_realWmiExecQuery = reinterpret_cast<WmiExecQuery_t>(svt[20]);
                HMODULE svcMod = nullptr;
                GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    reinterpret_cast<LPCWSTR>(svt[0]), &svcMod);
                wchar_t modPath[MAX_PATH] = L"?";
                if (svcMod) {
                    GetModuleFileNameW(svcMod, modPath, _countof(modPath));
                }
                DWORD old = 0;
                if (VirtualProtect(&svt[20], sizeof(void*), PAGE_READWRITE, &old)) {
                    svt[20] = reinterpret_cast<void*>(&WmiExecQuery_Hook);
                    DWORD tmp = 0;
                    VirtualProtect(&svt[20], sizeof(void*), old, &tmp);
                    LogLine(L"[wmi] IWbemServices::ExecQuery hooked orig=%p vt=%p mod=%s",
                        reinterpret_cast<void*>(g_realWmiExecQuery), svt, modPath);
                }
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
