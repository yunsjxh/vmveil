//
// vmprobe.cpp —— 反虚拟机 hook 的「被测程序」（测试靶子）。
//
// 它按常见虚拟机检测工具的套路把各路 API 查一遍，每项输出一行
//   RESULT <name> = <value>
// 用法：
//   vmprobe.exe                跑一遍就退出
//   vmprobe.exe --hold <ms>    跑完后每隔 ms/3 再复查 CPUID / 文件属性，共 3 次
//                              （给「先注入、再卸载」的脚本测试用）
//
// 依赖的环境变量：
//   ANTIVM_TEST_DIR   测试目录（脚本里放 VBoxGuest.sys、vmGuestLib.dll、VBoxTray.exe）
//                     不设则用 %TEMP%\antivm_test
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
#include <initguid.h>
#include <devguid.h>
#include <setupapi.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <winreg.h>
#include <sddl.h>
#include <intrin.h>

#include <cstdarg>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

#ifndef PF_VIRT_FIRMWARE_ENABLED
#define PF_VIRT_FIRMWARE_ENABLED 21
#endif

// ---------------------------------------------------------------------------
// 模拟 VMP 的 .vmp0 段：里面放一条 CPUID（和 kDynCpuidCode 同一段机器码）。
// 用来验证「延迟补丁」：注入时 .vmp* 段里的点不补（保住壳的 loader CRC），
// 等壳自己 NtProtectVirtualMemory 把段改成 RWX 之后才补（见 hooks_cpuid.cpp）。
// ---------------------------------------------------------------------------
#pragma section(".vmp0", execute, read)
__declspec(allocate(".vmp0")) const BYTE kVmpSectionCode[] = {
    0x53, 0x89, 0xC8, 0x31, 0xC9, 0x0F, 0xA2, 0x89, 0xC8, 0x5B, 0xC3
};

// 第二个靶子：节名换成另一个保护器的常见节名（Themida / WinLicense），
// 证明延迟补丁不是写死 .vmp 的 —— 默认 auto 模式按「节名不是标准节」来认
#pragma section(".themida", execute, read)
__declspec(allocate(".themida")) const BYTE kThemidaSectionCode[] = {
    0x53, 0x89, 0xC8, 0x31, 0xC9, 0x0F, 0xA2, 0x89, 0xC8, 0x5B, 0xC3
};

namespace {

void Result(const wchar_t* key, const wchar_t* fmt, ...)
{
    wchar_t val[1024] = {};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(val, _TRUNCATE, fmt, ap);
    va_end(ap);
    wprintf(L"RESULT %ls = %ls\n", key, val);
    fflush(stdout);
}

std::wstring LowerW(const std::wstring& s)
{
    std::wstring r = s;
    for (auto& c : r) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c + 32);
        }
    }
    return r;
}

std::wstring WidenAscii(const std::string& s)
{
    std::wstring w;
    w.reserve(s.size());
    for (unsigned char c : s) {
        w.push_back(static_cast<wchar_t>(c));
    }
    return w;
}

bool IsVmLike(const wchar_t* text)
{
    if (!text) {
        return false;
    }
    const std::wstring l = LowerW(text);
    static const wchar_t* kKw[] = {
        L"vbox", L"vmware", L"vmtools", L"vgauth", L"qemu-ga", L"virtio", L"vmci",
        L"vmhgfs", L"vmmouse", L"vmsrvc", L"vmusb", L"vmrawdsk", L"vmmemctl",
        L"vioscsi", L"viostor", L"vioserial", L"netkvm", L"balloon", L"pvpanic",
    };
    for (const wchar_t* k : kKw) {
        if (l.find(k) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

std::wstring GetTestDir()
{
    wchar_t buf[MAX_PATH * 2] = {};
    const DWORD n = GetEnvironmentVariableW(L"ANTIVM_TEST_DIR", buf, _countof(buf));
    if (n > 0 && n < _countof(buf)) {
        return std::wstring(buf, n);
    }
    wchar_t tmp[MAX_PATH * 2] = {};
    const DWORD m = GetEnvironmentVariableW(L"TEMP", tmp, _countof(tmp));
    std::wstring base = (m > 0 && m < _countof(tmp)) ? std::wstring(tmp, m) : L".";
    return base + L"\\antivm_test";
}

// ---------------------------------------------------------------------------
// CPUID
// ---------------------------------------------------------------------------

struct CpuidSnapshot {
    unsigned hypervisorBit;
    unsigned hypervRoot; // Hyper-V 根分区（宿主机）：bit31=1 + "Microsoft Hv" + 0x40000003.ebx bit0
    std::string vendor;
    std::string brand;
};

CpuidSnapshot ReadCpuid()
{
    CpuidSnapshot s = {};
    int regs[4] = {};
    __cpuidex(regs, 1, 0);
    s.hypervisorBit = (static_cast<unsigned>(regs[2]) >> 31) & 1u;

    __cpuidex(regs, 0x40000000, 0);
    char vendor[13] = {};
    memcpy(vendor, &regs[1], 4);
    memcpy(vendor + 4, &regs[2], 4);
    memcpy(vendor + 8, &regs[3], 4);
    for (int i = 0; i < 12; ++i) {
        if (vendor[i] < 0x20 || vendor[i] > 0x7e) {
            vendor[i] = '.';
        }
    }
    s.vendor = vendor;
    if (s.hypervisorBit && s.vendor == "Microsoft Hv") {
        int r2[4] = {};
        __cpuidex(r2, 0x40000003, 0);
        s.hypervRoot = (static_cast<unsigned>(r2[1]) & 1u) ? 1u : 0u;
    }

    char brand[49] = {};
    for (int i = 0; i < 3; ++i) {
        int b[4] = {};
        __cpuidex(b, 0x80000002 + i, 0);
        memcpy(brand + i * 16, b, 16);
    }
    for (int i = 0; i < 48; ++i) {
        if (brand[i] < 0x20 || brand[i] > 0x7e) {
            brand[i] = ' ';
        }
    }
    // 去首尾空格
    std::string br(brand, 48);
    size_t b = br.find_first_not_of(' ');
    size_t e = br.find_last_not_of(' ');
    s.brand = (b == std::string::npos) ? "" : br.substr(b, e - b + 1);
    return s;
}

// ---------------------------------------------------------------------------
// SMBIOS
// ---------------------------------------------------------------------------

struct SmbiosStruct {
    int type;
    std::vector<std::string> strings;
};

void ParseSmbios(const BYTE* buf, size_t len, std::vector<SmbiosStruct>& out)
{
    size_t pos = 0;
    while (pos + 4 <= len) {
        const BYTE type = buf[pos];
        const BYTE slen = buf[pos + 1];
        if (slen < 4 || pos + slen > len) {
            break;
        }
        size_t sp = pos + slen;
        std::vector<std::string> strs;
        while (sp < len && buf[sp] != 0) {
            size_t e = sp;
            while (e < len && buf[e] != 0) {
                ++e;
            }
            strs.emplace_back(reinterpret_cast<const char*>(buf) + sp, e - sp);
            sp = e + 1;
        }
        out.push_back({ type, strs });
        if (sp < len && buf[sp] == 0) {
            ++sp;
        }
        if (sp <= pos) {
            break;
        }
        pos = sp;
        if (type == 127) {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// 检查项
// ---------------------------------------------------------------------------

void CheckCpuid()
{
    const CpuidSnapshot c = ReadCpuid();
    Result(L"cpuid_hypervisor_bit", L"%u", c.hypervisorBit);
    Result(L"cpuid_hyperv_root", L"%u", c.hypervRoot);
    Result(L"cpuid_hypervisor_vendor", L"%hs", c.vendor.c_str());
    Result(L"cpuid_brand", L"%hs", c.brand.c_str());
}

// ---------------------------------------------------------------------------
// CPUID 持续拦截验证：运行时生成一段含 CPUID 的代码再执行
//
// 壳（VMP 等）的典型做法：把代码解密到 RW 页 → VirtualProtect 成 RX → 执行，
// 或者 VirtualAlloc RWX 后直接往里写代码。这种页在注入那一刻还不存在，
// 一次性扫描看不到 —— 只有持续拦截（NtProtectVirtualMemory 通知 / 热区复扫）
// 才能把里面的 0F A2 补成 CC 90。
// ---------------------------------------------------------------------------

// 机器码（x64）：参数 leaf 走 RCX
//   53         push rbx         ; ★ CPUID 会写 EBX，而 RBX 在 Win64 ABI 里是非易失的，
//   89 C8      mov eax, ecx     ;   不保存会把调用方的 RBX 打烂（踩过：返回值全是 0）
//   31 C9      xor ecx, ecx     ; subleaf = 0
//   0F A2      cpuid
//   89 C8      mov eax, ecx     ; 返回 ECX（叶 1 = hypervisor 位；0x40000000 = 厂商串第 2 段）
//   5B         pop rbx
//   C3         ret
static const BYTE kDynCpuidCode[] = { 0x53, 0x89, 0xC8, 0x31, 0xC9, 0x0F, 0xA2, 0x89, 0xC8, 0x5B, 0xC3 };

typedef DWORD (*DynCpuidFn)(DWORD);

void ReportDynCpuid(const wchar_t* name, BYTE* page)
{
    DynCpuidFn fn = reinterpret_cast<DynCpuidFn>(page);
    const DWORD leaf1 = fn(1);
    const DWORD vendor = fn(0x40000000u);
    char v[5] = {};
    for (int i = 0; i < 4; ++i) {
        const BYTE ch = static_cast<BYTE>((vendor >> (i * 8)) & 0xFF);
        v[i] = (ch >= 0x20 && ch < 0x7F) ? static_cast<char>(ch) : '.';
    }
    Result(name, L"%u", (leaf1 >> 31) & 1u);
    Result(L"cpuid_dyn_vendor", L"%hs", v);
}

void CheckCpuidDynamic()
{
    // ① RW 写代码 → VirtualProtect 成 RX（壳 / JIT 的标准姿势）
    BYTE* page = static_cast<BYTE*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (page) {
        memcpy(page, kDynCpuidCode, sizeof(kDynCpuidCode));
        DWORD old = 0;
        if (VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old)) {
            Sleep(400); // 等 hook DLL 的后台 worker 扫到这一页（异步）
            ReportDynCpuid(L"cpuid_dyn_protect", page);
        } else {
            Result(L"cpuid_dyn_protect", L"error");
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    // ② 直接 VirtualAlloc RWX，分配后再写代码（不会再有 NtProtectVirtualMemory 通知 ⇒ 靠热区复扫）
    page = static_cast<BYTE*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (page) {
        Sleep(50); // 让 NtAllocateVirtualMemory 的通知先到，区域进热区表
        memcpy(page, kDynCpuidCode, sizeof(kDynCpuidCode));
        Sleep(600); // 热区每 120ms 复扫一次
        DynCpuidFn fn = reinterpret_cast<DynCpuidFn>(page);
        Result(L"cpuid_dyn_rwx", L"%u", (fn(1) >> 31) & 1u);
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

// ---------------------------------------------------------------------------
// 延迟补丁（CRC 安全）验证：保护器段里的 CPUID
//
//   cpuid_<tag>_bit         注入后直接调：保护器段按延迟策略没补 ⇒ 等于基线值
//   cpuid_<tag>_after_rwx   模拟壳把自己的段改成 RWX（loader.cc L2229-2248，
//                           loader CRC 已经过了）之后再调 ⇒ 应当被补
//   tag = vmpsec（.vmp0 段）/ themsec（.themida 段，非 VMProtect 名字）
// ---------------------------------------------------------------------------
void CheckCpuidProtSection(const wchar_t* tag, const BYTE* code, size_t len)
{
    typedef DWORD (*DynCpuidFn)(DWORD);
    const DynCpuidFn fn = reinterpret_cast<DynCpuidFn>(const_cast<BYTE*>(code));
    wchar_t name[64] = {};

    swprintf_s(name, L"cpuid_%ls_bit", tag);
    Result(name, L"%u", (fn(1) >> 31) & 1u);

    DWORD old = 0;
    swprintf_s(name, L"cpuid_%ls_after_rwx", tag);
    if (VirtualProtect(const_cast<BYTE*>(code), len, PAGE_EXECUTE_READWRITE, &old)) {
        Sleep(500); // 等 hook DLL 的 worker 扫到并补上
        Result(name, L"%u", (fn(1) >> 31) & 1u);
        DWORD tmp = 0;
        VirtualProtect(const_cast<BYTE*>(code), len, old, &tmp);
    } else {
        Result(name, L"error");
    }
}

// ---------------------------------------------------------------------------
// 「壳自校验」复刻：把 .vmp0 段在内存里的字节，和磁盘文件里的原始字节比 CRC
//
// VMP 的 loader CRC（loader.cc L1911-1955）就是这么干的：CRCTable 覆盖 loader 段，
// 算出来的 hash 和打包时存进镜像的 hash 比，对不上就 mtFileCorrupted（"File corrupted!"）。
// 我们的补丁只改内存 ⇒ 只要「注入时先不补 .vmp* 段」，这一步就还能对上；
// 一旦补了（或 defer 关掉），CRC 立刻对不上 —— 这正是延迟补丁要保住的东西。
//
//   vmp_selfcrc_before   注入后、段被改保护之前：1=和磁盘一致（CRC 能过）
//   vmp_selfcrc_after    改保护触发补丁之后再算：0=对不上（memory CRC 那条还没解决）
// ---------------------------------------------------------------------------
static DWORD Crc32(const BYTE* p, size_t n)
{
    DWORD c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k) {
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
        }
    }
    return ~c;
}

static bool ReadOwnVmpSectionFromDisk(std::vector<BYTE>& out, DWORD* virtSize)
{
    wchar_t path[MAX_PATH] = {};
    if (!GetModuleFileNameW(nullptr, path, MAX_PATH)) {
        return false;
    }
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        return false;
    }
    BYTE hdr[4096] = {};
    DWORD got = 0;
    if (!ReadFile(f, hdr, sizeof(hdr), &got, nullptr) || got < sizeof(IMAGE_DOS_HEADER)) {
        CloseHandle(f);
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > got) {
        CloseHandle(f);
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(hdr + dos->e_lfanew);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (memcmp(sec[i].Name, ".vmp0", 5) != 0) {
            continue;
        }
        *virtSize = sec[i].Misc.VirtualSize;
        out.resize(sec[i].SizeOfRawData);
        LARGE_INTEGER off = {};
        off.QuadPart = sec[i].PointerToRawData;
        SetFilePointerEx(f, off, nullptr, FILE_BEGIN);
        DWORD r = 0;
        ReadFile(f, out.data(), static_cast<DWORD>(out.size()), &r, nullptr);
        out.resize(r);
        CloseHandle(f);
        return true;
    }
    CloseHandle(f);
    return false;
}

static void ReportSelfCrc(const wchar_t* name)
{
    std::vector<BYTE> disk;
    DWORD vs = 0;
    if (!ReadOwnVmpSectionFromDisk(disk, &vs) || vs == 0 || vs > disk.size()) {
        Result(name, L"error");
        return;
    }
    const DWORD diskCrc = Crc32(disk.data(), vs);
    const DWORD memCrc = Crc32(reinterpret_cast<const BYTE*>(kVmpSectionCode), vs);
    Result(name, L"%d", diskCrc == memCrc ? 1 : 0);
}

// ---------------------------------------------------------------------------
// VMP 3.5.1 自带的反虚拟机检查（照 gitee maizizkf/vmprotect 源码复刻）
// —— 只是「某个具体保护器」的样本；各家通用的检查面见 CheckGenericAntiVm()
//
//   runtime/loader.cc  L2463-2648  （LOADER_OPTION_CHECK_VIRTUAL_MACHINE 分支）
//   runtime/core.cc    L264-360    （ExportedIsVirtualMachinePresent，SDK 用的同一套）
//
// 判据顺序：
//   1) __cpuid(1) ECX bit31 == 1 → 有 hypervisor：只有厂商串是 "Microsoft Hv"
//      且 __cpuid(0x40000003) EBX bit0 == 1（Hyper-V 根分区）才不算 VM，其余一律 VM
//   2) bit31 == 0 → 两条「置 TF → 执行指令 → 单步异常地址处的字节必须 == 0x90」检查
//      （一条 rdtsc、一条 cpuid）；没收到异常或字节不对 ⇒ 判 VM
//   3) EnumSystemFirmwareTables('FIRM') + GetSystemFirmwareTable('FIRM', id)，
//      在固件表内容里逐字节找 "VirtualBox" / "VMware" / "Parallels"
//   4) GetModuleHandle("SbieDll")
//
// 探针输出：
//   vmp_tf_rdtsc      0=通过 1=判 VM
//   vmp_tf_cpuid      0=通过 1=判 VM（★ 我们补成 CC 90 后最容易踩的就是这一条）
//   vmp_fw_vendor_hits  固件表里命中的 VM 厂商串个数
//   vmp_vm_detect     复刻 ExportedIsVirtualMachinePresent 的总判定：0=不是 VM 1=是 VM
// ---------------------------------------------------------------------------

// VMP 的两条「置 TF → 执行一条指令 → __nop()」检查。真机上的语义：
//   单步异常 (#DB) 落在 __nop 上（异常地址处的字节 == 0x90）；
//   没收到异常 / 异常地址处的字节不是 0x90 ⇒ 判 VM。
//
// ★ 为什么用手写机器码而不是 C++ 内联 __writeeflags/__cpuid：
//   本机 MSVC 把 __cpuid(info,1) 编成 popfq 之后的 mov eax,1 / xor ecx,ecx / cpuid，
//   于是 #DB 落在 mov eax,1 之后（异常地址处是 xor ecx,ecx 的 0x33，不是 0x90）——
//   连真机都会判成 VM。VMP 编译好的代码里 cpuid 紧跟在 popfq 后面（popfq; cpuid; nop），
//   这里就按同样的指令序列手写：
//     mov eax,1 / xor ecx,ecx / pushfq / or [rsp],0x100 / popfq / cpuid / nop / ret
//   rdtsc 版同理（rdtsc 不碰 rbx，不用保存）。
//
// cpuid 版（+0，47 字节）：
//   48 B8 <slot64>            mov rax, slot        ; 槽位：存 rbx（cpuid 会打烂 rbx）
//   48 89 18                  mov [rax], rbx
//   B8 01 00 00 00            mov eax, 1
//   31 C9                     xor ecx, ecx
//   9C                        pushfq
//   48 81 0C 24 00 01 00 00   or qword ptr [rsp], 0x100
//   9D                        popfq
//   0F A2                     cpuid
//   90                        nop
//   48 B8 <slot64>            mov rax, slot
//   48 8B 18                  mov rbx, [rax]
//   C3                        ret
// rdtsc 版（+64，21 字节）：
//   B8 01 00 00 00 / 31 C9 / 9C / 48 81 0C 24 00 01 00 00 / 9D / 0F 31 / 90 / C3
// rbx 恢复桩（+96，14 字节）：48 B8 <slot64> / 48 8B 18 / C3
// 槽位（+128，8 字节）

static BYTE* g_tfBlob = nullptr;
static volatile uint8_t g_tfMemVal = 0;
static volatile LONG g_tfFired = 0;

static void BuildTfBlob()
{
    if (g_tfBlob) {
        return;
    }
    // 两页：第一页放代码（最后改成 RX），第二页放 rbx 槽位（保持 RW —— 写 RX 页会 AV）
    BYTE* page = static_cast<BYTE*>(VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!page) {
        return;
    }
    const uint64_t slot = reinterpret_cast<uint64_t>(page + 4096);

    static const BYTE kCpuidPart[] = {
        0x48, 0xB8, 0,0,0,0,0,0,0,0,
        0x48, 0x89, 0x18,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x31, 0xC9,
        0x9C,
        0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00,
        0x9D,
        0x0F, 0xA2,
        0x90,
        0x48, 0xB8, 0,0,0,0,0,0,0,0,
        0x48, 0x8B, 0x18,
        0xC3
    };
    static const BYTE kRdtscPart[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x31, 0xC9,
        0x9C,
        0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00,
        0x9D,
        0x0F, 0x31,
        0x90,
        0xC3
    };
    static const BYTE kRestorePart[] = {
        0x48, 0xB8, 0,0,0,0,0,0,0,0,
        0x48, 0x8B, 0x18,
        0xC3
    };

    memcpy(page, kCpuidPart, sizeof(kCpuidPart));
    memcpy(page + 2, &slot, sizeof(slot));
    memcpy(page + 35, &slot, sizeof(slot));
    memcpy(page + 64, kRdtscPart, sizeof(kRdtscPart));
    memcpy(page + 96, kRestorePart, sizeof(kRestorePart));
    memcpy(page + 98, &slot, sizeof(slot));

    DWORD old = 0;
    if (!VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old)) {
        VirtualFree(page, 0, MEM_RELEASE);
        return;
    }
    Sleep(400); // 等 hook DLL 的 worker 把页里的 0F A2 补成 CC 90
    g_tfBlob = page;
}

static bool VmpTfCheckRdtsc()
{
    if (!g_tfBlob) {
        return false;
    }
    g_tfMemVal = 0;
    g_tfFired = 0;
    __try {
        reinterpret_cast<void (*)()>(g_tfBlob + 64)();
    } __except (g_tfMemVal = *static_cast<uint8_t*>((GetExceptionInformation())->ExceptionRecord->ExceptionAddress), EXCEPTION_EXECUTE_HANDLER) {
        g_tfFired = 1;
    }
    return g_tfFired != 0 && g_tfMemVal == 0x90;
}

static bool VmpTfCheckCpuid()
{
    if (!g_tfBlob) {
        return false;
    }
    g_tfMemVal = 0;
    g_tfFired = 0;
    __try {
        reinterpret_cast<void (*)()>(g_tfBlob)();
    } __except (g_tfMemVal = *static_cast<uint8_t*>((GetExceptionInformation())->ExceptionRecord->ExceptionAddress), EXCEPTION_EXECUTE_HANDLER) {
        g_tfFired = 1;
    }
    // 异常路径下 blob 没走到自己的恢复代码，这里把被 cpuid 打烂的 rbx 还原
    reinterpret_cast<void (*)()>(g_tfBlob + 96)();
    return g_tfFired != 0 && g_tfMemVal == 0x90;
}

static int VmpFirmwareVendorHits()
{
    int hits = 0;
    const UINT n = EnumSystemFirmwareTables('FIRM', nullptr, 0);
    if (n == 0) {
        return 0;
    }
    std::vector<DWORD> ids(n / sizeof(DWORD) + 1);
    const UINT got = EnumSystemFirmwareTables('FIRM', ids.data(), n);
    const UINT count = got / sizeof(DWORD);
    static const char* const kNames[] = { "VirtualBox", "VMware", "Parallels" };
    for (UINT i = 0; i < count; ++i) {
        const UINT sz = GetSystemFirmwareTable('FIRM', ids[i], nullptr, 0);
        if (sz == 0) {
            continue;
        }
        std::vector<BYTE> buf(sz);
        const UINT r = GetSystemFirmwareTable('FIRM', ids[i], buf.data(), sz);
        if (r == 0) {
            continue;
        }
        for (const char* nm : kNames) {
            const size_t nl = strlen(nm);
            for (size_t p = 0; p + nl <= r; ++p) {
                if (memcmp(buf.data() + p, nm, nl) == 0) {
                    ++hits;
                    break;
                }
            }
        }
    }
    return hits;
}

static int VmpIsVmDetected()
{
    int regs[4] = {};
    __cpuid(regs, 1);
    if ((static_cast<unsigned>(regs[2]) >> 31) & 1u) {
        int info[4] = { 0, 0, 0, 0 };
        __cpuid(info, 0x40000000);
        if (info[1] == 0x7263694d && info[2] == 0x666f736f && info[3] == 0x76482074) { // "Microsoft Hv"
            info[1] = 0;
            __cpuid(info, 0x40000003);
            if (info[1] & 1) {
                return 0; // Hyper-V 根分区：VMP 当它是真机
            }
        }
        return 1;
    }
    if (!VmpTfCheckRdtsc()) {
        return 1;
    }
    if (!VmpTfCheckCpuid()) {
        return 1;
    }
    if (VmpFirmwareVendorHits() > 0) {
        return 1;
    }
    if (GetModuleHandleA("SbieDll.dll") != nullptr) {
        return 1;
    }
    return 0;
}

void CheckVmp()
{
    BuildTfBlob();
    Result(L"vmp_tf_rdtsc", L"%d", VmpTfCheckRdtsc() ? 0 : 1);
    Result(L"vmp_tf_cpuid", L"%d", VmpTfCheckCpuid() ? 0 : 1);
    Result(L"vmp_fw_vendor_hits", L"%d", VmpFirmwareVendorHits());
    Result(L"vmp_vm_detect", L"%d", VmpIsVmDetected());
}

// ---------------------------------------------------------------------------
// 通用反虚拟机检查（不针对某个壳：各家保护器 / 反虚拟机检测常用的几面）
//
//   av_cpuid_vendor_hit   CPUID(1).bit31=1 且厂商串命中已知 hypervisor
//                         （VMware / KVM / QEMU TCG / VBox / Xen / Hyper-V / bhyve / Parallels）
//   av_virt_firmware      IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED)
//   av_acpi_oem0          ACPI DSDT 表头 OEMID
//   av_acpi_oem_hits      ACPI 各表表头 OEMID / OEMTableID / CreatorID 里的 VM 关键字命中数
//   av_dbg_thread_hidden  先 NtSetInformationThread(ThreadHideFromDebugger) 再查的结果
//                         （1=线程被隐藏，常见反调试探针；anti_debug 注入后应报 0）
// ---------------------------------------------------------------------------
void CheckGenericAntiVm()
{
    int regs[4] = {};
    __cpuidex(regs, 1, 0);
    const unsigned hv = (static_cast<unsigned>(regs[2]) >> 31) & 1u;
    char vendor[13] = {};
    __cpuidex(regs, 0x40000000, 0);
    memcpy(vendor, &regs[1], 4);
    memcpy(vendor + 4, &regs[2], 4);
    memcpy(vendor + 8, &regs[3], 4);
    for (int i = 0; i < 12; ++i) {
        if (vendor[i] < 0x20 || vendor[i] > 0x7e) {
            vendor[i] = '.';
        }
    }
    static const char* const kHvVendors[] = {
        "VMwareVMware", "KVMKVMKVM", "TCGTCGTCGTCG", "VBoxVBoxVBox", "XenVMMXenVMM",
        "Microsoft Hv", "bhyve bhyve ", "prl hyperv  ",
    };
    int vendorHit = 0;
    if (hv) {
        for (const char* v : kHvVendors) {
            if (memcmp(vendor, v, 12) == 0) {
                vendorHit = 1;
                break;
            }
        }
    }
    Result(L"av_cpuid_vendor_hit", L"%d", vendorHit);
    Result(L"av_virt_firmware", L"%d", IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) ? 1 : 0);

    // ACPI 表头 DESCRIPTION_HEADER：
    //   Signature[4] Length[4] Revision Checksum OEMID[6] OEMTableID[8] OEMRevision CreatorID[4] ...
    std::string acpiOem0;
    int acpiHits = 0;
    const UINT an = EnumSystemFirmwareTables('ACPI', nullptr, 0);
    if (an > 0) {
        std::vector<DWORD> ids(an / sizeof(DWORD) + 1);
        const UINT got = EnumSystemFirmwareTables('ACPI', ids.data(), an);
        const UINT cnt = got / sizeof(DWORD);
        static const char* const kKw[] = {
            "vbox", "vmware", "bochs", "qemu", "xen", "parallels", "bhyve", "innotek",
        };
        for (UINT i = 0; i < cnt; ++i) {
            const UINT sz = GetSystemFirmwareTable('ACPI', ids[i], nullptr, 0);
            if (sz < 36) {
                continue;
            }
            std::vector<BYTE> buf(sz);
            const UINT r = GetSystemFirmwareTable('ACPI', ids[i], buf.data(), sz);
            if (r < 36) {
                continue;
            }
            auto clean = [](const BYTE* p, size_t n) {
                std::string s;
                for (size_t k = 0; k < n; ++k) {
                    const unsigned char c = p[k];
                    s.push_back((c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '.');
                }
                return s;
            };
            const std::string oem = clean(buf.data() + 10, 6);
            const std::string oemTable = clean(buf.data() + 16, 8);
            const std::string creator = clean(buf.data() + 28, 4);
            std::string hay = oem + " " + oemTable + " " + creator;
            for (auto& c : hay) {
                if (c >= 'A' && c <= 'Z') {
                    c = static_cast<char>(c + 32);
                }
            }
            for (const char* k : kKw) {
                if (hay.find(k) != std::string::npos) {
                    ++acpiHits;
                }
            }
            if (i == 0) {
                acpiOem0 = oem; // 第一张表的 OEMID（有些机器 Enum 列表里没有 DSDT）
            }
            if (memcmp(buf.data(), "DSDT", 4) == 0) {
                acpiOem0 = oem;
            }
        }
    }
    Result(L"av_acpi_oem0", L"%hs", acpiOem0.empty() ? "<none>" : acpiOem0.c_str());
    Result(L"av_acpi_oem_hits", L"%d", acpiHits);

    // ThreadHideFromDebugger：先把自己的线程藏起来，再查一次（真机=1；注入后也应透传为 1，
    // 否则 al-khaser 的 NtSetInformationThread 检测会因「Set 完查不到」判 BAD）
    int hidden = -1;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        typedef NTSTATUS(NTAPI* PSetInfoThread)(HANDLE, ULONG, PVOID, ULONG);
        typedef NTSTATUS(NTAPI* PQueryInfoThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        auto setInfo = reinterpret_cast<PSetInfoThread>(GetProcAddress(ntdll, "NtSetInformationThread"));
        auto queryInfo = reinterpret_cast<PQueryInfoThread>(GetProcAddress(ntdll, "NtQueryInformationThread"));
        if (setInfo && queryInfo) {
            constexpr ULONG kThreadHideFromDebugger = 17;
            setInfo(GetCurrentThread(), kThreadHideFromDebugger, nullptr, 0);
            BOOLEAN b = 0xFF;
            const NTSTATUS st = queryInfo(GetCurrentThread(), kThreadHideFromDebugger, &b, sizeof(b), nullptr);
            hidden = (st >= 0 && b) ? 1 : 0;
        }
    }
    Result(L"av_dbg_thread_hidden", L"%d", hidden);
}

void CheckRegistry()
{
    HKEY h = nullptr;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\VMware, Inc.", 0, KEY_READ, &h);
    Result(L"reg_hkcu_vmware_open", L"%ls",
        rc == ERROR_SUCCESS ? L"opened" : (rc == ERROR_FILE_NOT_FOUND ? L"notfound" : L"error"));
    if (rc == ERROR_SUCCESS) {
        RegCloseKey(h);
    }

    rc = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Oracle\\VirtualBox Guest Additions", 0, KEY_READ, &h);
    Result(L"reg_hkcu_vbox_open", L"%ls",
        rc == ERROR_SUCCESS ? L"opened" : (rc == ERROR_FILE_NOT_FOUND ? L"notfound" : L"error"));
    if (rc == ERROR_SUCCESS) {
        RegCloseKey(h);
    }

    bool seenVmware = false;
    bool seenVbox = false;
    rc = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_ENUMERATE_SUB_KEYS, &h);
    if (rc == ERROR_SUCCESS) {
        for (DWORD i = 0;; ++i) {
            wchar_t name[256] = {};
            DWORD cch = _countof(name);
            if (RegEnumKeyExW(h, i, name, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                break;
            }
            if (_wcsicmp(name, L"VMware, Inc.") == 0) {
                seenVmware = true;
            }
            if (_wcsicmp(name, L"Oracle") == 0) {
                // 再看一眼 Oracle 下面的 VirtualBox 子键是否还在
                HKEY sub = nullptr;
                if (RegOpenKeyExW(h, L"Oracle", 0, KEY_READ, &sub) == ERROR_SUCCESS) {
                    HKEY vb = nullptr;
                    if (RegOpenKeyExW(sub, L"VirtualBox Guest Additions", 0, KEY_READ, &vb) == ERROR_SUCCESS) {
                        seenVbox = true;
                        RegCloseKey(vb);
                    }
                    RegCloseKey(sub);
                }
            }
        }
        RegCloseKey(h);
    }
    Result(L"reg_enum_hkcu_vmware", L"%ls", seenVmware ? L"listed" : L"hidden");
    Result(L"reg_enum_hkcu_vbox", L"%ls", seenVbox ? L"listed" : L"hidden");

    struct RegItem { const wchar_t* key; const wchar_t* path; const wchar_t* value; };
    static const RegItem kItems[] = {
        { L"reg_bios_manufacturer", L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer" },
        { L"reg_bios_product", L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName" },
        { L"reg_bios_vendor", L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVendor" },
        { L"reg_disk_enum0", L"SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum", L"0" },
        { L"reg_cpu_name", L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString" },
    };
    for (const auto& it : kItems) {
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, it.path, 0, KEY_READ, &k) != ERROR_SUCCESS) {
            Result(it.key, L"<open-failed>");
            continue;
        }
        wchar_t buf[512] = {};
        DWORD cb = sizeof(buf);
        DWORD type = 0;
        const LONG r = RegQueryValueExW(k, it.value, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb);
        RegCloseKey(k);
        if (r == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            Result(it.key, L"%ls", buf);
        } else {
            Result(it.key, L"<query-failed>");
        }
    }
}

void CheckFilesAndModules(const std::wstring& dir)
{
    const std::wstring sysFile = dir + L"\\VBoxGuest.sys";

    const DWORD attr = GetFileAttributesW(sysFile.c_str());
    Result(L"file_vboxguest_attr", L"%ls", attr == INVALID_FILE_ATTRIBUTES ? L"notfound" : L"exists");

    HANDLE hf = CreateFileW(sysFile.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, 0, nullptr);
    Result(L"file_vboxguest_open", L"%ls", hf == INVALID_HANDLE_VALUE ? L"notfound" : L"opened");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
    }

    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    const BOOL ex = GetFileAttributesExW(sysFile.c_str(), GetFileExInfoStandard, &fad);
    Result(L"file_vboxguest_ex", L"%ls", ex ? L"exists" : L"notfound");

    WIN32_FIND_DATAW fd = {};
    HANDLE fh = FindFirstFileW(sysFile.c_str(), &fd);
    Result(L"file_vboxguest_find", L"%ls", fh == INVALID_HANDLE_VALUE ? L"notfound" : L"found");
    if (fh != INVALID_HANDLE_VALUE) {
        FindClose(fh);
    }

    // 设备对象（真机上本来就没有，只看 hook 会不会误伤 / 崩溃）
    HANDLE dev = CreateFileW(L"\\\\.\\VBoxGuest", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, 0, nullptr);
    Result(L"device_vboxguest_open", L"%ls", dev == INVALID_HANDLE_VALUE ? L"notfound" : L"opened");
    if (dev != INVALID_HANDLE_VALUE) {
        CloseHandle(dev);
    }

    // 模块：LoadLibrary + GetModuleHandle 双查
    const std::wstring dll = dir + L"\\vmGuestLib.dll";
    HMODULE hm = LoadLibraryW(dll.c_str());
    Result(L"module_load_vmguestlib", L"%ls", hm ? L"loaded" : L"null");
    HMODULE hg = GetModuleHandleW(L"vmGuestLib.dll");
    Result(L"module_get_vmguestlib", L"%ls", hg ? L"present" : L"null");
    if (hm) {
        FreeLibrary(hm);
    }
}

void CheckWindow()
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"VBoxTrayToolWndClass";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"VBoxTrayToolWndClass", L"VBoxTray", WS_OVERLAPPEDWINDOW,
        0, 0, 120, 60, nullptr, nullptr, wc.hInstance, nullptr);
    if (!hw) {
        Result(L"window_created", L"no");
        return;
    }
    Result(L"window_created", L"yes");

    HWND f1 = FindWindowW(nullptr, L"VBoxTray");
    Result(L"window_find_by_title", L"%ls", f1 ? L"found" : L"null");
    HWND f2 = FindWindowW(L"VBoxTrayToolWndClass", nullptr);
    Result(L"window_find_by_class", L"%ls", f2 ? L"found" : L"null");
    HWND f3 = FindWindowExW(nullptr, nullptr, L"VBoxTrayToolWndClass", nullptr);
    Result(L"window_findex_by_class", L"%ls", f3 ? L"found" : L"null");

    struct EnumCtx { int count; };
    EnumCtx ctx = { 0 };
    EnumWindows([](HWND h, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<EnumCtx*>(lp);
        wchar_t title[64] = {};
        GetWindowTextW(h, title, _countof(title));
        if (wcscmp(title, L"VBoxTray") == 0) {
            ++c->count;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));
    Result(L"window_enum_count", L"%d", ctx.count);

    DestroyWindow(hw);
}

void CheckProcess()
{
    bool found = false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe = {};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, L"VBoxTray.exe") == 0) {
                    found = true;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    Result(L"process_vboxtray", L"%ls", found ? L"listed" : L"hidden");
}

void CheckFirmware()
{
    std::wstring mfg;
    std::wstring prod;
    std::wstring biosVendor;
    int vmHits = 0;

    const UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (sz > 0) {
        std::vector<BYTE> fw(sz + 16);
        const UINT got = GetSystemFirmwareTable('RSMB', 0, fw.data(), sz);
        if (got > 0) {
            std::vector<SmbiosStruct> structs;
            // GetSystemFirmwareTable('RSMB') 返回 RawSMBIOSData：
            //   [0] Used20CallingMethod [1] Major [2] Minor [3] DmiRevision [4..7] Length
            // 真正的 SMBIOS 结构从偏移 8 开始
            if (got > 8) {
                ParseSmbios(fw.data() + 8, got - 8, structs);
            }
            for (const auto& s : structs) {
                if (s.type == 0 && s.strings.size() > 0) {
                    biosVendor = WidenAscii(s.strings[0]);
                } else if (s.type == 1) {
                    if (s.strings.size() > 0) {
                        mfg = WidenAscii(s.strings[0]);
                    }
                    if (s.strings.size() > 1) {
                        prod = WidenAscii(s.strings[1]);
                    }
                }
            }
            std::string raw(reinterpret_cast<const char*>(fw.data()), got);
            std::string lower = raw;
            for (auto& c : lower) {
                if (c >= 'A' && c <= 'Z') {
                    c = static_cast<char>(c + 32);
                }
            }
            static const char* kKw[] = { "vmware", "virtualbox", "vbox", "qemu", "innotek", "bochs", "xen", "bhyve", "parallels" };
            for (const char* k : kKw) {
                size_t pos = 0;
                while ((pos = lower.find(k, pos)) != std::string::npos) {
                    ++vmHits;
                    pos += strlen(k);
                }
            }
        }
    }
    Result(L"fw_smbios_manufacturer", L"%ls", mfg.c_str());
    Result(L"fw_smbios_product", L"%ls", prod.c_str());
    Result(L"fw_smbios_bios_vendor", L"%ls", biosVendor.c_str());
    Result(L"fw_raw_vm_keyword_hits", L"%d", vmHits);
}

void CheckNetwork()
{
    ULONG sz = 0;
    GetAdaptersInfo(nullptr, &sz);
    if (sz == 0) {
        Result(L"net_mac0", L"<no-adapter>");
        return;
    }
    std::vector<BYTE> buf(sz + 64);
    ULONG sz2 = static_cast<ULONG>(buf.size());
    if (GetAdaptersInfo(reinterpret_cast<PIP_ADAPTER_INFO>(buf.data()), &sz2) != NO_ERROR) {
        Result(L"net_mac0", L"<query-failed>");
        return;
    }
    auto* a = reinterpret_cast<PIP_ADAPTER_INFO>(buf.data());
    if (a->AddressLength >= 6) {
        Result(L"net_mac0", L"%02X-%02X-%02X-%02X-%02X-%02X",
            a->Address[0], a->Address[1], a->Address[2], a->Address[3], a->Address[4], a->Address[5]);
    } else {
        Result(L"net_mac0", L"<short>");
    }
    Result(L"net_desc0", L"%hs", a->Description);
}

void CheckSystem()
{
    SYSTEM_INFO si = {};
    GetSystemInfo(&si);
    Result(L"sys_cpus", L"%lu", si.dwNumberOfProcessors);
    Result(L"sys_active_cpus", L"%lu", GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));

    MEMORYSTATUSEX ms = {};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        Result(L"sys_mem_mb", L"%llu", ms.ullTotalPhys / (1024ULL * 1024ULL));
    } else {
        Result(L"sys_mem_mb", L"<failed>");
    }
    MEMORYSTATUS msl = {};
    msl.dwLength = sizeof(msl);
    GlobalMemoryStatus(&msl);
    Result(L"sys_mem_mb_legacy", L"%llu", static_cast<unsigned long long>(msl.dwTotalPhys) / (1024ULL * 1024ULL));
    Result(L"sys_screen", L"%dx%d", GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
}

// 显示适配器枚举（EnumDisplayDevices 路径，和 SetupAPI 是两条独立的面）
void CheckDisplayEnum()
{
    DISPLAY_DEVICEW dd = {};
    dd.cb = sizeof(dd);
    if (!EnumDisplayDevicesW(nullptr, 0, &dd, 0)) {
        Result(L"av_display_desc", L"<none>");
        Result(L"av_display_vm_hits", L"-1");
        return;
    }
    Result(L"av_display_desc", L"%ls", dd.DeviceString);
    Result(L"av_display_id", L"%ls", dd.DeviceID);
    int hits = 0;
    const std::wstring s = LowerW(dd.DeviceString);
    static const wchar_t* const kKw[] = {
        L"vmware", L"virtualbox", L"vbox", L"qemu", L"virtio", L"hyper-v", L"red hat",
        L"parallels", L"bhyve", L"bochs", L"xen",
    };
    for (const wchar_t* k : kKw) {
        if (s.find(k) != std::wstring::npos) {
            ++hits;
        }
    }
    const std::wstring id = LowerW(dd.DeviceID);
    static const wchar_t* const kVendors[] = {
        L"ven_15ad", L"ven_80ee", L"ven_1af4", L"ven_1234", L"ven_1414", L"ven_5853",
        L"ven_1ab8", L"ven_1b36",
    };
    for (const wchar_t* v : kVendors) {
        if (id.find(v) != std::wstring::npos) {
            ++hits;
        }
    }
    Result(L"av_display_vm_hits", L"%d", hits);
}

void CheckSetupApi()
{
    HDEVINFO dev = SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, nullptr, nullptr, DIGCF_PRESENT);
    if (dev == INVALID_HANDLE_VALUE) {
        Result(L"dev_display_desc", L"<no-class>");
        return;
    }
    SP_DEVINFO_DATA did = {};
    did.cbSize = sizeof(did);
    if (SetupDiEnumDeviceInfo(dev, 0, &did)) {
        wchar_t desc[256] = {};
        DWORD rt = 0;
        if (SetupDiGetDeviceRegistryPropertyW(dev, &did, SPDRP_DEVICEDESC, &rt,
                reinterpret_cast<PBYTE>(desc), sizeof(desc), nullptr)) {
            Result(L"dev_display_desc", L"%ls", desc);
        } else {
            Result(L"dev_display_desc", L"<query-failed>");
        }
        wchar_t inst[256] = {};
        if (SetupDiGetDeviceInstanceIdW(dev, &did, inst, _countof(inst), nullptr)) {
            Result(L"dev_display_instance", L"%ls", inst);
        }
    } else {
        Result(L"dev_display_desc", L"<no-device>");
    }
    SetupDiDestroyDeviceInfoList(dev);
}

void CheckServices()
{
    int hits = -1;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (scm) {
        DWORD needed = 0;
        DWORD count = 0;
        DWORD resume = 0;
        std::vector<BYTE> buf(256 * 1024);
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
            buf.data(), static_cast<DWORD>(buf.size()), &needed, &count, &resume, nullptr);
        if (!ok && GetLastError() == ERROR_MORE_DATA) {
            buf.resize(needed + 4096);
            resume = 0;
            ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                buf.data(), static_cast<DWORD>(buf.size()), &needed, &count, &resume, nullptr);
        }
        if (ok) {
            hits = 0;
            const auto* arr = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
            for (DWORD i = 0; i < count; ++i) {
                if (arr[i].lpServiceName && IsVmLike(arr[i].lpServiceName)) {
                    ++hits;
                }
            }
        }
        CloseServiceHandle(scm);
    }
    Result(L"svc_vm_hits", L"%d", hits);
}

void CheckDrivers()
{
    int hits = -1;
    LPVOID bases[2048] = {};
    DWORD needed = 0;
    if (EnumDeviceDrivers(bases, sizeof(bases), &needed)) {
        DWORD n = needed / sizeof(LPVOID);
        if (n > 2048) {
            n = 2048;
        }
        hits = 0;
        for (DWORD i = 0; i < n; ++i) {
            wchar_t nm[260] = {};
            if (GetDeviceDriverBaseNameW(bases[i], nm, _countof(nm)) && IsVmLike(nm)) {
                ++hits;
            }
        }
    }
    Result(L"drv_vm_hits", L"%d", hits);
}

// ---------------------------------------------------------------------------
// ntdll 直调（绕过 Win32 层，验证 ntdll 层 hook）
// ---------------------------------------------------------------------------

struct ProbeUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct ProbeObjectAttributes {
    ULONG Length;
    HANDLE RootDirectory;
    ProbeUnicodeString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

typedef NTSTATUS(NTAPI* PNtOpenKey)(PHANDLE, ACCESS_MASK, const ProbeObjectAttributes*);
typedef NTSTATUS(NTAPI* PNtQueryValueKey)(HANDLE, const ProbeUnicodeString*, ULONG, PVOID, ULONG, PULONG);
struct ProbeIoStatusBlock {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};
typedef NTSTATUS(NTAPI* PNtOpenFile)(PHANDLE, ACCESS_MASK, const ProbeObjectAttributes*, ProbeIoStatusBlock*, ULONG, ULONG);
typedef NTSTATUS(NTAPI* PNtQueryAttributesFile)(const ProbeObjectAttributes*, PVOID);
typedef NTSTATUS(NTAPI* PNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

ProbeUnicodeString MakeUs(const std::wstring& s)
{
    ProbeUnicodeString us = {};
    us.Buffer = const_cast<wchar_t*>(s.c_str());
    us.Length = static_cast<USHORT>(s.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((s.size() + 1) * sizeof(wchar_t));
    return us;
}

std::wstring CurrentUserSidString()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        return L"";
    }
    DWORD need = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &need);
    std::vector<BYTE> buf(need);
    std::wstring result;
    if (need && GetTokenInformation(tok, TokenUser, buf.data(), need, &need)) {
        auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
        LPWSTR sidStr = nullptr;
        if (ConvertSidToStringSidW(tu->User.Sid, &sidStr)) {
            result = sidStr;
            LocalFree(sidStr);
        }
    }
    CloseHandle(tok);
    return result;
}

void CheckNtdll()
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        Result(L"ntdll_available", L"no");
        return;
    }
    const auto ntOpenKey = reinterpret_cast<PNtOpenKey>(GetProcAddress(ntdll, "NtOpenKey"));
    const auto ntQueryValueKey = reinterpret_cast<PNtQueryValueKey>(GetProcAddress(ntdll, "NtQueryValueKey"));
    const auto ntOpenFile = reinterpret_cast<PNtOpenFile>(GetProcAddress(ntdll, "NtOpenFile"));
    const auto ntQueryAttributesFile = reinterpret_cast<PNtQueryAttributesFile>(GetProcAddress(ntdll, "NtQueryAttributesFile"));
    const auto ntQuerySystemInformation = reinterpret_cast<PNtQuerySystemInformation>(GetProcAddress(ntdll, "NtQuerySystemInformation"));

    // 1) NtOpenKey: \REGISTRY\USER\<SID>\Software\VMware, Inc.
    {
        const std::wstring path = L"\\REGISTRY\\USER\\" + CurrentUserSidString() + L"\\Software\\VMware, Inc.";
        ProbeUnicodeString us = MakeUs(path);
        ProbeObjectAttributes oa = {};
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        HANDLE h = nullptr;
        const NTSTATUS st = ntOpenKey ? ntOpenKey(&h, KEY_READ, &oa) : static_cast<NTSTATUS>(-1);
        if (st >= 0 && h) {
            CloseHandle(h);
            Result(L"ntdll_reg_vmware_open", L"opened");
        } else {
            Result(L"ntdll_reg_vmware_open", L"blocked");
        }
    }

    // 2) NtQueryValueKey: HKLM\HARDWARE\DESCRIPTION\System\BIOS SystemManufacturer
    {
        const std::wstring path = L"\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS";
        ProbeUnicodeString us = MakeUs(path);
        ProbeObjectAttributes oa = {};
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        HANDLE h = nullptr;
        const NTSTATUS st = ntOpenKey ? ntOpenKey(&h, KEY_READ, &oa) : static_cast<NTSTATUS>(-1);
        std::wstring val = L"<open-failed>";
        if (st >= 0 && h) {
            const std::wstring vn = L"SystemManufacturer";
            ProbeUnicodeString vus = MakeUs(vn);
            BYTE buf[1024] = {};
            ULONG ret = 0;
            if (ntQueryValueKey && ntQueryValueKey(h, &vus, 2, buf, sizeof(buf), &ret) >= 0) {
                ULONG dataLen = 0;
                memcpy(&dataLen, buf + 8, 4);
                const wchar_t* data = reinterpret_cast<const wchar_t*>(buf + 12);
                size_t chars = dataLen / sizeof(wchar_t);
                while (chars > 0 && data[chars - 1] == 0) {
                    --chars;
                }
                val.assign(data, chars);
            } else {
                val = L"<query-failed>";
            }
            CloseHandle(h);
        }
        Result(L"ntdll_reg_bios_mfg", L"%ls", val.c_str());
    }

    // 3) NtQueryAttributesFile / NtOpenFile: \??\<testdir>\VBoxGuest.sys
    {
        std::wstring ntDir = GetTestDir();
        for (auto& c : ntDir) {
            if (c == L'/') {
                c = L'\\';
            }
        }
        const std::wstring ntFile = L"\\??\\" + ntDir + L"\\VBoxGuest.sys";
        ProbeUnicodeString us = MakeUs(ntFile);
        ProbeObjectAttributes oa = {};
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        BYTE fbi[64] = {}; // FILE_BASIC_INFORMATION
        const NTSTATUS st = ntQueryAttributesFile ? ntQueryAttributesFile(&oa, &fbi) : static_cast<NTSTATUS>(-1);
        Result(L"ntdll_file_vboxguest_attr", L"%ls", st >= 0 ? L"exists" : L"notfound");
        HANDLE h = nullptr;
        ProbeIoStatusBlock iosb = {};
        constexpr ULONG kFileOpen = 0x40; // FILE_NON_DIRECTORY_FILE
        const NTSTATUS st2 = ntOpenFile ? ntOpenFile(&h, GENERIC_READ, &oa, &iosb, FILE_SHARE_READ, kFileOpen) : static_cast<NTSTATUS>(-1);
        if (st2 >= 0 && h) {
            CloseHandle(h);
            Result(L"ntdll_file_vboxguest_open", L"opened");
        } else {
            Result(L"ntdll_file_vboxguest_open", L"blocked");
        }
    }

    // 4) NtQuerySystemInformation(SystemProcessInformation) 找 VBoxTray.exe
    {
        ULONG need = 0;
        bool found = false;
        if (ntQuerySystemInformation) {
            ntQuerySystemInformation(5, nullptr, 0, &need);
            std::vector<BYTE> buf(need + 65536);
            const NTSTATUS st = ntQuerySystemInformation(5, buf.data(), static_cast<ULONG>(buf.size()), &need);
            if (st >= 0) {
                size_t off = 0;
                while (off + 72 <= buf.size()) {
                    const BYTE* p = buf.data() + off;
                    ULONG next = 0;
                    memcpy(&next, p, 4);
                    USHORT nameLen = 0;
                    memcpy(&nameLen, p + 56, 2);
                    PWSTR nameBuf = nullptr;
                    memcpy(&nameBuf, p + 64, sizeof(nameBuf));
                    if (nameBuf && nameLen) {
                        const std::wstring nm(nameBuf, nameLen / sizeof(wchar_t));
                        if (LowerW(nm).find(L"vboxtray") != std::wstring::npos) {
                            found = true;
                        }
                    }
                    if (!next) {
                        break;
                    }
                    off += next;
                }
            }
        }
        Result(L"ntdll_proc_vboxtray", L"%ls", found ? L"listed" : L"hidden");
    }

    // 5) VMP 的 kernel debugger 检查：NtQuerySystemInformation(35 = SystemKernelDebuggerInformation)
    //    loader.cc L1854-1859：NT_SUCCESS && DebuggerEnabled && !DebuggerNotPresent ⇒ 判调试器
    if (ntQuerySystemInformation) {
        struct { BYTE enabled; BYTE notPresent; } info = { 0xFF, 0xFF };
        const NTSTATUS st = ntQuerySystemInformation(35, &info, sizeof(info), nullptr);
        Result(L"ntdll_kdbg", L"%ls:%u:%u", st >= 0 ? L"ok" : L"err",
            static_cast<unsigned>(info.enabled), static_cast<unsigned>(info.notPresent));
    }
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    DWORD holdMs = 0;
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--hold") == 0 && i + 1 < argc) {
            holdMs = static_cast<DWORD>(wcstoul(argv[++i], nullptr, 10));
        }
    }

    const std::wstring testDir = GetTestDir();
    wprintf(L"vmprobe pid=%lu testdir=%ls\n", GetCurrentProcessId(), testDir.c_str());
    fflush(stdout);

    CheckCpuid();
    CheckCpuidDynamic();
    ReportSelfCrc(L"vmp_selfcrc_before");
    CheckCpuidProtSection(L"vmpsec", kVmpSectionCode, sizeof(kVmpSectionCode));
    CheckCpuidProtSection(L"themsec", kThemidaSectionCode, sizeof(kThemidaSectionCode));
    ReportSelfCrc(L"vmp_selfcrc_after");
    CheckVmp();
    CheckGenericAntiVm();
    CheckRegistry();
    CheckFilesAndModules(testDir);
    CheckWindow();
    CheckProcess();
    CheckFirmware();
    CheckNetwork();
    CheckSystem();
    CheckSetupApi();
    CheckDisplayEnum();
    CheckServices();
    CheckDrivers();
    CheckNtdll();

    if (holdMs > 0) {
        const DWORD step = holdMs / 3;
        for (int round = 0; round < 3; ++round) {
            Sleep(step);
            const CpuidSnapshot c = ReadCpuid();
            const std::wstring sysFile = testDir + L"\\VBoxGuest.sys";
            const DWORD attr = GetFileAttributesW(sysFile.c_str());
            Result(L"late_cpuid_hypervisor_bit", L"%d:%u", round, c.hypervisorBit);
            Result(L"late_file_vboxguest_attr", L"%d:%ls", round,
                attr == INVALID_FILE_ATTRIBUTES ? L"notfound" : L"exists");
        }
    }
    return 0;
}
