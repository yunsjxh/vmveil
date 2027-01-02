//
// hooks_cpuid.cpp —— CPUID 指令级拦截（int3 + VEH 仿真）。
//
// 为什么不能像普通 API 那样用 MinHook：CPUID 是特权指令，用户态没有可挂的
// 函数入口（编译器把 __cpuid 直接内联成 0F A2）。常见做法有三种：
//   ① 驱动层 CPUID 拦截（本工具是纯用户态，不碰）
//   ② TF 单步每条指令（太慢）
//   ③ 把进程里所有可执行内存中「指令边界上的」0F A2 改成 CC 90，让 #BP 进 VEH，
//      在 VEH 里执行真正的 CPUID、按策略改写结果、把 RIP 推过 2 字节 —— 本文件用这种。
//      ★ 不能裸字节匹配 0F A2：它可能藏在别的指令的操作数里（call rel32 偏移 /
//        [rip+disp]），改了就崩；见下面「CPUID 站点收集」一节。
//
// 关键细节（每条都踩过）：
//   · 自己的模块必须跳过扫描：VEH 里调 __cpuidex 生成的也是 CPUID，
//     把 DLL 自己补了就会无限递归。
//   · 补丁顺序必须是「先写 0xCC 再写 0x90」：另一线程若正停在指令上，
//     先撞到 CC 会被 VEH 接住并仿真；反过来会先执行 0x90（nop）再撞上
//     无人处理的 CC ⇒ 目标进程崩溃。
//   · VEH 必须在打补丁之前挂上。
//   · 跨页的 CPUID（地址低 12 位 == 0xFFF）不处理：两页保护属性可能不同。
//   · 打补丁 / 还原时挂起其余线程（与 MinHook 的做法一致），避免半截字节被取指。
//   · 调用方开着 TF（单步）撞上 CC 时，RIP 只能推到 site+1（0x90 填充字节），
//     让 CPU 自己单步它 ⇒ #DB 异常地址 = site+2，与真机执行完 cpuid 完全一致。
//     壳就是靠这个字节判 VM 的（见 CpuidVeh 里的注释）。
//
// 持续拦截（v2，cpuid_continuous=1）：
//   一次性扫描只能盖住「注入时已经在内存里」的代码。壳 / JIT 会把代码页
//   先解密 / 生成到 RW 内存，再 VirtualProtect 成可执行 —— 那些 CPUID 在
//   扫描时还不存在。所以：
//     · hooks_ntdll.cpp 挂住 NtProtectVirtualMemory / NtAllocateVirtualMemory，
//       区域一变可执行就调用 CpuidNotifyExecutableRegion() 入队；
//     · 本文件的后台 worker 线程出队后扫该区域、补新的 CPUID（补丁时才挂起线程）；
//     · 可写且可执行的区域（RWX，代码可能稍后才写进去）进「热区」表，
//       每 120ms 复扫一次，最多 50 次（≈6s）。
//   ★ g_sites 只由 worker（或安装线程）在「挂起其余线程」期间修改，且启动时
//     reserve 了上限容量 —— 插入不重新分配，VEH 里二分查找的指针不会悬空。
//
// 策略：
//   · 叶 1 ECX bit31（hypervisor present）清零
//   · 叶 0x40000000 ~ 0x400000FF 全部清零（hypervisor 厂商串 / 接口版本）
//   · 可选：叶 0x80000002~0x80000004 处理器品牌串替换为 cpu_brand
//   · cpuid_hide 且没配 cpu_brand 时：品牌串带 QEMU/Virtual/KVM/VMware 等字样会自动
//     换成常见真机品牌（各家保护器都会顺手查 CPU 品牌串）
//   · selftest_fake_hypervisor=1 时反过来伪造 VMware（用来证明拦截真的生效）
//   · cpuid_hyperv_root=1 时改成伪装「Hyper-V 根分区」（VMP 的宿主机豁免快路径，
//     见 EmulateAndSpoof 里的注释）
//   · cpuid_defer_sections（默认 auto）命中的段注入时先不补，保住壳的 loader CRC，
//     等它自己把段重新改保护后再补（见「延迟补丁」那一节）
//     auto = 非标准节名的可执行节，但只认「主模块 + 非 Windows 目录的模块」——
//     System32 里那些 fothk / SCPCFG / RT / PAGE / .ndr64 不是壳的段，不登记
//

#include "antivm_common.h"
#include "antivm_lde.h"
#include <intrin.h>
#include <tlhelp32.h>
#include <wchar.h>
#include <algorithm>
#include <utility>
#include <vector>

namespace Antivm {
namespace {

struct Site {
    BYTE* addr;
    DWORD oldProtect;
    BYTE kind;   // 0 = CPUID（CC 90），1 = VMCALL/VMMCALL（0F 0B 90），
                 // 2 = 热点 CPUID 热升级后的 5 字节 JMP 跳板（见「快路径」一节）
    BYTE orig2;  // kind==1 时保存第 3 字节（0xC1=VMCALL，0xD9=VMMCALL）
    volatile LONG hits;   // VEH 命中次数（判断热点）
    volatile LONG flags;  // bit0 = 见过 TF 单步（禁止升级）；bit1 = 请求升级；
                          // bit2 = 壳自身段（.vmp* 等）里的站点（不改叶 1 的 EBX[23:16]）
    BYTE* tramp;          // kind==2：跳板地址（在 g_trampPool 里）
    BYTE coverLen;        // kind==2：被 JMP 覆盖的原指令总长（>=5）
    BYTE orig[16];        // kind==2：被覆盖的原始字节（orig[0..1] 恒为 0F A2）
};

// flags bit2：站点落在壳自己的可执行段（非标准节名，如 .vmp00/.vmp01）里。
// 这类站点做叶 1 伪装时**不能**改 EBX[23:16]（逻辑核数补齐）：
//   VMP 3.5 每个虚拟化函数入口都做 CPU 一致性校验（core/intel.cc L15880 起）：
//     loader 启动时逐 CPU 调 __cpuid(1)，用 (eax + (ebx & 0xffffff) + OSBuild<<7)
//       ^ loader_data 算“CPU 指纹”存进 loader_data.cpu_hash[]；
//     运行时每个虚拟化函数入口再算一遍比对，不一致就 mov eax,0DEADC0DEh;
//       push 0; ret（崩在 rip=0）。
//   loader 自己的 __cpuid(1) 在壳的原生代码里（不是我们补点的目标），返回真机值
//   （VMware: EBX[23:16]=0）；而壳内 VM handler 若被我们补点后返回 EBX[23:16]=核数(2)，
//   两边指纹对不上 ⇒ 直接 DEADC0DE 崩。核数补齐只对目标程序自己的 CPUID 有意义
//   （VMAware THREAD_MISMATCH 用），壳段里的站点保持真值即可两边一致。
constexpr LONG kSiteFlagShell = 4;

bool IsInShellExecSection(const BYTE* addr);
bool FindShellExecSection(const BYTE* addr, bool* fileBacked, DWORD* rawSize);
bool SectionMatchesDefer(const char* name8, DWORD rawSize, DWORD rawPtr, bool allowAuto);

constexpr size_t kMaxSites = 65536;

std::vector<Site> g_sites; // 按地址升序；容量一次性 reserve，绝不重新分配
PVOID g_veh = nullptr;
volatile LONG g_patched = 0;
bool g_nativeHypervRoot = false; // 本机原生 CPUID 是否已经是 Hyper-V 根分区（宿主机）

bool IsOurModule(const BYTE* p)
{
    if (!g_hSelf) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_hSelf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(g_hSelf) + dos->e_lfanew);
    const BYTE* base = reinterpret_cast<const BYTE*>(g_hSelf);
    return p >= base && p < base + nt->OptionalHeader.SizeOfImage;
}

bool IsExecProtect(DWORD prot)
{
    const DWORD p = prot & 0xFF;
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ ||
        p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

bool IsWritableExecProtect(DWORD prot)
{
    const DWORD p = prot & 0xFF;
    return p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

// 找 addr 对应的站点（没有返回 nullptr）。手写二分：VEH 里不做任何可能分配内存的事
Site* FindSite(const BYTE* addr)
{
    size_t lo = 0;
    size_t hi = g_sites.size();
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const BYTE* a = g_sites[mid].addr;
        if (a == addr) {
            return &g_sites[mid];
        }
        if (a < addr) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// CPUID 站点收集：按指令边界线性解码，不再裸字节匹配 0F A2
//
// 踩过的坑：以前是字节匹配 0F A2 就补，但 0F A2 会出现在别的指令的操作数里
// （call rel32 的相对偏移、call [rip+disp32] 的 disp 字节……）。把操作数改成
// CC 90 等于直接改坏那条指令 ⇒ 目标进程一恢复运行就崩（vmaware.exe 的
// 0x1400060DD / 0x14001016D 两处，退出码 0xC0000409）。
// 现在只认「解码器从可信起点线性走下来，恰好落在 0F A2 指令上」的站点：
//   · PE 模块：用 .pdata（异常目录）里的函数入口作为可信起点，逐函数扫；
//   · 函数没覆盖到的空隙（手写汇编桩、壳的段、堆上的动态代码）：从空隙起点
//     线性扫，解不出来就跳 1 字节重新同步（覆盖 vmprobe 的 .vmp0 / .themida
//     合成段和 RW→RX / RWX 动态页）。
// ---------------------------------------------------------------------------

bool IsReadableProtect(DWORD prot)
{
    if (prot & PAGE_GUARD) {
        return false;
    }
    const DWORD p = prot & 0xFF;
    return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
        p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

bool IsCompatWrapSite(const BYTE* site)
{
    // 32 位兼容模式（CS=0x23）里，EIP 到 0xFFFFFFFE 执行完 2 字节 CPUID 后回绕到 0。
    // VMAware 的 EIP_OVERFLOW 检查就靠这个：真 CPUID 执行完下一条取指在 0 地址 ⇒
    // AV(rip=0, cs=0x23) ⇒ 它据此判「不是 VM」。把这里补成 CC 90 会变成 #BP，而目标
    // 自己的 VEH 是后注册的（First=1 ⇒ 插在列表头、先于我们被调用），它只对
    // 「AV 且 rip==0 且 cs==0x23」置非 VM 标记，对 #BP 只会按 saved_rsp 恢复上下文
    // ⇒ 目标误判成 VM（实测 VM::eip_overflow() 从 0 变 1）。所以回绕边界上的 CPUID
    // 一律不补，让真 CPUID 去执行。
    return reinterpret_cast<DWORD64>(site) == 0xFFFFFFFEULL;
}

// 从 code 起 len 字节线性解码，把落在 [regionBase, regionEnd) 内的 CPUID 收集进 out。
// strict=true（.pdata 函数内）：解码失败就停 —— 不在数据里猜边界，宁可漏也不误伤；
// strict=false（空隙 / 非模块内存）：解码失败跳 1 字节重新同步。
void SweepCode(BYTE* code, SIZE_T len, bool strict, BYTE* regionBase, BYTE* regionEnd,
    std::vector<Site>& out)
{
    SIZE_T off = 0;
    while (off < len) {
        const antivm_lde::Instr ins = antivm_lde::Decode(code + off, len - off);
        if (ins.len <= 0) {
            if (strict) {
                return;
            }
            ++off;
            continue;
        }
        if (ins.isCpuid) {
            BYTE* site = code + off + ins.cpuidOff;
            if (site >= regionBase && site + 2 <= regionEnd && !IsOurModule(site) &&
                !IsCompatWrapSite(site)) {
                Site s = { site, 0, 0, 0 };
                if (IsInShellExecSection(site)) {
                    s.flags = kSiteFlagShell;
                }
                out.push_back(s);
            }
        }
        off += static_cast<SIZE_T>(ins.len);
    }
}

// 区域属于某个 PE 模块且模块带 .pdata 时：按函数范围扫 + 空隙扫，返回 true。
// 模块没有 .pdata（或不是模块内存）时返回 false，由调用方整段线性扫。
bool TrySweepModuleCode(BYTE* base, SIZE_T size, std::vector<Site>& out)
{
    HMODULE hmod = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(base), &hmod) || !hmod) {
        return false;
    }
    BYTE* modBase = reinterpret_cast<BYTE*>(hmod);
    if (modBase == reinterpret_cast<BYTE*>(g_hSelf)) {
        return true; // 自己的模块：整段跳过（VEH 里会调 __cpuidex，补了会无限递归）
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(modBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(modBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto& opt = nt->OptionalHeader;
    if (opt.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        opt.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        return false;
    }
    const DWORD excRva = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
    const DWORD excSize = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    const DWORD imageSize = opt.SizeOfImage;
    if (!excRva || excSize < sizeof(RUNTIME_FUNCTION) || excRva >= imageSize) {
        return false;
    }

    const DWORD baseRva = static_cast<DWORD>(base - modBase);
    if (baseRva >= imageSize) {
        // 区域起点已经落在镜像末尾之后（SEC_IMAGE 映射按页/64K 向上取整的填充页，
        // 不属于任何节）⇒ 没有代码可扫。踩过：不挡这里，下面空隙扫会越过镜像
        // 去读未提交页 ⇒ worker 线程 0xC0000005
        return true;
    }
    const SIZE_T maxSpan = static_cast<SIZE_T>(imageSize - baseRva);
    DWORD endRva = baseRva + static_cast<DWORD>((std::min)(size, maxSpan));
    if (endRva > imageSize) {
        endRva = imageSize; // 别越过镜像末尾
    }
    const SIZE_T maxBytes = (std::min)(static_cast<SIZE_T>(excSize),
        static_cast<SIZE_T>(imageSize - excRva));
    const size_t n = maxBytes / sizeof(RUNTIME_FUNCTION);
    const auto* rf = reinterpret_cast<const RUNTIME_FUNCTION*>(modBase + excRva);

    std::vector<std::pair<DWORD, DWORD>> covered;
    covered.reserve(64);
    for (size_t i = 0; i < n; ++i) {
        DWORD b = rf[i].BeginAddress;
        DWORD e = rf[i].EndAddress;
        if (b >= e || b >= imageSize) {
            continue;
        }
        if (e > imageSize) {
            e = imageSize;
        }
        if (e <= baseRva || b >= endRva) {
            continue;
        }
        const DWORD cb = (std::max)(b, baseRva);
        const DWORD ce = (std::min)(e, endRva);
        covered.push_back({ cb, ce });

        BYTE* fbegin = modBase + b;
        if (b < baseRva || e > endRva) {
            // 函数不完整落在区域内：先确认起点/终点页能读（可能是 PAGE_EXECUTE / 未提交）
            MEMORY_BASIC_INFORMATION mbi = {};
            if (!VirtualQuery(fbegin, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
                !IsReadableProtect(mbi.Protect)) {
                continue; // 区域内的那截也不扫（不在半截指令上猜边界）
            }
            if (e > endRva) {
                MEMORY_BASIC_INFORMATION mbi2 = {};
                if (!VirtualQuery(modBase + e - 1, &mbi2, sizeof(mbi2)) || mbi2.State != MEM_COMMIT ||
                    !IsReadableProtect(mbi2.Protect)) {
                    continue;
                }
            }
        }
        SweepCode(fbegin, static_cast<SIZE_T>(e - b), true, base, base + size, out);
    }

    std::sort(covered.begin(), covered.end());
    DWORD cur = baseRva;
    for (const auto& r : covered) {
        if (cur < r.first) {
            SweepCode(modBase + cur, static_cast<SIZE_T>(r.first - cur), false, base, base + size, out);
        }
        if (r.second > cur) {
            cur = r.second;
        }
    }
    if (cur < endRva) {
        SweepCode(modBase + cur, static_cast<SIZE_T>(endRva - cur), false, base, base + size, out);
    }
    return true;
}

// 扫一段内存，把 CPUID 站点收集进 out（不在这里打补丁，也不改 g_sites）
// VMP 虚拟机的 CPUID handler 模板：cpuid 后面紧跟 sub r64,0Ch（回退栈）以及
// 往 [r+0Ch]/[r+08h]/[r+04h] 写 eax/ebx/ecx 的指令。VMP 3.5 每个 VM 实例都有一份
// 变异过的 CPUID handler（单文件里几十份），检测代码（ExportedIsVirtualMachinePresent /
// loader 的 VM 检查）是虚拟化的，真正执行的 cpuid 在这些 handler 里；普通线性反汇编
// 会漏掉其中大部分，需要按这个模板直接抓。
bool IsVmpCpuidHandlerLike(const BYTE* site)
{
    __try {
        if (site[0] != 0x0F || site[1] != 0xA2) {
            return false;
        }
        const BYTE* p = site + 2;
        bool hasSub = false;
        bool hasStore = false;
        for (int k = 0; k < 56; ++k) {
            if (p[k] == 0x81 && (p[k + 1] & 0xF8) == 0xE8 &&
                p[k + 2] == 0x0C && p[k + 3] == 0 && p[k + 4] == 0 && p[k + 5] == 0) {
                hasSub = true;
            }
            if (p[k] == 0x89 && (p[k + 1] & 0xC0) == 0x40 && (p[k + 1] & 7) != 4 &&
                (p[k + 2] == 0x0C || p[k + 2] == 0x08 || p[k + 2] == 0x04)) {
                hasStore = true;
            }
        }
        return hasSub && hasStore;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool IsAddrInVmpSection(const BYTE* addr)
{
    HMODULE hm = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(addr), &hm) || !hm) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hm);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(hm) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const BYTE* p = reinterpret_cast<const BYTE*>(hm);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (memcmp(sec[i].Name, ".vmp", 4) != 0) {
            continue;
        }
        const BYTE* sb = p + sec[i].VirtualAddress;
        const BYTE* se = sb + sec[i].Misc.VirtualSize;
        if (addr >= sb && addr < se) {
            return true;
        }
    }
    return false;
}

void CollectSitesInRegion(BYTE* base, SIZE_T size, DWORD prot, std::vector<Site>& out)
{
    if (size < 2) {
        return;
    }
    bool changed = false;
    DWORD oldProt = 0;
    if ((prot & 0xFF) == PAGE_EXECUTE) {
        if (VirtualProtect(base, size, PAGE_EXECUTE_READ, &oldProt)) {
            changed = true;
        }
    }

    // ★ 壳自己的可执行段（非标准节名，如 VMP 的 .vmp00 / .vmp01）单独一套规则：
    //   VMP 的 .vmp* 段只按 CPUID handler 模板精确扫 —— 不做线性反汇编，也不扫
    //   VMCALL 桩。原因：
    //   · .vmp01（文件里自带原始数据：loader 原生代码 + 压缩包）里混着 LZMA 压缩
    //     数据 / 加密字节码，线性反汇编会把数据解成错位指令、误补把压缩源改坏
    //     （踩过：Initialization error 2 / UNPACKER_ERROR）。它同时装着 loader 自己
    //     被虚拟化过的 VM handler —— loader 的虚拟机检测（“Sorry, this application
    //     cannot run under a Virtual Machine.” 弹窗）就跑在它们上面，所以注入时
    //     （loader 还没跑）就得补，不能等“段改成 RX”。
    //   · .vmp00（raw=0，运行时由 loader 解压填充）解压期间一直是 RWX（VMP 到整个
    //     初始化快结束才恢复段保护，见 loader.cc“reset WRITABLE flag”，那在 VM 检测
    //     之后）。所以不能“等 RX”：边写边按模板扫，解压写到哪 handler 就能补到哪
    //     （模板误中数据的概率 ~1e-10/字节，实测 0 误报，不会改坏解压数据）。
    //     这期间绝不能线性反汇编：半成品数据会解出大量假 CPUID、把暂存数据改坏。
    //     虚拟化过的 VMProtectIsVirtualMachinePresent 在 TF 单步检查里执行 CPUID 的
    //     handler 也在 .vmp00，必须在目标调用它之前补上。
    const bool shellSec = FindShellExecSection(base, nullptr, nullptr);
    const bool vmpShell = shellSec && IsAddrInVmpSection(base);
    // 只有「大块」的 .vmp 段才是 VMP pack 的解压目标（.vmp00/.vmp01 都是 MB 级）。
    // 小块的 .vmp 段（几 KB，比如自检探针塞进 .vmp0 的测试代码）走普通壳段规则，
    // 否则 defer 关掉/改 RWX 后按模板扫不到（它不是 VM handler 形态）就漏补了。
    const bool bigVmpShell = vmpShell && size > (256u << 10);
    if (!shellSec) {
        if (!TrySweepModuleCode(base, size, out)) {
            SweepCode(base, size, false, base, base + size, out);
        }
    } else if (bigVmpShell) {
        // 壳段可写+可执行时 loader 正在解压/填充：不要扫（半成品数据会被补坏；
        // 解压完壳会用 NtProtectVirtualMemory 改回不可写，届时通知里同步扫）。
        if (!IsWritableExecProtect(prot) && g_cfg.cpuidHide && size >= 2) {
            for (SIZE_T i = 0; i + 2 <= size; ++i) {
                if (base[i] == 0x0F && base[i + 1] == 0xA2) {
                    BYTE* site = base + i;
                    if (IsAddrInVmpSection(site) && IsVmpCpuidHandlerLike(site)) {
                        Site s = { site, 0, 0, 0 };
                        s.flags = kSiteFlagShell;
                        out.push_back(s);
                    }
                }
            }
        }
    } else {
        // 其它壳段（小 .vmp 段、.themida 等，或 defer 关掉时）：保持原线性扫描
        if (!TrySweepModuleCode(base, size, out)) {
            SweepCode(base, size, false, base, base + size, out);
        }
    }

    // VMCALL / VMMCALL 桩（0F 01 C1 C3 / 0F 01 D9 C3）：壳/检测工具常把它们放在
    // .text 的数据区（const_seg(".text")）或运行时分配的 RWX 页里，不一定落在
    // 函数边界上。直接按 4 字节桩模式找，命中后把前 3 字节改成 UD2+NOP，让
    // VMAware 的 kvm_interception 看到异常 ⇒ 判「没有 hypervisor 拦截超调用」。
    if (!bigVmpShell && g_cfg.cpuidHide && size >= 4) {
        for (SIZE_T i = 0; i + 4 <= size; ++i) {
            BYTE* p = base + i;
            if (p[0] == 0x0F && p[1] == 0x01 && (p[2] == 0xC1 || p[2] == 0xD9) && p[3] == 0xC3 &&
                !IsOurModule(p)) {
                out.push_back({ p, 0, 1, p[2] });
                i += 3;
            }
        }
    }

    if (changed) {
        DWORD tmp = 0;
        VirtualProtect(base, size, oldProt, &tmp);
    }
}

// 目标线程可能在我们扫描的同时把这块内存释放 / 卸载模块（实测：vmaware 启动时
// 加载 tbs.dll 查 TPM 后立刻 FreeLibrary，continuous worker 正扫到一半 ⇒ 读已
// 解除映射的页 ⇒ 0xC0000005 把整个进程带走）。用 SEH 兜住单段扫描：这块读不到
// 就放弃这一段，worker 继续跑。（本函数刻意不放带析构的局部对象，避免 C2712）
void SafeCollectSitesInRegion(BYTE* base, SIZE_T size, DWORD prot, std::vector<Site>& out)
{
    __try {
        CollectSitesInRegion(base, size, prot, out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// 按 VirtualQuery 逐段判断可执行性后收集
void ScanExecutableRange(BYTE* base, SIZE_T size, std::vector<Site>& out)
{
    BYTE* p = base;
    BYTE* end = base + size;
    while (p < end) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (!VirtualQuery(p, &mbi, sizeof(mbi))) {
            break;
        }
        BYTE* rbase = static_cast<BYTE*>(mbi.BaseAddress);
        const SIZE_T rsize = mbi.RegionSize;
        if (rsize == 0) {
            break;
        }
        if (mbi.State == MEM_COMMIT &&
            !(mbi.Protect & PAGE_GUARD) &&
            !(mbi.Protect & PAGE_NOACCESS) &&
            IsExecProtect(mbi.Protect)) {
            SafeCollectSitesInRegion(rbase, rsize, mbi.Protect, out);
        }
        BYTE* next = rbase + rsize;
        if (next <= p) {
            break;
        }
        p = next;
    }
}

void ScanAllExecutableMemory(std::vector<Site>& out)
{
    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    BYTE* p = static_cast<BYTE*>(si.lpMinimumApplicationAddress);
    BYTE* maxAddr = static_cast<BYTE*>(si.lpMaximumApplicationAddress);

    while (p < maxAddr) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (!VirtualQuery(p, &mbi, sizeof(mbi))) {
            p += 0x10000;
            continue;
        }
        BYTE* base = static_cast<BYTE*>(mbi.BaseAddress);
        const SIZE_T size = mbi.RegionSize;
        if (size == 0) {
            break;
        }
        if (mbi.State == MEM_COMMIT &&
            !(mbi.Protect & PAGE_GUARD) &&
            !(mbi.Protect & PAGE_NOACCESS) &&
            IsExecProtect(mbi.Protect)) {
            SafeCollectSitesInRegion(base, size, mbi.Protect, out);
        }
        BYTE* next = base + size;
        if (next <= p) {
            break;
        }
        p = next;
    }
}

// ★ 冻结期间绝不能做任何可能分配堆内存 / 拿锁的事：被挂起的线程里可能正有一个
//   拿着进程堆锁（VMAware 到处 std::string / ostringstream / RtlAddVectored-
//   ExceptionHandler 分配），这时我们再去 push_back / malloc 就会永久死锁（物理机
//   上 vmaware 在 EIP_OVERFLOW 附近「输出停了但没退出」就是这一类）。所以句柄表用
//   固定数组，Freeze 全程零分配、零加锁（只有 CreateToolhelp32Snapshot/OpenThread/
//   SuspendThread 这些系统调用）。
struct ThreadFreezer {
    static constexpr int kMaxFreeze = 512;
    HANDLE threads[kMaxFreeze];
    int count;

    ThreadFreezer() : count(0) {}

    void Freeze()
    {
        if (count > 0) {
            return;
        }
        const DWORD pid = GetCurrentProcessId();
        const DWORD tid = GetCurrentThreadId();
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            return;
        }
        THREADENTRY32 te = {};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID == pid && te.th32ThreadID != tid) {
                    HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                        FALSE, te.th32ThreadID);
                    if (h) {
                        if (count < kMaxFreeze && SuspendThread(h) != static_cast<DWORD>(-1)) {
                            threads[count++] = h;
                        } else {
                            CloseHandle(h);
                        }
                    }
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }

    void Thaw()
    {
        for (int i = 0; i < count; ++i) {
            ResumeThread(threads[i]);
            CloseHandle(threads[i]);
            threads[i] = nullptr;
        }
        count = 0;
    }

    ~ThreadFreezer() { Thaw(); }
};

// 把 cand 里的候选点补成 CC 90 并并入 g_sites（保持升序）。
// ★ 修改 g_sites 必须持有 ThreadFreezer（其它线程都停住 ⇒ 没人在 VEH 里读它）。
// ★ 冻结期间不许打日志（LogLine 可能拿锁，被挂起的线程可能正持有它 ⇒ 死锁）。
// ★ 不要用 FindSite 过滤候选：候选是「内存里真的读到 0F A2」才进来的，而补过的
//   点已经是 CC 90 不会再匹配。g_sites 里同地址的旧条目只可能是过期条目（页被释放后
//   地址又被复用）—— 就地更新，不能跳过（踩过：复用的地址被陈旧条目挡掉 ⇒ 新代码页漏补）。
// ★ 串行化：worker 线程（热区复扫）和目标线程（NtFlushInstructionCache hook 里同步
//   扫）可能同时进来。两个线程并发改 g_sites（一个 insert 到一半被另一个挂起、另一个
//   也 insert ⇒ 堆坏）或互相 SuspendThread 都会出事。
SRWLOCK g_patchLock = SRWLOCK_INIT;

int PatchSites(std::vector<Site>& cand)
{
    if (cand.empty() || !g_veh) {
        return 0;
    }
    std::sort(cand.begin(), cand.end(),
        [](const Site& a, const Site& b) { return a.addr < b.addr; });
    cand.erase(std::unique(cand.begin(), cand.end(),
        [](const Site& a, const Site& b) { return a.addr == b.addr; }), cand.end());

    AcquireSRWLockExclusive(&g_patchLock);

    if (g_sites.size() + cand.size() > kMaxSites) {
        // 表满：宁可漏补也不能让 g_sites 重新分配（VEH 正二分着它）
        LogLine(L"[cpuid] site table full (%zu + %zu), %zu new sites skipped",
            g_sites.size(), cand.size(), cand.size());
        ReleaseSRWLockExclusive(&g_patchLock);
        return 0;
    }

    int patched = 0;
    {
        ThreadFreezer freeze;
        freeze.Freeze();
        for (auto& s : cand) {
            DWORD old = 0;
            const SIZE_T patchLen = (s.kind == 1) ? 3 : 2;
            if (!VirtualProtect(s.addr, patchLen, PAGE_EXECUTE_READWRITE, &old)) {
                continue;
            }
            s.oldProtect = old;
            bool applied = false;
            if (s.kind == 1) {
                if (s.addr[0] == 0x0F && s.addr[1] == 0x01 && s.addr[2] == s.orig2) {
                    s.addr[0] = 0x0F;
                    s.addr[1] = 0x0B; // ud2
                    s.addr[2] = 0x90; // nop（凑够原来的 3 字节）
                    applied = true;
                }
            } else if (s.addr[0] == 0x0F && s.addr[1] == 0xA2) {
                s.addr[0] = 0xCC; // ★ 先 CC 后 90
                s.addr[1] = 0x90;
                applied = true;
            }
            if (applied) {
                auto it = std::lower_bound(g_sites.begin(), g_sites.end(), s.addr,
                    [](const Site& a, BYTE* v) { return a.addr < v; });
                if (it != g_sites.end() && it->addr == s.addr) {
                    *it = s; // 过期条目（地址复用）就地更新
                } else {
                    g_sites.insert(it, s);
                }
                ++patched;
            }
            DWORD tmp = 0;
            VirtualProtect(s.addr, patchLen, old, &tmp);
        }
    }
    ReleaseSRWLockExclusive(&g_patchLock);
    return patched;
}

// 动态判定：addr 是否落在「节名匹配延迟前缀」的节里。
// 安装时那份 g_defer 只覆盖当时已加载的模块；后加载的 VMP DLL 靠这个兜住 ——
// 否则它的 .vmp 段一映射进来（RX）就被我们补了，loader CRC 当场对不上。
struct SecRange {
    BYTE* base;
    SIZE_T size;
};
struct ModSecCache {
    BYTE* modBase;
    SecRange secs[8];
    int count;
};
ModSecCache g_secCache[32];
int g_secCacheCount = 0;

bool ModuleIsUnderWindowsDir(const BYTE* modBase);

bool IsInDeferSectionLiveInner(const BYTE* addr)
{
    if (g_cfg.cpuidDeferSections.empty()) {
        return false;
    }
    HMODULE h = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(addr), &h) || !h) {
        return false;
    }
    BYTE* modBase = reinterpret_cast<BYTE*>(h);
    // 系统 DLL（Windows 目录下）的节永远不算「壳的段」，直接跳过，别占缓存
    if (ModuleIsUnderWindowsDir(modBase)) {
        return false;
    }
    ModSecCache* c = nullptr;
    for (int i = 0; i < g_secCacheCount; ++i) {
        if (g_secCache[i].modBase == modBase) {
            c = &g_secCache[i];
            break;
        }
    }
    if (!c) {
        if (g_secCacheCount >= 32) {
            return false;
        }
        c = &g_secCache[g_secCacheCount++];
        c->modBase = modBase;
        c->count = 0;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(modBase);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(modBase + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections && c->count < 8; ++i) {
                    if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
                        continue;
                    }
                    if (!SectionMatchesDefer(reinterpret_cast<const char*>(sec[i].Name),
                            sec[i].SizeOfRawData, sec[i].PointerToRawData, true)) {
                        continue;
                    }
                    BYTE* b = modBase + sec[i].VirtualAddress;
                    const SIZE_T sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
                    if (sz) {
                        c->secs[c->count++] = { b, sz };
                    }
                }
            }
        }
    }
    for (int i = 0; i < c->count; ++i) {
        if (addr >= c->secs[i].base && addr < c->secs[i].base + c->secs[i].size) {
            return true;
        }
    }
    return false;
}

// 目标线程可能正在 FreeLibrary（vmaware 加载 tbs.dll 查完 TPM 立刻卸载）：
// 这里读模块头 / 节表时模块可能已经解除映射 ⇒ 用 SEH 兜住（worker 线程崩了
// 整个进程就没了）。本函数刻意不放带析构的局部对象，避免 C2712。
bool IsInDeferSectionLive(const BYTE* addr)
{
    __try {
        return IsInDeferSectionLiveInner(addr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// 扫一段区域 → 补新点（不冻结线程地扫，只有真的要补时才冻结）
int ScanAndPatchRange(BYTE* base, SIZE_T size)
{
    // ★ 还没挂进 loader 模块链表的镜像不碰：NtMapViewOfSection 刚映射完 SEC_IMAGE 时
    //   模块还没被 Ldrp 加入 PEB 模块链表（GetModuleHandleEx(FROM_ADDRESS) 找不到它），
    //   此时 loader 还在做重定位 / fixup / DLL 初始化 —— 我们插进去补 CC 90 会踩到
    //   它的初始化过程（踩过：continuous=1 时 vmaware 加载 DEVOBJ/CRYPT32 时随机崩）。
    //   等模块真正加载完了，下一次 NtProtect / NtFlushInstructionCache 通知自然会扫到它。
    {
        MEMORY_BASIC_INFORMATION mbi0 = {};
        HMODULE hmod = nullptr;
        if (VirtualQuery(base, &mbi0, sizeof(mbi0)) && mbi0.Type == MEM_IMAGE &&
            !(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    reinterpret_cast<LPCWSTR>(base), &hmod) && hmod)) {
            return 0;
        }
    }
    std::vector<Site> found;
    ScanExecutableRange(base, size, found);
    if (found.empty()) {
        return 0;
    }

    // 延迟段里的站点：普通命中的只在「区域当前可写+可执行」时才补（壳刚把它
    // NtProtect 成 RWX 解压完）；按 VMP CPUID handler 模板精确命中的不受限。
    // VMP 自己的壳段（.vmp*）另有规则，见 CollectSitesInRegion 开头。
    MEMORY_BASIC_INFORMATION mbi = {};
    const bool writableExec = VirtualQuery(base, &mbi, sizeof(mbi)) && IsWritableExecProtect(mbi.Protect);
    if (!writableExec) {
        std::vector<Site> keep;
        keep.reserve(found.size());
        for (const auto& s : found) {
            if (IsInDeferSectionLive(s.addr) && !IsVmpCpuidHandlerLike(s.addr)) {
                continue;
            }
            keep.push_back(s);
        }
        found.swap(keep);
        if (found.empty()) {
            return 0;
        }
    }

    const int n = PatchSites(found);
    if (n > 0) {
        // 顺手记一下这块区域属于哪个模块（瞬态 DLL 名字对排障很关键：
        // 像 tbs.dll 这种「加载→查完→立刻卸载」的，事后枚举模块列表看不到）
        wchar_t modPath[MAX_PATH] = {};
        const wchar_t* modName = L"(no module)";
        HMODULE hmod = nullptr;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(base), &hmod) && hmod &&
            GetModuleFileNameW(hmod, modPath, MAX_PATH)) {
            const wchar_t* slash = wcsrchr(modPath, L'\\');
            modName = slash ? slash + 1 : modPath;
        }
        LogLine(L"[cpuid] continuous: patched %d new CPUID site(s) in %p+%zu (%ls)", n, base, size, modName);
    }
    return n;
}

// ---------------------------------------------------------------------------
// 持续拦截：区域通知队列 + 热区表 + worker 线程
// ---------------------------------------------------------------------------

constexpr size_t kQueueCap = 512;
constexpr int kHotCap = 16;
constexpr SIZE_T kHotMaxSize = 16u << 20; // 超过 16MB 的区域不做热区复扫
constexpr DWORD kHotIntervalMs = 120;
constexpr int kHotMaxScans = 50;          // ≈6s

struct RegionReq {
    BYTE* base;
    SIZE_T size;
    DWORD prot;
};

SRWLOCK g_qLock = SRWLOCK_INIT;
RegionReq g_queue[kQueueCap];
size_t g_qHead = 0;
size_t g_qTail = 0;
volatile LONG g_qDropped = 0;

HANDLE g_wakeEvent = nullptr;
HANDLE g_stopEvent = nullptr;
HANDLE g_worker = nullptr;
volatile DWORD g_workerTid = 0;

struct HotRegion {
    BYTE* base;
    SIZE_T size;
    DWORD lastTick;
    int scans;
};
HotRegion g_hot[kHotCap];
int g_hotCount = 0;

void EnqueueRegion(BYTE* base, SIZE_T size, DWORD prot, bool wake)
{
    if (!g_wakeEvent) {
        return;
    }
    bool ok = false;
    AcquireSRWLockExclusive(&g_qLock);
    if (g_qTail - g_qHead < kQueueCap) {
        g_queue[g_qTail % kQueueCap] = { base, size, prot };
        ++g_qTail;
        ok = true;
    } else {
        InterlockedIncrement(&g_qDropped);
    }
    ReleaseSRWLockExclusive(&g_qLock);
    if (ok && wake) {
        SetEvent(g_wakeEvent);
    }
}

void HotAdd(BYTE* base, SIZE_T size)
{
    if (size > kHotMaxSize) {
        return;
    }
    for (int i = 0; i < g_hotCount; ++i) {
        if (g_hot[i].base == base) {
            g_hot[i].lastTick = GetTickCount();
            g_hot[i].scans = 0;
            return;
        }
    }
    if (g_hotCount >= kHotCap) {
        return;
    }
    g_hot[g_hotCount].base = base;
    g_hot[g_hotCount].size = size;
    g_hot[g_hotCount].lastTick = GetTickCount();
    g_hot[g_hotCount].scans = 0;
    ++g_hotCount;
}

// ---------------------------------------------------------------------------
// 延迟补丁（CRC 安全）：壳自己的段，注入时先不补
//
// VMP 3.5.1 的 loader 顺序（runtime/loader.cc）：
//     debugger 检查(1791-1907)
//   → loader CRC(1910-1956) / file CRC(1959-2179)
//   → 把自己的段 NtProtectVirtualMemory 成 RWX/RW(2181-2282)
//   → 解包(2285-2322) → fixup / IAT / import
//   → 虚拟机检查(2463-2648)
//   → memory CRC(2651-2713)
//
// loader CRC 覆盖的正是 loader 所在的那几个段（core/pefile.cc:5350 的 CRCTable
// 从 loader_crc_address 所在段一路加到最后）。注入时就把 .vmp0 里的 0F A2 补成
// CC 90 ⇒ CRC 对不上 ⇒ 壳报 "File corrupted!" 直接退出。
//
// 所以：注入时先跳过这些段里的点，等壳自己把段重新改成可写/可执行（那时 CRC
// 已经过了、虚拟机检查还没跑）再补。触发点两个：
//   · NtProtectVirtualMemory 通知（壳走 ntdll 时）：worker 扫该区域自然补上；
//   · worker 轮询 VirtualQuery（壳走直调 syscall、通知收不到时兜底）。
// ---------------------------------------------------------------------------

constexpr int kDeferCap = 64;

struct DeferRange {
    BYTE* base;
    SIZE_T size;
    DWORD prot;   // 当前看到的保护属性
    bool done;    // 已经补过（或区域没了）
    bool sawWritable; // 见过 RWX/WC 状态（壳正在往里填内容）
    int grace;    // 从没进过可写态时，轮询多少次后收工（兜底：不走 NtProtect 的壳）
};
DeferRange g_defer[kDeferCap];
int g_deferCount = 0;

// 「标准节名」白名单：编译器 / 链接器自己生成的节，这些不是壳的段。
// 不在白名单里的可执行节一律当作「保护器 / 壳的段」（auto 模式），这样不用
// 逐个保护器写死节名也能覆盖：.vmp0/.vmp1（VMProtect）、.themida/.winlice
// （Themida/WinLicense）、.enigma*、.obsidium、.adata/.aspack（ASProtect）、
// .nsp*、.pec*、.sforce3、.perplex ……
bool IsStandardSectionNameLow(const char* low)
{
    static const char* const kStd[] = {
        ".text", ".rdata", ".data", ".pdata", ".xdata", ".bss", ".idata", ".edata",
        ".rsrc", ".reloc", ".tls", ".crt", ".gfids", ".00cfg", ".mrdata", ".debug",
        ".sxdata", ".voltbl", ".rtc", ".wpp", ".sdata", ".eh_frame", ".init_array",
        ".fini_array", ".textbss", ".detourc", ".ndata", ".rodata", ".gnu",
        ".didat", ".fptable", ".chksum", ".drectve", ".cormeta", ".linker",
    };
    for (const char* s : kStd) {
        const size_t n = strlen(s);
        if (strncmp(low, s, n) == 0) {
            return true; // 前缀匹配：.CRT$XCA / .text$mn 这类带 $ 的也算标准
        }
    }
    return false;
}

bool IsStandardSectionName(const std::string& low)
{
    return IsStandardSectionNameLow(low.c_str());
}

// 模块是否位于 Windows 目录（System32 / SysWOW64 / WinSxS / SystemApps …）下。
// 主模块（被注入的目标程序本身）永远不算。auto 模式靠这个把系统 DLL 排除掉：
// 它们自带一堆非标准名的可执行节（fothk / SCPCFG / SCPCFGFP / RT / PAGE / .ndr64 …），
// 不是壳的段，登记进来只会白占延迟槽位（kDeferCap）并把它们的 CPUID 误当延迟点。
bool ModuleIsUnderWindowsDir(const BYTE* modBase)
{
    if (!modBase) {
        return false;
    }
    if (modBase == reinterpret_cast<const BYTE*>(GetModuleHandleW(nullptr))) {
        return false; // 主模块永远算「目标自己」
    }
    static wchar_t winDir[MAX_PATH] = {};
    static size_t winDirLen = 0;
    static bool winDirOk = false;
    if (!winDirOk) {
        const UINT n = GetWindowsDirectoryW(winDir, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            winDirLen = n;
            winDirOk = true;
        }
    }
    if (!winDirOk) {
        return false;
    }
    wchar_t path[MAX_PATH * 2] = {};
    if (!GetModuleFileNameW(reinterpret_cast<HMODULE>(const_cast<BYTE*>(modBase)), path, MAX_PATH * 2)) {
        return false;
    }
    if (_wcsnicmp(path, winDir, winDirLen) != 0) {
        return false;
    }
    return path[winDirLen] == L'\0' || path[winDirLen] == L'\\' || path[winDirLen] == L'/';
}

// 找 addr 所在节：返回模块基址 / 节头（可选），以及是否落在「壳的可执行段」里。
// 壳段 = 非 Windows 目录里的模块（主模块也算）× 可执行节 × 非标准节名（.vmp* 等）。
// 不分配内存，随便谁调（worker / 扫描线程）。
bool FindShellExecSection(const BYTE* addr, bool* fileBacked, DWORD* rawSize)
{
    __try {
        HMODULE h = nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(addr), &h) || !h) {
            return false;
        }
        const BYTE* modBase = reinterpret_cast<const BYTE*>(h);
        if (ModuleIsUnderWindowsDir(modBase)) {
            return false;
        }
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(modBase);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
            return false;
        }
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(modBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) {
            return false;
        }
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
                continue;
            }
            char nm[9] = {};
            memcpy(nm, sec[i].Name, 8);
            for (char* q = nm; *q; ++q) {
                if (*q >= 'A' && *q <= 'Z') {
                    *q = static_cast<char>(*q - 'A' + 'a');
                }
            }
            if (IsStandardSectionNameLow(nm)) {
                continue;
            }
            const SIZE_T sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
            const BYTE* sb = modBase + sec[i].VirtualAddress;
            if (addr >= sb && addr < sb + sz) {
                if (fileBacked) {
                    *fileBacked = (sec[i].SizeOfRawData != 0 && sec[i].PointerToRawData != 0);
                }
                if (rawSize) {
                    *rawSize = sec[i].SizeOfRawData;
                }
                return true;
            }
        }
        return false;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool IsInShellExecSection(const BYTE* addr)
{
    return FindShellExecSection(addr, nullptr, nullptr);
}

// 节是否算「延迟补丁」目标：
//   · 显式前缀（cpuid_defer_sections 里写了 .vmp / .themida 等）：按名字匹配，全延迟；
//   · auto / *：非标准节名的可执行节（含文件里自带数据的段）。
//     注入时不补这些段 ⇒ 保住壳的 loader CRC。大块 VMP 段（.vmp00/.vmp01）在
//     扫描侧另有模板精确补点（见 CollectSitesInRegion 开头：模板命中的 handler
//     即使延迟也照补，保护段保护恢复时同步补），不受这里的延迟限制。
bool SectionMatchesDefer(const char* name8, DWORD rawSize, DWORD rawPtr, bool allowAuto)
{
    (void)rawSize;
    (void)rawPtr;
    if (g_cfg.cpuidDeferSections.empty()) {
        return false;
    }
    char nm[9] = {};
    memcpy(nm, name8, 8);
    const std::string low = LowerA(std::string(nm));
    if (low.empty()) {
        return false;
    }
    for (const auto& p : g_cfg.cpuidDeferSections) {
        const std::string pref = LowerA(NarrowAnsi(p));
        if (pref.empty()) {
            continue;
        }
        if (pref == "auto" || pref == "*") {
            // 通用模式：节名不是编译器 / 链接器的标准节 ⇒ 当成壳的段
            if (allowAuto && !IsStandardSectionName(low)) {
                return true;
            }
            continue;
        }
        if (low.compare(0, pref.size(), pref) == 0) {
            return true;
        }
    }
    return false;
}

void AddDeferSectionsOfModule(BYTE* modBase)
{
    if (!modBase || g_deferCount >= kDeferCap) {
        return;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(modBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(modBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const bool allowAuto = !ModuleIsUnderWindowsDir(modBase);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections && g_deferCount < kDeferCap; ++i) {
        // 只认可执行节：延迟是为了「别动壳的代码」，数据节（.didat/.fptable…）没意义，
        // 否则 auto 模式会把系统 DLL 的一堆非标准数据节也算进来
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
            continue;
        }
        if (!SectionMatchesDefer(reinterpret_cast<const char*>(sec[i].Name),
                sec[i].SizeOfRawData, sec[i].PointerToRawData, allowAuto)) {
            continue;
        }
        BYTE* b = modBase + sec[i].VirtualAddress;
        const SIZE_T sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (!sz) {
            continue;
        }
        MEMORY_BASIC_INFORMATION mbi = {};
        DWORD prot = 0;
        if (VirtualQuery(b, &mbi, sizeof(mbi))) {
            prot = mbi.Protect;
        }
        g_defer[g_deferCount++] = { b, sz, prot, false };
        LogLine(L"[cpuid] defer section %.8hs %p+%zu prot=0x%lX", reinterpret_cast<const char*>(sec[i].Name), b, sz, prot);
    }
}

void CollectDeferRanges()
{
    g_deferCount = 0;
    if (g_cfg.cpuidDeferSections.empty()) {
        return;
    }
    // 枚举已加载模块（K32EnumProcessModules 是 kernel32 导出，不用链 psapi）
    typedef BOOL(WINAPI* EnumProcessModules_t)(HANDLE, HMODULE*, DWORD, LPDWORD);
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    const auto enumMods = k32
        ? reinterpret_cast<EnumProcessModules_t>(GetProcAddress(k32, "K32EnumProcessModules"))
        : nullptr;
    if (enumMods) {
        HMODULE mods[256] = {};
        DWORD need = 0;
        if (enumMods(GetCurrentProcess(), mods, sizeof(mods), &need)) {
            const size_t n = (std::min)(static_cast<size_t>(need / sizeof(HMODULE)), static_cast<size_t>(256));
            for (size_t i = 0; i < n; ++i) {
                AddDeferSectionsOfModule(reinterpret_cast<BYTE*>(mods[i]));
            }
            return;
        }
    }
    AddDeferSectionsOfModule(reinterpret_cast<BYTE*>(GetModuleHandleW(nullptr)));
}

bool IsDeferredSite(const BYTE* addr)
{
    for (int i = 0; i < g_deferCount; ++i) {
        if (addr >= g_defer[i].base && addr < g_defer[i].base + g_defer[i].size) {
            return true;
        }
    }
    return false;
}

DWORD WINAPI CpuidWorker(LPVOID)
{
    g_workerTid = GetCurrentThreadId();
    std::vector<RegionReq> batch;
    for (;;) {
        bool deferPending = false;
        for (int i = 0; i < g_deferCount; ++i) {
            if (!g_defer[i].done) {
                deferPending = true;
                break;
            }
        }
        HANDLE waits[2] = { g_stopEvent, g_wakeEvent };
        // 有没补的延迟段时把超时压到 20ms：壳改保护属性到跑虚拟机检查之间很短
        const DWORD w = WaitForMultipleObjects(2, waits, FALSE, deferPending ? 20 : 200);
        if (w == WAIT_OBJECT_0) {
            break; // stop
        }

        batch.clear();
        AcquireSRWLockExclusive(&g_qLock);
        for (size_t i = g_qHead; i < g_qTail; ++i) {
            batch.push_back(g_queue[i % kQueueCap]);
        }
        g_qHead = g_qTail;
        ReleaseSRWLockExclusive(&g_qLock);

        for (const auto& r : batch) {
            if (IsWritableExecProtect(r.prot) && !IsInShellExecSection(r.base)) {
                HotAdd(r.base, r.size); // 可写可执行：代码可能稍后才写进去
            }
            ScanAndPatchRange(r.base, r.size);
        }

        // 热区复扫
        const DWORD now = GetTickCount();
        for (int i = 0; i < g_hotCount;) {
            HotRegion& h = g_hot[i];
            bool drop = false;
            if (h.scans >= kHotMaxScans) {
                drop = true;
            } else if (now - h.lastTick >= kHotIntervalMs) {
                MEMORY_BASIC_INFORMATION mbi = {};
                if (!VirtualQuery(h.base, &mbi, sizeof(mbi)) ||
                    mbi.State != MEM_COMMIT || !IsExecProtect(mbi.Protect)) {
                    drop = true;
                } else {
                    ScanAndPatchRange(h.base, h.size);
                    h.lastTick = now;
                    ++h.scans;
                }
            }
            if (drop) {
                g_hot[i] = g_hot[--g_hotCount];
            } else {
                ++i;
            }
        }

        // 延迟段轮询：壳把自己的段重新 NtProtectVirtualMemory 成 RWX/RW 时保护属性会变。
        // 走 ntdll 的调用会被通知 hook 直接扫到，这里兜底「直调 syscall」的情况。
        for (int i = 0; i < g_deferCount; ++i) {
            DeferRange& d = g_defer[i];
            if (d.done) {
                continue;
            }
            MEMORY_BASIC_INFORMATION mbi = {};
            if (!VirtualQuery(d.base, &mbi, sizeof(mbi))) {
                d.done = true;
                continue;
            }
            if (mbi.State != MEM_COMMIT || !IsExecProtect(mbi.Protect)) {
                continue; // 还没改回来
            }
            if (mbi.Protect != d.prot) {
                LogLine(L"[cpuid] deferred section %p+%zu prot 0x%lX -> 0x%lX", d.base, d.size, d.prot, mbi.Protect);
                d.prot = mbi.Protect;
            }
            if (IsWritableExecProtect(mbi.Protect)) {
                // 壳段可写+可执行：loader 正在解压/填充。此时绝不能补点（半成品数据
                // 会被改坏：VMP 曾因此 Initialization error 2 / 跑飞）。VMP 解压完、
                // 跳过 VM 检测/CRC 之后会逐段恢复保护（loader.cc “reset WRITABLE
                // flag”），届时 NtProtectVirtualMemory hook 里同步扫（见
                // CpuidNotifyExecutableRegion），这里只记状态。
                d.sawWritable = true;
                continue;
            }
            // 非可写可执行：
            //   · 见过可写态 ⇒ 说明已经填完并恢复了保护，扫最后一遍收工（兜底直调
            //     syscall、没走 ntdll hook 的情况）；
            //   · 从没进过可写态（.vmp01 这种注入时就是 RX 的：安装期已模板扫过）
            //     给个宽限期再收工。
            if (d.sawWritable) {
                const int n = ScanAndPatchRange(d.base, d.size);
                d.done = true;
                LogLine(L"[cpuid] deferred section %p+%zu re-protected (0x%lX), patched %d site(s)",
                    d.base, d.size, mbi.Protect, n);
            } else if (++d.grace >= 25) {
                const int n = ScanAndPatchRange(d.base, d.size);
                d.done = true;
                LogLine(L"[cpuid] deferred section %p+%zu never writable, final scan patched %d site(s)",
                    d.base, d.size, n);
            }
        }

        const LONG dropped = InterlockedExchange(&g_qDropped, 0);
        if (dropped > 0) {
            LogLine(L"[cpuid] region queue overflow, %ld notifications dropped", dropped);
        }
    }
    return 0;
}

void StartWorker()
{
    if (g_worker) {
        return;
    }
    g_wakeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_stopEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!g_wakeEvent || !g_stopEvent) {
        LogLine(L"[cpuid] CreateEvent failed err=%lu", GetLastError());
        return;
    }
    g_worker = CreateThread(nullptr, 0, CpuidWorker, nullptr, 0, nullptr);
    if (!g_worker) {
        LogLine(L"[cpuid] worker CreateThread failed err=%lu", GetLastError());
    }
}

void StopWorker()
{
    if (!g_worker) {
        return;
    }
    SetEvent(g_stopEvent);
    if (WaitForSingleObject(g_worker, 5000) != WAIT_OBJECT_0) {
        // 没停住就不关句柄（关了 worker 还在用 ⇒ 崩）
        LogLine(L"[cpuid] worker did not stop in time");
        return;
    }
    CloseHandle(g_worker);
    g_worker = nullptr;
    g_workerTid = 0;
    if (g_wakeEvent) {
        CloseHandle(g_wakeEvent);
        g_wakeEvent = nullptr;
    }
    if (g_stopEvent) {
        CloseHandle(g_stopEvent);
        g_stopEvent = nullptr;
    }
    AcquireSRWLockExclusive(&g_qLock);
    g_qHead = g_qTail = 0;
    ReleaseSRWLockExclusive(&g_qLock);
    g_hotCount = 0;
}

// 虚拟机里的 CPU 品牌串常带 "QEMU Virtual CPU" / "Virtual CPU" / "KVM" /
// "VMware Virtual Platform" 等字样（各家壳都会顺手查一下）。没配 cpu_brand 时，
// cpuid_hide 会自动把这种品牌串换成常见真机品牌（三条品牌叶保持一致）。
bool BrandLooksVirtual(const char* brand48)
{
    char low[49] = {};
    for (int i = 0; i < 48; ++i) {
        const char c = brand48[i];
        low[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    }
    static const char* const kKw[] = {
        "qemu", "kvm", "virtual", "vmware", "xen", "vbox", "tcg", "bhyve",
        "parallels", "hyper-v", "microsoft hv",
    };
    for (const char* k : kKw) {
        if (strstr(low, k) != nullptr) {
            return true;
        }
    }
    return false;
}

// 本机原生 CPUID 是否已经是「Hyper-V 根分区（宿主机）」：
//   leaf1.ECX bit31 = 1  &&  0x40000000 = "Microsoft Hv"  &&  0x40000003.EBX bit0 = 1
// 这种机器（开着 Hyper-V / VBS 的真机）本来就该以根分区面貌出现：VMP 3.5.1 和
// VMAware 都靠这三条把「宿主机」和「Hyper-V 虚拟机」区分开。
bool DetectNativeHypervRoot()
{
    int r[4] = {};
    __cpuidex(r, 1, 0);
    if (!(r[2] & 0x80000000u)) {
        return false;
    }
    __cpuidex(r, 0x40000000, 0);
    if (static_cast<DWORD>(r[1]) != 0x7263694Du || // "Micr"
        static_cast<DWORD>(r[2]) != 0x666F736Fu || // "osoft"
        static_cast<DWORD>(r[3]) != 0x76482074u) { // " Hv"
        return false;
    }
    __cpuidex(r, 0x40000003, 0);
    return (r[1] & 1) != 0;
}

// allowCpuCountFix：叶 1 是否把 EBX[23:16] 改成 OS 看到的逻辑核数。
// 只对目标程序自己的 CPUID 生效；壳自身段里的站点传 false（见 kSiteFlagShell 注释：
// VMP 的 CPU 指纹校验只认 EAX/EBX 的真实值，改了就 DEADC0DE 崩）。
void EmulateAndSpoof(DWORD leaf, DWORD subleaf, DWORD out[4], bool allowCpuCountFix = true)
{
    int regs[4] = { 0, 0, 0, 0 };
    __cpuidex(regs, static_cast<int>(leaf), static_cast<int>(subleaf));
    out[0] = static_cast<DWORD>(regs[0]);
    out[1] = static_cast<DWORD>(regs[1]);
    out[2] = static_cast<DWORD>(regs[2]);
    out[3] = static_cast<DWORD>(regs[3]);

    if (g_cfg.selftestFakeHypervisor) {
        // 自检模式：把真机伪装成 VMware —— 探针能看到 bit31=1 / "VMwareVMware"，
        // 才说明 int3 + VEH 的 CPUID 拦截确实在工作
        if (leaf == 1) {
            out[2] |= 0x80000000u;
        } else if (leaf == 0x40000000) {
            out[0] = 0x40000006; // max hypervisor leaf
            out[1] = 0x61774D56; // "VMwa"
            out[2] = 0x4D566572; // "reVM"
            out[3] = 0x65726177; // "ware"
        } else if (leaf >= 0x40000001 && leaf <= 0x400000FF) {
            out[0] = out[1] = out[2] = out[3] = 0;
        }
    } else if (g_cfg.cpuidHide) {
        // 本机本来就是 Hyper-V 根分区（宿主机）时不要抹掉这个特征：抹成
        // 「bit31=0 + 0x40000000 全 0」之后，实际 EFER.SVME 等还在，VMAware 的
        // hyper_x() 不再返回 HYPERV_HOST ⇒ TIMER 阈值从 200 掉回 2.75、SVM_EXCEPTIONS
        // 也不再早退，白送两个命中；VMP 也失去根分区豁免。原样透传才是真机面貌。
        // cpuid_hide_force 是测试开关：强制走「非根分区」分支，用来在本机模拟
        // KVM 客机（native_hyperv_root=0）复现 single_step / eip_overflow 路径。
        if (!g_nativeHypervRoot || g_cfg.cpuidHideForce) {
            if (leaf == 1) {
                out[2] &= ~0x80000000u; // hypervisor present = 0
            } else if (leaf >= 0x40000000 && leaf <= 0x40000100) {
                out[0] = out[1] = out[2] = out[3] = 0;
            }
        }
    }

    if (g_cfg.cpuidHypervRoot) {
        // 模拟 Hyper-V 根分区（宿主机）。VMP 3.5.1 的判据（runtime/loader.cc L2497-2525、
        // runtime/core.cc L275-292）：
        //     cpuid(1).ecx bit31 == 1
        //   && cpuid(0x40000000) 厂商串 == "Microsoft Hv"
        //   && cpuid(0x40000003).ebx bit0 == 1     ← 根分区特权位
        // 三条全中它直接 return「不是虚拟机」，连那两条 TF 单步检查都不跑 ——
        // 比清 bit31（cpuid_hide）稳：不用赌 #DB 落在哪条指令上。
        // 其余叶也要给成自洽的 Hyper-V 值（VMAware 会查 0x40000001 的 "Hv#1"、
        // 0x40000005 的处理器数、0x40000006 的嵌套层级）。
        if (leaf == 1) {
            out[2] |= 0x80000000u;
        } else if (leaf == 0x40000000) {
            out[0] = 0x40000006; // max hypervisor leaf
            out[1] = 0x7263694D; // "Micr"
            out[2] = 0x666F736F; // "osoft"
            out[3] = 0x76482074; // " Hv"
        } else if (leaf == 0x40000001) {
            out[0] = 0x31237648; // "Hv#1"（Hyper-V 接口签名）
            out[1] = out[2] = out[3] = 0;
        } else if (leaf == 0x40000002) {
            out[0] = 0x000065F4; // 功能位
            out[1] = 0x000A0000;
            out[2] = 0x00000004;
            out[3] = 0x0000122C;
        } else if (leaf == 0x40000003) {
            out[0] = 0x00003FFF;
            out[1] = 1; // EBX bit0 = 根分区
            out[2] = 0;
            out[3] = 0;
        } else if (leaf == 0x40000004) {
            out[0] = 0x00D40D1C;
            out[1] = out[2] = out[3] = 0;
        } else if (leaf == 0x40000005) {
            // EAX = 最大虚拟处理器数，EBX = 最大逻辑处理器数；给 0 会被
            // VMAware VIRTUAL_PROCESSORS 判「处理器数异常」（实测命中）
            out[0] = 0x00000800;
            out[1] = 0x00000800;
            out[2] = 0x000008B8;
            out[3] = 0;
        } else if (leaf == 0x40000006) {
            // guest_level (bits 10..13) = 0：不是嵌套分区
            out[0] = 0x081E00AE;
            out[1] = 0x00000030;
            out[2] = 0;
            out[3] = 0;
        } else if (leaf >= 0x40000001 && leaf <= 0x40000100) {
            out[0] = out[1] = out[2] = out[3] = 0;
        }
    }

    // 品牌串替换和自检模式互不排斥：自检配置里也配了 cpu_brand
    if (leaf >= 0x80000002 && leaf <= 0x80000004) {
        if (!g_cfg.cpuBrand.empty()) {
            char brand[48];
            memset(brand, ' ', sizeof(brand));
            const size_t n = (std::min)(g_cfg.cpuBrand.size(), static_cast<size_t>(48));
            for (size_t i = 0; i < n; ++i) {
                brand[i] = static_cast<char>(g_cfg.cpuBrand[i] & 0x7F);
            }
            memcpy(out, brand + (leaf - 0x80000002) * 16, 16);
        } else if (g_cfg.cpuidHide) {
            // 没配 cpu_brand：只有原品牌串带 VM 关键字时才换成真机品牌
            char raw[48] = {};
            for (int i = 0; i < 3; ++i) {
                int b[4] = {};
                __cpuidex(b, 0x80000002 + i, 0);
                memcpy(raw + i * 16, b, 16);
            }
            if (BrandLooksVirtual(raw)) {
                static const char kFake[] = "Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz";
                char brand[48];
                memset(brand, ' ', sizeof(brand));
                const size_t n = (std::min)(sizeof(kFake) - 1, static_cast<size_t>(48));
                memcpy(brand, kFake, n);
                memcpy(out, brand + (leaf - 0x80000002) * 16, 16);
            }
        }
    }

    if (g_cfg.cpuidHide) {
        if (leaf == 1) {
            // EBX[23:16] = 每个 package 的逻辑处理器数。VMware 常报 0，OS 却报 2 核
            // ⇒ VMAware THREAD_MISMATCH 判不一致。按 OS 看到的核数（或 cpus 覆盖值）补齐。
            // 但壳自身段（.vmp*）里不能改：会破坏 VMP 的 CPU 指纹一致性校验
            // （见 kSiteFlagShell 注释）。
            if (allowCpuCountFix) {
                DWORD n = g_cfg.cpus ? g_cfg.cpus : GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
                if (n == 0) {
                    n = 1;
                }
                if (n > 255) {
                    n = 255;
                }
                out[1] = (out[1] & ~0x00FF0000u) | ((n & 0xFFu) << 16);
            }
        } else if (leaf == 0x80000008) {
            // Fn8000_0008 EBX bit0 = CLZERO。VMware 会把这个位清掉，但 AMD Zen 实际
            // 能执行 CLZERO ⇒ VMAware CPU_HEURISTIC 判「hypervisor 隐藏 CLZERO 特性」。
            int v[4] = {};
            __cpuidex(v, 0, 0);
            const bool amd = (v[1] == 0x68747541 && v[2] == 0x444D4163 && v[3] == 0x69746E65); // AuthenticAMD
            if (amd) {
                out[1] |= 1u;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 快路径：热点 CPUID 站点热升级（对抗计时类检测）
//
// 为什么：CPUID 补成 CC 90 后每次都要 #BP → 内核 → VEH 仿真，一次几微秒。
// VMAware 的 TIMER 用另一核上的软件计数器测「cpuid 延迟 / mfence 延迟」的比值
// （阈值 2.75）—— 走 VEH 的 CPUID 延迟是它的几百倍，必然命中。所以把「VEH 命中
// 次数很多」的站点（计时循环里的那种）从 CC 90 升级成 5 字节 JMP → 跳板
// （cpuid_tramp.asm）：跳板热路径只比一下 (leaf, subleaf) 再从缓存装回 4 个
// 寄存器结果（约 10 条指令、不陷内核、不执行真 CPUID），未命中才调
// CpuidFastLookup 走真 CPUID + spoof 并刷新缓存。
//
// ★ 只在站点从没在 TF=1（单步）下执行过时才升级：壳的 TF 单步检查要求 #DB
//   落在原 0x90 字节上（见 CpuidVeh），被 JMP 掉的站点满足不了。
// ★ 升级时覆盖 5 字节，被覆盖到的后续指令（CPUID 后面的 1~2 条）要能原样搬到
//   跳板尾部执行：只接受保守白名单里的简单指令（CopyInstrSafe），解不了 / 有
//   相对寻址的站点不升级（退回 VEH）。
// ★ 升级要挂起其它线程后改 5 个字节，只能在独立线程（UpgradeWorker）里做；
//   VEH 里只负责计数 + 置事件。
// ---------------------------------------------------------------------------

constexpr LONG kUpgradeHits = 8; // VEH 命中到这么多次才算热点（TIMER 循环里几毫秒就到）

struct TrampHotCache {
    volatile DWORD leaf;     // +0  leaf 匹配（最后写，兼作就绪标志）
    volatile DWORD subMask;  // +4  0xFFFFFFFF=精确比较 sub；0=该 leaf 的 ecx 输入无意义，忽略
    volatile DWORD out[4];   // +8  填回的 eax/ebx/ecx/edx
    volatile DWORD sub;      // +24 subleaf & subMask（比较用）
};
alignas(64) TrampHotCache g_trampHot = { 0xFFFFFFFFu, 0u, { 0, 0, 0, 0 }, 0u };

// 这些 leaf 的 ECX 输入（subleaf）在 ISA 上没有语义 / 或检测代码根本不设 ECX。
// ★ Pafish 的 force-vmexit 计时是裸 `mov eax,0; cpuid`，ECX 是调用方残留的任意值
//   （实测每次 0xFFFFFFFF / 0x700 / 0x62F9C3 都不一样）。如果热路径还按
//   (leaf,subleaf) 精确比，就永远 miss → 每次都走慢路径 CpuidFastLookup
//   （1000+ 周期）→ 仍然被判 VM。所以对 subleaf 无意义的 leaf 忽略 ecx 比较。
bool LeafIgnoresSubLeaf(DWORD leaf)
{
    if (leaf <= 3) {
        return true; // 0 max-basic / 1 features / 2 cache / 3 PSN
    }
    if (leaf >= 0x40000000u && leaf <= 0x400000FFu) {
        return true; // hypervisor leaves（VMware/KVM/Hyper-V 厂商串等，无 subleaf）
    }
    if (leaf >= 0x80000000u && leaf <= 0x8000000Au) {
        return true; // 扩展顶层（brand/APIC/…，带 subleaf 的从 0x8000001D 起）
    }
    return false;
}

// 跳板慢路径（模板里的 call 目标）：真 CPUID + spoof，写 out 并刷新热缓存。
// 写序：先 out、再 subleaf、最后 leaf —— x86 TSO 下别的线程看到新 leaf 就一定
// 看得到新 out（跳板热路径是无锁读）。leaf 初值 0xFFFFFFFF 保证不会假命中。
__declspec(noinline) void CpuidFastLookup(DWORD leaf, DWORD subleaf, DWORD out[4])
{
    DWORD r[4] = {};
    EmulateAndSpoof(leaf, subleaf, r);
    out[0] = r[0];
    out[1] = r[1];
    out[2] = r[2];
    out[3] = r[3];
    g_trampHot.out[0] = r[0];
    g_trampHot.out[1] = r[1];
    g_trampHot.out[2] = r[2];
    g_trampHot.out[3] = r[3];
    const DWORD mask = LeafIgnoresSubLeaf(leaf) ? 0u : 0xFFFFFFFFu;
    g_trampHot.sub = subleaf & mask;
    g_trampHot.subMask = mask;
    g_trampHot.leaf = leaf;
}

extern "C" const BYTE CpuidTrampHotTemplate[];
extern "C" const BYTE CpuidTrampHotTemplateEnd[];
extern "C" const BYTE CpuidTrampHotJne1[];
extern "C" const BYTE CpuidTrampHotJne2[];
extern "C" const BYTE CpuidTrampSlowTemplate[];
extern "C" const BYTE CpuidTrampSlowTemplateEnd[];

constexpr size_t kTrampStride = 256;
constexpr size_t kTrampPoolSize = 64 * 1024;
// ★ 跳板必须离站点 ±2GB 内：站点补的是 5 字节 E9 rel32，跳板放远了位移会溢出
//   （踩过：池按 VirtualAlloc(nullptr) 随便放，rel32 截断后 JMP 到野地址直接崩）。
//   按站点就近分池：同一模块附近找 64KB 的 RWX 页，用完再找一块新的。
struct TrampPool {
    BYTE* base;
    size_t used;
};
constexpr int kMaxTrampPools = 16;
TrampPool g_trampPools[kMaxTrampPools];
int g_trampPoolCount = 0;

// 模板里的两个占位立即数（见 cpuid_tramp.asm 头部注释），运行时换成真实地址
constexpr DWORD64 kMagicHot = 0x1122334455667788ull;
constexpr DWORD64 kMagicFn = 0x8877665544332211ull;

bool PatchImm64(BYTE* code, size_t len, DWORD64 magic, DWORD64 value)
{
    const BYTE* m = reinterpret_cast<const BYTE*>(&magic);
    for (size_t i = 0; i + 8 <= len; ++i) {
        if (memcmp(code + i, m, 8) == 0) {
            memcpy(code + i, &value, 8);
            return true;
        }
    }
    return false;
}

// 被 JMP 覆盖到的后续指令能不能原样搬到跳板尾执行：只放行最常见的几类
// （CPUID 后面的代码基本就是「把 eax/ebx/ecx/edx 存到栈上」）。白名单之外
// 一律不升级（退回 VEH 慢路径），宁可少升也不搬错。
// 判断跟在 CPUID 后面的指令能不能原样搬到跳板尾部执行：
// 只有「相对寻址 / 控制流」指令不行（搬走后目标地址变），普通寄存器/内存
// 算术、mov、rdtsc、nop 都是位置无关的，可以照抄。
bool ModrmNoRip(const BYTE* p, int len, int opIdx)
{
    if (opIdx + 1 > len) {
        return false;
    }
    const BYTE modrm = p[opIdx];
    const int mod = (modrm >> 6) & 3;
    const int rm = modrm & 7;
    if (mod == 0 && rm == 5) {
        return false; // RIP-relative
    }
    if (rm == 4) {
        if (opIdx + 2 > len) {
            return false;
        }
        const BYTE sib = p[opIdx + 1];
        if (mod == 0 && (sib & 7) == 5) {
            return false; // [disp32] 绝对地址
        }
    }
    return true;
}

bool CopyInstrSafe(const BYTE* p, int len)
{
    if (len <= 0 || len > 15) {
        return false;
    }
    int i = 0;
    while (i < len && p[i] >= 0x40 && p[i] <= 0x4F) {
        ++i; // REX 前缀允许；66/67/F2/F3/段前缀不认
    }
    if (i >= len) {
        return false;
    }
    const BYTE op = p[i];
    if (op == 0x90 && i + 1 == len) {
        return true; // nop
    }
    if (i == 0 && op == 0x0F) {
        if (len < 2) {
            return false;
        }
        if (p[1] == 0x31 && len == 2) {
            return true; // rdtsc（Pafish 的 cpuid;rdtsc 计时片段就在 CPUID 后面）
        }
        if (p[1] == 0x1F) {
            return true; // 多字节 nop
        }
        return false;
    }
    // mov / lea / ALU（add/or/and/sub/xor/test）/ push-pop：位置无关
    switch (op) {
    case 0x89: case 0x8B: case 0x8D:
    case 0x01: case 0x03: case 0x09: case 0x0B:
    case 0x21: case 0x23: case 0x29: case 0x2B:
    case 0x31: case 0x33: case 0x84: case 0x85:
        return ModrmNoRip(p, len, i + 1);
    case 0x83: case 0xC6: case 0xC7:
        return ModrmNoRip(p, len, i + 1);
    default:
        break;
    }
    if (op >= 0x50 && op <= 0x5F) {
        return true; // push/pop reg
    }
    return false;
}

// 读升级所需信息（读站点周边内存，可能碰到已释放的页 ⇒ SEH 兜住）
bool AnalyzeSiteForUpgrade(const BYTE* site, SIZE_T* coverOut, BYTE origOut[16])
{
    __try {
        if (site[0] != 0xCC || site[1] != 0x90) {
            return false;
        }
        const BYTE prev = site[-1];
        if (prev == 0x66 || prev == 0x67 || prev == 0xF0 || prev == 0xF2 || prev == 0xF3 ||
            prev == 0x2E || prev == 0x36 || prev == 0x3E || prev == 0x26 || prev == 0x64 || prev == 0x65) {
            return false; // 紧挨着前缀字节（0F 开头被前缀修饰过）的不碰
        }
        if (((reinterpret_cast<DWORD_PTR>(site) & 0xFFF) + 5) > 0x1000) {
            return false; // 跨页
        }
        BYTE orig[16] = {};
        orig[0] = 0x0F;
        orig[1] = 0xA2;
        SIZE_T cover = 2;
        for (int guard = 0; cover < 5 && guard < 4; ++guard) {
            const antivm_lde::Instr ins = antivm_lde::Decode(site + cover, 16);
            if (ins.len <= 0 || ins.isCpuid) {
                return false;
            }
            if (!CopyInstrSafe(site + cover, ins.len)) {
                return false;
            }
            cover += static_cast<SIZE_T>(ins.len);
        }
        if (cover < 5 || cover > 15) {
            return false;
        }
        memcpy(orig + 2, site + 2, cover - 2);
        memcpy(origOut, orig, cover);
        *coverOut = cover;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// 在 site 附近找一块空闲内存做跳板池（步长 64KB，上下各找 1.5GB，保证 rel32 够用）
BYTE* VirtualAllocNear(const BYTE* site, size_t size)
{
    const DWORD64 gran = 0x10000;
    const DWORD64 base = reinterpret_cast<DWORD64>(site) & ~(gran - 1);
    const DWORD64 maxDelta = 0x60000000ull; // 1.5GB < 2GB - 余量
    for (DWORD64 d = 0; d <= maxDelta; d += gran) {
        for (int dir = 0; dir < 2; ++dir) {
            if (d == 0 && dir == 1) {
                continue;
            }
            const DWORD64 cand = dir == 0 ? (base + d) : (base - d);
            if (cand < 0x10000ull || cand >= 0x7FFFFFFE0000ull) {
                continue;
            }
            MEMORY_BASIC_INFORMATION mbi = {};
            if (!VirtualQuery(reinterpret_cast<LPCVOID>(cand), &mbi, sizeof(mbi))) {
                continue;
            }
            if (mbi.State != MEM_FREE || mbi.RegionSize < size) {
                continue;
            }
            void* p = VirtualAlloc(reinterpret_cast<LPVOID>(cand), size,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (p) {
                return static_cast<BYTE*>(p);
            }
        }
    }
    return nullptr;
}

BYTE* AllocTrampolineNear(const BYTE* site)
{
    const DWORD64 siteAddr = reinterpret_cast<DWORD64>(site);
    // 已有池里有没有离 site 足够近、且还有空位的
    for (int i = 0; i < g_trampPoolCount; ++i) {
        TrampPool& pool = g_trampPools[i];
        if (pool.used + kTrampStride > kTrampPoolSize) {
            continue;
        }
        const DWORD64 baseAddr = reinterpret_cast<DWORD64>(pool.base);
        const DWORD64 d = (baseAddr > siteAddr) ? (baseAddr - siteAddr) : (siteAddr - baseAddr);
        if (d < 0x70000000ull) { // 留足 rel32 余量
            BYTE* p = pool.base + pool.used;
            pool.used += kTrampStride;
            return p;
        }
    }
    if (g_trampPoolCount >= kMaxTrampPools) {
        return nullptr;
    }
    BYTE* base = VirtualAllocNear(site, kTrampPoolSize);
    if (!base) {
        return nullptr;
    }
    TrampPool& pool = g_trampPools[g_trampPoolCount++];
    pool.base = base;
    pool.used = kTrampStride; // 第一格给调用方
    return base;
}

// 把一个站点升级成 5 字节 JMP → 跳板。调用方须持 g_patchLock。
// quiet=true 时不打每个站点的日志（安装时批量升级用）。
bool UpgradeOne(Site& s, bool quiet = false)
{
    if (s.kind != 0) {
        return false;
    }
    SIZE_T cover = 0;
    BYTE orig[16] = {};
    if (!AnalyzeSiteForUpgrade(s.addr, &cover, orig)) {
        return false;
    }
    const size_t hotLen = static_cast<size_t>(CpuidTrampHotTemplateEnd - CpuidTrampHotTemplate);
    const size_t slowLen = static_cast<size_t>(CpuidTrampSlowTemplateEnd - CpuidTrampSlowTemplate);
    const size_t tailLen = (cover - 2) + 5;
    constexpr size_t kSlowOff = 64; // 慢路径固定放第二个缓存行；热路径+尾部必须塞进第一行
    if (hotLen + tailLen > kSlowOff || kSlowOff + slowLen > kTrampStride) {
        return false;
    }
    BYTE* site = s.addr;
    BYTE* tramp = AllocTrampolineNear(site);
    if (!tramp) {
        return false;
    }
    const INT64 disp64 = reinterpret_cast<INT64>(tramp) - (reinterpret_cast<INT64>(site) + 5);
    if (disp64 > 0x7FFFFFFFll || disp64 < -0x7FFFFFFFll) {
        return false; // rel32 够不着：不升级（退回 VEH）
    }
    // 缓存行 0：热路径 + 被 JMP 盖掉的原指令 + 跳回 site+cover（同一行取指）
    memcpy(tramp, CpuidTrampHotTemplate, hotLen);
    if (!PatchImm64(tramp, hotLen, kMagicHot, static_cast<DWORD64>(reinterpret_cast<DWORD_PTR>(&g_trampHot)))) {
        return false;
    }
    memcpy(tramp + hotLen, orig + 2, cover - 2);
    BYTE* cont = tramp + hotLen + (cover - 2);
    cont[0] = 0xE9;
    *reinterpret_cast<INT32*>(cont + 1) = static_cast<INT32>((site + cover) - (cont + 5));
    // 缓存行 1：慢路径；修复热路径两条 jne 的 disp8、慢路径末尾 jmp 的 rel32
    memcpy(tramp + kSlowOff, CpuidTrampSlowTemplate, slowLen);
    if (!PatchImm64(tramp + kSlowOff, slowLen, kMagicFn,
            static_cast<DWORD64>(reinterpret_cast<DWORD_PTR>(&CpuidFastLookup)))) {
        return false;
    }
    {
        const size_t j1 = static_cast<size_t>(CpuidTrampHotJne1 - CpuidTrampHotTemplate);
        const size_t j2 = static_cast<size_t>(CpuidTrampHotJne2 - CpuidTrampHotTemplate);
        if (j1 + 2 > hotLen || j2 + 2 > hotLen) {
            return false;
        }
        const int d1 = static_cast<int>(kSlowOff) - static_cast<int>(j1 + 2);
        const int d2 = static_cast<int>(kSlowOff) - static_cast<int>(j2 + 2);
        if (d1 < -128 || d1 > 127 || d2 < -128 || d2 > 127) {
            return false;
        }
        tramp[j1] = 0x75;
        tramp[j1 + 1] = static_cast<BYTE>(d1);
        tramp[j2] = 0x75;
        tramp[j2 + 1] = static_cast<BYTE>(d2);
        // 慢路径末尾 jmp rel32 → 尾部（tramp + hotLen）
        BYTE* sj = tramp + kSlowOff + slowLen - 5;
        if (sj[0] != 0xE9) {
            return false;
        }
        *reinterpret_cast<INT32*>(sj + 1) = static_cast<INT32>(tramp + hotLen - (sj + 5));
    }

    {
        ThreadFreezer freeze;
        freeze.Freeze();
        if (!quiet) {
            LogLine(L"[cpuid] upgrade begin site=%p cover=%zu frozen=%d tramp=%p", site, cover, freeze.count, tramp);
        }
        // 被挂起的线程里，RIP 可能正落在被覆盖的 [site+1, site+cover) 区间上
        // （最常见：刚从 VEH 出来、下一步是 site+2 那条被搬走的指令）。挂起后把
        // 这些线程的 RIP 改到跳板尾部对应的副本上，否则恢复后执行的是 JMP 位移
        // 的中间字节 ⇒ 野指令崩掉。
        for (int i = 0; i < freeze.count; ++i) {
            CONTEXT tctx = {};
            tctx.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(freeze.threads[i], &tctx)) {
                continue;
            }
            const DWORD64 rip = tctx.Rip;
            const DWORD64 siteAddr = reinterpret_cast<DWORD64>(site);
            if (rip > siteAddr && rip < siteAddr + cover) {
                if (rip == siteAddr + 1) {
                    // 停在 0x90 填充字节上：让它从跳板入口重跑一遍
                    tctx.Rip = reinterpret_cast<DWORD64>(tramp);
                } else {
                    // 停在 site+2 起的被搬走指令上：去跳板尾部的副本
                    tctx.Rip = reinterpret_cast<DWORD64>(tramp + hotLen + (rip - (siteAddr + 2)));
                }
                if (!quiet) {
                    LogLine(L"[cpuid] upgrade redirect tid=%lu rip=%p -> %p", GetThreadId(freeze.threads[i]),
                        reinterpret_cast<void*>(rip), reinterpret_cast<void*>(tctx.Rip));
                }
                SetThreadContext(freeze.threads[i], &tctx);
            }
        }
        DWORD old = 0;
        if (!VirtualProtect(site, 5, PAGE_EXECUTE_READWRITE, &old)) {
            return false;
        }
        if (site[0] != 0xCC || site[1] != 0x90) {
            DWORD tmp = 0;
            VirtualProtect(site, 5, old, &tmp);
            return false; // 冻结前被别人动过：算了
        }
        site[0] = 0xE9;
        *reinterpret_cast<INT32*>(site + 1) = static_cast<INT32>(tramp - (site + 5));
        FlushInstructionCache(GetCurrentProcess(), tramp, kTrampStride);
        FlushInstructionCache(GetCurrentProcess(), site, 5);
        DWORD tmp = 0;
        VirtualProtect(site, 5, old, &tmp);

        // 元数据必须在解冻前就位：醒过来的 VEH 线程要靠 kind==2 决定 RIP
        s.tramp = tramp;
        s.coverLen = static_cast<BYTE>(cover);
        memcpy(s.orig, orig, cover);
        s.kind = 2;
    }
    if (!quiet) {
        LogLine(L"[cpuid] hot site %p upgraded -> tramp %p (cover=%zu hits=%ld)", site, tramp, cover, s.hits);
    }
    return true;
}

HANDLE g_upgradeThread = nullptr;
HANDLE g_upgradeEvent = nullptr;
HANDLE g_upgradeStop = nullptr;

// 把已升级站点的跳板热路径行 + 热缓存行摸进「调用线程当前核」的 L1/L2。
// （定义在匿名命名空间外，见文件后部；由 Sleep/SleepEx 钩子在醒来后调用）

DWORD WINAPI UpgradeWorker(LPVOID)
{
    for (;;) {        HANDLE waits[2] = { g_upgradeStop, g_upgradeEvent };
        // 有跳板后把等待改成 60ms 超时：定时把跳板代码行和热缓存行摸一遍，
        // 保持它们在缓存里。原因：Pafish 的 rdtsc 计时每次 cpuid 之间 Sleep(500)，
        // 冷内存一次要 ~1000 周期，刚好压线；热着只有十几周期。
        const DWORD timeout = (g_trampPoolCount > 0) ? 60u : INFINITE;
        const DWORD w = WaitForMultipleObjects(2, waits, FALSE, timeout);
        if (w == WAIT_OBJECT_0) {
            break;
        }
        if (w == WAIT_TIMEOUT) {
            for (size_t i = 0; i < g_sites.size(); ++i) {
                if (g_sites[i].kind == 2 && g_sites[i].tramp) {
                    volatile BYTE b = g_sites[i].tramp[0];
                    (void)b;
                }
            }
            volatile DWORD h = g_trampHot.leaf;
            (void)h;
            continue;
        }
        if (w != WAIT_OBJECT_0 + 1) {
            continue;
        }
        AcquireSRWLockExclusive(&g_patchLock);
        for (size_t i = 0; i < g_sites.size(); ++i) {
            Site& s = g_sites[i];
            if (s.kind != 0 || !(s.flags & 2) || (s.flags & 1) || (s.flags & kSiteFlagShell)) {
                continue;
            }
            InterlockedAnd(&s.flags, ~2L); // 先清请求位：失败也不反复触发
            UpgradeOne(s);
        }
        ReleaseSRWLockExclusive(&g_patchLock);
    }
    return 0;
}

void StartUpgradeWorker()
{
    if (g_upgradeThread) {
        return;
    }
    g_upgradeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_upgradeStop = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!g_upgradeEvent || !g_upgradeStop) {
        LogLine(L"[cpuid] upgrade worker CreateEvent failed err=%lu", GetLastError());
        return;
    }
    g_upgradeThread = CreateThread(nullptr, 0, UpgradeWorker, nullptr, 0, nullptr);
    if (g_upgradeThread) {
        // TIMER 的两个测量线程都跑在 HIGHEST：worker 得压过它们才能及时热升级
        //（否则被饥饿到几十毫秒后，前几千次 CPUID 全走了 VEH，比值还是几百倍）
        SetThreadPriority(g_upgradeThread, THREAD_PRIORITY_TIME_CRITICAL);
    }
    if (!g_upgradeThread) {
        LogLine(L"[cpuid] upgrade worker CreateThread failed err=%lu", GetLastError());
        return;
    }
}

void StopUpgradeWorker()
{
    if (!g_upgradeThread) {
        return;
    }
    SetEvent(g_upgradeStop);
    if (WaitForSingleObject(g_upgradeThread, 5000) != WAIT_OBJECT_0) {
        LogLine(L"[cpuid] upgrade worker did not stop in time");
        return;
    }
    CloseHandle(g_upgradeThread);
    g_upgradeThread = nullptr;
    if (g_upgradeEvent) {
        CloseHandle(g_upgradeEvent);
        g_upgradeEvent = nullptr;
    }
    if (g_upgradeStop) {
        CloseHandle(g_upgradeStop);
        g_upgradeStop = nullptr;
    }
}

// 诊断：进程若因致命异常死掉，把异常码 / RIP / 模块+偏移 / 访问地址写进 hook 日志。
// 只记「真正致命」的码（访问违规 / 栈缓冲溢出 / 堆损坏），避免 VMAware 这类故意
// 触发 #UD / #GP / int3 的检测刷屏；同一个 RIP 只记一次。栈溢出时不写（栈已经没了，
// 再调 LogLine 会二次崩）。
void LogFatalException(PEXCEPTION_POINTERS ep)
{
    const EXCEPTION_RECORD* er = ep->ExceptionRecord;
    if (!er) {
        return;
    }
    const DWORD code = er->ExceptionCode;
    if (code == 0xC00000FDu) { // STATUS_STACK_OVERFLOW：只记 rip（栈已不可再 dump）
        const ULONG_PTR srip = ep->ContextRecord ? static_cast<ULONG_PTR>(ep->ContextRecord->Rip) : 0;
        LogLine(L"[crash] code=STACK_OVERFLOW rip=%p rsp=%p", reinterpret_cast<void*>(srip),
            ep->ContextRecord ? reinterpret_cast<void*>(ep->ContextRecord->Rsp) : nullptr);
        return;
    }
    if (code == 0x80000003u || code == 0x4000001Fu || // #BP / WX86 #BP
        code == 0x80000004u) {                        // SINGLE_STEP
        return;
    }
    // 只记真正致命的三类：访问违规 / 堆损坏 / 栈缓冲区溢出。
    // 其余（#UD / #GP / vmcall / vmload 等）都是检测程序故意触发的探针，记了是噪声。
    if (code != 0xC0000005u && code != 0xC0000374u && code != 0xC0000409u) {
        return;
    }
    // eip_overflow 那类把 EIP 回绕到 0 的访问违规是预期路径（VMAware 靠它判非 VM），不算崩溃
    if (code == 0xC0000005u && ep->ContextRecord && ep->ContextRecord->Rip > 0 && ep->ContextRecord->Rip < 0x10000u) {
        return;
    }
    static volatile LONG g_crashLogCount = 0;
    static volatile LONG64 g_crashSeenRip[32] = {};
    const LONG64 rip = ep->ContextRecord ? static_cast<LONG64>(ep->ContextRecord->Rip) : 0;
    if (rip != 0) {
        for (int i = 0; i < 32; ++i) {
            if (InterlockedCompareExchange64(&g_crashSeenRip[i], 0, 0) == rip) {
                return; // 同一位置只记一次
            }
        }
    }
    const LONG slot = InterlockedIncrement(&g_crashLogCount) - 1;
    if (slot < 0 || slot >= 32) {
        return;
    }
    InterlockedExchange64(&g_crashSeenRip[slot], rip);

    HMODULE hmod = nullptr;
    wchar_t modPath[MAX_PATH] = {};
    const wchar_t* modName = L"(no module)";
    DWORD64 modBase = 0;
    if (rip && GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(rip), &hmod) && hmod) {
        modBase = reinterpret_cast<DWORD64>(hmod);
        if (GetModuleFileNameW(hmod, modPath, MAX_PATH)) {
            const wchar_t* slash = wcsrchr(modPath, L'\\');
            modName = slash ? slash + 1 : modPath;
        }
    }
    const ULONG_PTR fault = (er->NumberParameters >= 2) ? er->ExceptionInformation[1] : 0;
    LogLine(L"[crash] code=0x%08lX rip=%p %ls+0x%llX access=%p rsp=%p",
        code, reinterpret_cast<void*>(rip), modName,
        modBase ? static_cast<unsigned long long>(rip - modBase) : 0ULL,
        reinterpret_cast<void*>(fault),
        ep->ContextRecord ? reinterpret_cast<void*>(ep->ContextRecord->Rsp) : nullptr);
    // 诊断：寄存器 + 栈顶若干 qword（看 rip 是 ret / 间接跳转进来的）+ rip 附近内存
    const CONTEXT* c = ep->ContextRecord;
    if (c) {
        LogLine(L"[crash] rax=%p rbx=%p rcx=%p rdx=%p rsi=%p rdi=%p rbp=%p",
            reinterpret_cast<void*>(c->Rax), reinterpret_cast<void*>(c->Rbx),
            reinterpret_cast<void*>(c->Rcx), reinterpret_cast<void*>(c->Rdx),
            reinterpret_cast<void*>(c->Rsi), reinterpret_cast<void*>(c->Rdi),
            reinterpret_cast<void*>(c->Rbp));
        LogLine(L"[crash] r8=%p r9=%p r10=%p r11=%p r12=%p r13=%p r14=%p r15=%p",
            reinterpret_cast<void*>(c->R8), reinterpret_cast<void*>(c->R9),
            reinterpret_cast<void*>(c->R10), reinterpret_cast<void*>(c->R11),
            reinterpret_cast<void*>(c->R12), reinterpret_cast<void*>(c->R13),
            reinterpret_cast<void*>(c->R14), reinterpret_cast<void*>(c->R15));
        __try {
            const ULONG_PTR* sp = reinterpret_cast<const ULONG_PTR*>(c->Rsp);
            for (int i = 0; i < 40; ++i) {
                const ULONG_PTR v = sp[i];
                wchar_t modPath[MAX_PATH] = {};
                const wchar_t* modName = L"";
                DWORD64 modBase = 0;
                HMODULE h = nullptr;
                if (v > 0x10000 &&
                    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                        reinterpret_cast<LPCWSTR>(v), &h) && h) {
                    modBase = reinterpret_cast<DWORD64>(h);
                    if (GetModuleFileNameW(h, modPath, MAX_PATH)) {
                        const wchar_t* slash = wcsrchr(modPath, L'\\');
                        modName = slash ? slash + 1 : modPath;
                    }
                }
                if (modBase) {
                    LogLine(L"[crash] stk+%02d: %016llX %ls+0x%llX", i * 8,
                        static_cast<unsigned long long>(v), modName,
                        static_cast<unsigned long long>(v - modBase));
                } else {
                    LogLine(L"[crash] stk+%02d: %016llX", i * 8, static_cast<unsigned long long>(v));
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
        // rip 所在页：rip 往前/往后各 0x40 字节
        LogLine(L"[crash] rip@dump=%p", reinterpret_cast<void*>(c->Rip));
        __try {
            const BYTE* p = reinterpret_cast<const BYTE*>(c->Rip) - 0x40;
            for (int row = 0; row < 8; ++row) {
                wchar_t hex[16 * 3 + 1] = {};
                int k = 0;
                for (int j = 0; j < 16; ++j) {
                    const BYTE b = p[row * 16 + j];
                    static const wchar_t kHex[] = L"0123456789ABCDEF";
                    hex[k++] = kHex[b >> 4];
                    hex[k++] = kHex[b & 15];
                    hex[k++] = L' ';
                }
                LogLine(L"[crash] rip%+03X: %ls", row * 16 - 0x40, hex);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
        // 故障上下文的栈回溯（诊断用；只看 0xC0000005）
        if (code == 0xC0000005u) {
            __try {
                CONTEXT bt = *c;
                for (int i = 0; i < 20; ++i) {
                    const DWORD64 rip0 = bt.Rip;
                    if (rip0 == 0) {
                        break;
                    }
                    HMODULE bh = nullptr;
                    wchar_t bname[MAX_PATH] = {};
                    const wchar_t* bn = L"(no module)";
                    DWORD64 bbase = 0;
                    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(rip0), &bh) && bh) {
                        bbase = reinterpret_cast<DWORD64>(bh);
                        if (GetModuleFileNameW(bh, bname, MAX_PATH)) {
                            const wchar_t* sl = wcsrchr(bname, L'\\');
                            bn = sl ? sl + 1 : bname;
                        }
                    }
                    LogLine(L"[bt] #%d %p %ls+0x%llX", i, reinterpret_cast<void*>(rip0), bn,
                        static_cast<unsigned long long>(rip0 - bbase));
                    DWORD64 imgBase = 0;
                    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(bt.Rip, &imgBase, nullptr);
                    if (rf) {
                        PVOID hdata = nullptr;
                        DWORD64 est = 0;
                        RtlVirtualUnwind(UNW_FLAG_NHANDLER, imgBase, bt.Rip, rf, &bt, &hdata, &est, nullptr);
                    } else if (bt.Rsp > 0x10000) {
                        bt.Rip = *reinterpret_cast<const DWORD64*>(bt.Rsp);
                        bt.Rsp += 8;
                    } else {
                        break;
                    }
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
            }
        }
    }
}

LONG CALLBACK CpuidVeh(PEXCEPTION_POINTERS ep)
{
    // 重入护栏：VEH 自己代码里再出异常（比如诊断读坏指针）会再次进这里，
    // 递归几层就把栈/进程带走。发现重入直接放行给系统继续找处理器。
    //
    // ★ 这里曾用 `static thread_local LONG`，在 wmi_probe3.exe（WMI COM 路径首次
    //   触发系统 DLL 的 CPUID 站点 int3）下崩在 `mov (%gs:0x58 + tls_index*8)`：
    //   VEH 被调用时该线程的 TLS 槽还没被 loader 铺好/或已被回收，读 TLS 直接 AV，
    //   而且 VEH 自己崩就没得救了。VEH 是进程级回调，重入计数本来也能用全局。
    static volatile LONG t_vehDepth = 0;
    if (t_vehDepth > 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    InterlockedIncrement(&t_vehDepth);
    struct VehDepthGuard {
        volatile LONG* d;
        ~VehDepthGuard() { InterlockedDecrement(d); }
    } vehGuard{ &t_vehDepth };
    // 兼容模式（CS=0x23，32 位代码段）里执行 int3 时内核给的异常码不是
    // EXCEPTION_BREAKPOINT(0x80000003) 而是 STATUS_WX86_BREAKPOINT(0x4000001F)。
    // 踩过：VMAware 的 eip_overflow() 在 0xFFFF0000 页末尾 0xFFFFFFFE 放一条 CPUID、
    // 用 iretq 切到 CS=0x23 去执行，让 32 位 EIP 从 0xFFFFFFFE+2 回绕到 0（真机/正常
    // 虚拟化下 CPUID 执行完就 AV(rip=0, cs=0x23)，它据此判「不是 VM」）。我们的持续
    // 拦截把那两字节补成了 CC 90 ⇒ 兼容模式撞上 int3 拿到 0x4000001F，只认 0x80000003
    // 的 VEH 接不住 ⇒ 异常落到它自己的 eip_overflow_veh（只认 AV）⇒ 恢复不了/判成 VM。
    constexpr DWORD kStatusWx86Breakpoint = 0x4000001Fu;
    const bool isBreakpoint = ep && ep->ExceptionRecord &&
        (ep->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT ||
            ep->ExceptionRecord->ExceptionCode == kStatusWx86Breakpoint);
    if (!isBreakpoint) {
        if (ep && ep->ExceptionRecord) {
            LogFatalException(ep);
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const BYTE* addr = reinterpret_cast<const BYTE*>(ep->ExceptionRecord->ExceptionAddress);
    auto* ctx = ep->ContextRecord;
    Site* site = FindSite(addr);
    if (!site) {
        return EXCEPTION_CONTINUE_SEARCH; // 不是我们补的 int3（比如调试器断点）
    }
    if (site->kind == 0 && g_cfg.cpuidFastPath) {
        // 热点计数：命中到 kUpgradeHits 就让升级线程把它改成 5 字节 JMP 跳板。
        // 见过 TF 单步的站点永不升级（壳靠 #DB 落点字节判 VM，见下面 ctx->EFlags 分支）
        // 壳段里的站点也不升级：它们的叶 1 结果和普通站点不同（不改 EBX 核数位），
        // 而跳板热缓存按 (leaf,subleaf) 全局共享，混用会互相污染。
        if (site->flags & kSiteFlagShell) {
            // 不计数、不请求升级
        } else if (ctx->EFlags & 0x100) {
            InterlockedOr(&site->flags, 1L);
        } else if (InterlockedIncrement(&site->hits) == kUpgradeHits) {
            InterlockedOr(&site->flags, 2L);
            if (g_upgradeEvent) {
                SetEvent(g_upgradeEvent);
            }
        }
    }

    DWORD r[4] = {};
    const bool shellSite = (site->flags & kSiteFlagShell) != 0;
    EmulateAndSpoof(static_cast<DWORD>(ctx->Rax), static_cast<DWORD>(ctx->Rcx), r, !shellSite);
    ctx->Rax = r[0];
    ctx->Rbx = r[1];
    ctx->Rcx = r[2];
    ctx->Rdx = r[3];
    const DWORD64 siteAddr = reinterpret_cast<DWORD64>(addr);
    const bool compatMode = ep->ExceptionRecord->ExceptionCode == kStatusWx86Breakpoint ||
        (ctx->SegCs & 0xFFFF) == 0x23;
    if (compatMode) {
        // 32 位兼容模式：EIP 是 32 位、到 0x100000000 回绕到 0。真 CPUID 在
        // 0xFFFFFFFE 执行完 EIP = 0（下一条取指直接 AV），不是 64 位的 0x100000000。
        // 必须按 32 位截断写回，且保持 SegCs=0x23 不动（让 CPU 自己去撞 0 地址）。
        ctx->Rip = static_cast<DWORD>(siteAddr + 2);
    } else if (ctx->EFlags & 0x100) {
        // ★ 调用方开着 TF（单步）执行 CPUID —— 壳的典型检查（VMP 3.5.1 源码
        //   runtime/loader.cc L2534-2550、runtime/core.cc L300-309）：
        //     置 TF → __cpuid(1) → __nop() → 单步异常落在 __nop 上，
        //     异常处理器读「异常地址处的字节」，必须 == 0x90，否则判 VM。
        //   真机上 #DB 在 cpuid 执行完后落在 site+2（nop）。我们补成 CC 90 后：
        //   #BP 进来时 RIP 已经指向 site+1（那个 0x90 填充字节）—— 不推 RIP，
        //   让 CPU 去单步执行它，于是 #DB 的异常地址正好也是 site+2，与真机一致。
        //   （踩过：以前一律 +2 ⇒ 单步落在 site+3，字节不是 0x90 ⇒ VMP 判 VM）
        ctx->Rip = siteAddr + 1;
    } else if (*reinterpret_cast<volatile BYTE*>(&site->kind) == 2) {
        // ★ 本线程还在 VEH 里时，升级线程可能已经把站点改成了 5 字节 JMP：
        //   此时 site+2 是 JMP 位移的中间字节，不能跳过去。改回 RIP=site，让
        //   它走 JMP→跳板热路径（结果相同，顺便把 site+2 那条被搬走的指令
        //   在跳板尾部执行掉）。
        ctx->Rip = siteAddr;
    } else {
        ctx->Rip = siteAddr + 2; // 跳过 CC 90
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

} // namespace

// 把已升级站点的跳板热路径行 + 热缓存行摸进「调用线程当前核」的 L1/L2。
// Sleep/SleepEx 钩子在醒来后调用（Pafish 那种「测-睡-测」的 rdtsc 窗口就在这之后）。
void CpuidWarmTrampolines()
{
    // ★ 先把 leaf 0 装回热缓存：Pafish 的 rdtsc 计时（含 force VM exit）测的是
    //   cpuid(0)，但前面的 hypervisor/brand 检查刚把缓存换成 0x40000000 /
    //   0x80000002-4 等。Sleep 醒来第一次测 leaf 0 若 miss 就走慢路径
    //   CpuidFastLookup（实测一次 291130 周期，把 10 次平均直接拉爆）；
    //   每次醒来都重填 leaf 0，第一次也命中热路径。
    {
        DWORD o[4] = {};
        CpuidFastLookup(0, 0, o);
    }
    for (size_t i = 0; i < g_sites.size(); ++i) {
        if (g_sites[i].kind == 2 && g_sites[i].tramp) {
            const volatile BYTE* p = g_sites[i].tramp;
            for (int k = 0; k < 64; k += 8) {
                volatile BYTE b = p[k];
                (void)b;
            }
            // 站点自己所在那一行也摸一下（Pafish 的 rdtsc 和 cpuid 在同一条 64B 行）
            const volatile BYTE* q = g_sites[i].addr;
            if (q) {
                volatile BYTE b0 = q[0];
                volatile BYTE b1 = q[8];
                (void)b0;
                (void)b1;
            }
        }
    }
    volatile DWORD h = g_trampHot.leaf;
    volatile DWORD m = g_trampHot.subMask;
    volatile DWORD s = g_trampHot.sub;
    (void)h;
    (void)m;
    (void)s;
}

bool CpuidInterceptEnabled()
{
    return g_cfg.cpuidHide || g_cfg.selftestFakeHypervisor || g_cfg.cpuidHypervRoot || !g_cfg.cpuBrand.empty();
}

// hooks_ntdll.cpp 的 NtProtectVirtualMemory / NtAllocateVirtualMemory hook 调这里：
// 区域变成可执行就排进队列，worker 去扫新出现的 CPUID。
void CpuidNotifyExecutableRegion(void* base, SIZE_T size, DWORD newProtect, bool wake)
{
    if (!g_patched || !g_cfg.cpuidContinuous) {
        return;
    }
    if (!base || size < 16) {
        return; // 我们自己的 2 字节补丁也会触发这里，直接忽略
    }
    if (!IsExecProtect(newProtect)) {
        return;
    }
    // worker 自己补丁时的 VirtualProtect（2 字节，被内核向上取整成整页）也会走到这里：
    // 那不是「新代码页」，忽略掉，否则会把已补过的页反复塞进热区表
    if (GetCurrentThreadId() == g_workerTid) {
        return;
    }
    // 刚映射、还没挂进 loader 模块链表的镜像不通知（见 ScanAndPatchRange 开头注释）：
    // 必须在这里判，worker 可能在 loader 完成注册之前就抢着扫了
    {
        MEMORY_BASIC_INFORMATION mbi0 = {};
        HMODULE hmod = nullptr;
        if (VirtualQuery(base, &mbi0, sizeof(mbi0)) && mbi0.Type == MEM_IMAGE &&
            !(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    reinterpret_cast<LPCWSTR>(base), &hmod) && hmod)) {
            return;
        }
    }

    // ★ 壳自己的段（.vmp* 等）被壳从可写改回「不可写的可执行」（VMP loader 收尾的
    //   “reset WRITABLE flag”，解压完/VM 检测/CRC 之后、跳 OEP 之前）：必须在这里
    //   同步扫完再返回 —— 壳返回后马上就跳 OEP/main 了，排队给 worker 异步扫会输给
    //   目标线程的第一次 CPUID 调用（踩过：虚拟化的 VMProtectIsVirtualMachinePresent
    //   在 main 第一行就调，异步来不及）。调用方是壳的线程，此时 HookGuard 已生效，
    //   扫描内部的 VirtualProtect 不会递归进 hook。
    if (IsExecProtect(newProtect) && !IsWritableExecProtect(newProtect) &&
        IsInShellExecSection(static_cast<const BYTE*>(base))) {
        ScanAndPatchRange(static_cast<BYTE*>(base), size);
        return;
    }

    EnqueueRegion(static_cast<BYTE*>(base), size, newProtect, wake);
}

// hooks_ntdll.cpp 的 NtFlushInstructionCache hook 调这里：目标往可执行页写完代码
// 后刷新指令缓存（壳解密 / JIT 的典型收尾）时同步扫一遍，不等 worker 的热区轮询。
// 踩过：VMAware 的 eip_overflow() 在 0xFFFF0000 页末尾写完 CPUID 后先
// NtFlushInstructionCache 再立刻 iretq 跳过去，中间只隔几微秒 —— 只靠 120ms
// 热区轮询，快机器上永远补不到（补不到反而是真机行为：真 CPUID 执行完 EIP 回绕
// 到 0 ⇒ AV(rip=0,cs=0x23)），慢机器/虚拟机上 worker 抢到了先机 ⇒
// 补成 CC 90 ⇒ 兼容模式撞 int3(0x4000001F)。同步扫描把两边行为统一起来。
void CpuidScanRegionNow(void* base, SIZE_T size)
{
    if (!g_patched || !g_cfg.cpuidContinuous || !base || size < 16) {
        return;
    }
    if (GetCurrentThreadId() == g_workerTid) {
        return;
    }
    if (size > kHotMaxSize) {
        EnqueueRegion(static_cast<BYTE*>(base), size, PAGE_EXECUTE_READWRITE, /*wake=*/true);
        return;
    }
    ScanAndPatchRange(static_cast<BYTE*>(base), size);
}

// 主模块是不是「没壳的普通 PE」：所有可执行节都是编译器/链接器标准节名。
// 壳（VMProtect/Themida/UPX…）会带 .vmp*/.winlice/.boot 或无名节 ⇒ false。
// 只有 false 时才做安装期批量快路径：壳的 TF 单步检查依赖 CC 90 的 0x90 落点，
// 不能提前换成 JMP 跳板（见 CpuidVeh 的 TF 分支）。
bool MainModuleLooksUnprotected(const BYTE* base, const BYTE** outEnd)
{
    if (!base) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    if (outEnd) {
        *outEnd = base + nt->OptionalHeader.SizeOfImage;
    }
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    int execCount = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
            continue;
        }
        ++execCount;
        char nm[9] = {};
        memcpy(nm, sec[i].Name, 8);
        const std::string low = LowerA(std::string(nm));
        if (low.empty() || !IsStandardSectionName(low)) {
            return false;
        }
    }
    return execCount > 0;
}

int InstallCpuidHooks()
{
    if (g_patched) {
        return static_cast<int>(g_sites.size());
    }
    if (!CpuidInterceptEnabled()) {
        return 0;
    }

    g_sites.clear();
    g_sites.reserve(kMaxSites);
    g_nativeHypervRoot = DetectNativeHypervRoot();

    // ★ VEH 必须先于任何扫内存/打补丁的动作挂上：早期扫描期间若出访问违规，
    //   CpuidVeh 会把它记进日志（含 rip / 模块偏移 / 栈），而不是让进程静默死掉。
    g_veh = AddVectoredExceptionHandler(1, CpuidVeh);
    if (!g_veh) {
        LogLine(L"[cpuid] AddVectoredExceptionHandler failed err=%lu", GetLastError());
        return 0;
    }

    std::vector<Site> found;
    ScanAllExecutableMemory(found);

    // 延迟补丁：壳自己的段（默认 .vmp*）里的点先留着，等它重新改保护时再补。
    // 例外：按 VMP CPUID handler 模板精确命中的（.vmp01 里 loader 虚拟化代码的
    // handler）必须安装时立刻补 —— loader 自己的虚拟机检测（“Sorry...” 弹窗）
    // 在它改保护/解压之前就跑；模板够精确，不会误伤 .vmp01 里的压缩数据。
    CollectDeferRanges();
    size_t deferredSites = 0;
    if (g_deferCount > 0) {
        std::vector<Site> keep;
        keep.reserve(found.size());
        for (const auto& s : found) {
            if (IsDeferredSite(s.addr) && !IsVmpCpuidHandlerLike(s.addr)) {
                ++deferredSites;
                continue;
            }
            keep.push_back(s);
        }
        found.swap(keep);
    }

    // 快路径：升级线程必须在打补丁之前就绪（VEH 一上线就可能开始计数）。
    // 跳板池不预分配：升级时才按站点就近找（见 AllocTrampolineNear）
    if (g_cfg.cpuidFastPath) {
        g_trampPoolCount = 0;
        StartUpgradeWorker();
    }

    const int patched = PatchSites(found);
    g_patched = 1;

    // 安装期批量快路径：普通未加壳主模块里的 CPUID 站点直接升级成 JMP 跳板。
    // 原因：int3+VEH 一次约 13 万周期（~40µs），Pafish 的 rdtsc 检查只跑 10 次
    // 求平均（阈值 1000 周期），第一次走 VEH 就必超；而主线程此时还挂起在
    // ResumeThread 之前，正是批量改 5 字节最安全的时机。加壳主模块保持惰性升级 +
    // TF 保护（见 MainModuleLooksUnprotected 注释）。
    if (g_cfg.cpuidFastPath) {
        const BYTE* mainBase = reinterpret_cast<const BYTE*>(GetModuleHandleW(nullptr));
        const BYTE* mainEnd = nullptr;
        if (MainModuleLooksUnprotected(mainBase, &mainEnd)) {
            int eager = 0;
            AcquireSRWLockExclusive(&g_patchLock);
            for (auto& s : g_sites) {
                if (s.kind != 0 || s.addr < mainBase || s.addr >= mainEnd) {
                    continue;
                }
                if (UpgradeOne(s, /*quiet=*/true)) {
                    ++eager;
                }
            }
            ReleaseSRWLockExclusive(&g_patchLock);
            LogLine(L"[cpuid] eager fastpath: upgraded %d main-module sites", eager);
        }
    }

    const bool continuous = g_cfg.cpuidContinuous;
    if (continuous) {
        StartWorker();
    }

    LogLine(L"[cpuid] patched %d/%d CPUID sites (continuous=%d, deferred=%zu in %d section(s), native_hyperv_root=%d, fastpath=%d)",
        patched, static_cast<int>(found.size()), continuous ? 1 : 0, deferredSites, g_deferCount,
        g_nativeHypervRoot ? 1 : 0, g_upgradeThread ? 1 : 0);
    if (patched == 0 && !continuous) {
        LogLine(L"[cpuid] no CPUID (0F A2) site found in executable memory");
    }
    return patched;
}

void UninstallCpuidHooks()
{
    if (!g_patched) {
        return;
    }
    InterlockedExchange(&g_patched, 0);
    StopWorker();
    StopUpgradeWorker();
    g_deferCount = 0;
    {
        ThreadFreezer freeze;
        freeze.Freeze();
        for (auto& s : g_sites) {
            DWORD old = 0;
            const SIZE_T patchLen = (s.kind == 1) ? 3 : (s.kind == 2 ? static_cast<SIZE_T>(s.coverLen) : 2);
            if (patchLen < 2 || !VirtualProtect(s.addr, patchLen, PAGE_EXECUTE_READWRITE, &old)) {
                continue;
            }
            if (s.kind == 1) {
                if (s.addr[0] == 0x0F && s.addr[1] == 0x0B && s.addr[2] == 0x90) {
                    s.addr[1] = 0x01;
                    s.addr[2] = s.orig2;
                }
            } else if (s.kind == 2) {
                if (s.addr[0] == 0xE9) {
                    memcpy(s.addr, s.orig, patchLen);
                }
            } else if (s.addr[0] == 0xCC && s.addr[1] == 0x90) {
                s.addr[0] = 0x0F;
                s.addr[1] = 0xA2;
            }
            DWORD tmp = 0;
            VirtualProtect(s.addr, patchLen, s.oldProtect ? s.oldProtect : old, &tmp);
        }
    }
    // 跳板池不 VirtualFree：解冻瞬间可能还有线程正处在跳板尾部（马上 jmp 回
    // site+cover），先把内存留着，进程退出时一起回收
    if (g_veh) {
        RemoveVectoredExceptionHandler(g_veh);
        g_veh = nullptr;
    }
    LogLine(L"[cpuid] restored %d CPUID sites", static_cast<int>(g_sites.size()));
}

} // namespace Antivm
