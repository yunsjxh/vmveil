//
// antivm_lde.h —— x86-64 指令长度解码（给 CPUID 补丁扫描定位指令边界用）
//
// 为什么需要：以前扫可执行内存是「字节匹配 0F A2 就打补丁」，但 0F A2 可能
// 出现在别的指令的操作数里（比如 call rel32 的相对偏移、call [rip+disp32]
// 的 disp 字节）。把这些位置改成 CC 90 会直接改坏原指令 ⇒ 目标进程崩溃。
// 现在改成从可信起点（PE 的 .pdata 函数入口 / 区域起点）线性解码，只认
// 真正落在指令边界上的 CPUID。
//
// 底层复用 MinHook 静态库里自带的 hde64_disasm（HDE64），外面补上 HDE64
// 不认识的 VEX / EVEX 前缀长度计算。
//
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern "C" unsigned long long __cdecl hde64_disasm(const void* code, void* hs);

namespace antivm_lde {

struct Instr {
    int len;        // 指令字节数；0 = 解不出来 / 数据不够
    bool isCpuid;   // 是不是 CPUID（允许带前缀）
    int cpuidOff;   // 0F A2 在指令里的偏移（带前缀时 > 0）
};

// VEX（C4/C5）/ EVEX（62）指令长度：hde64 不认这些前缀（返回 len=1），
// 不自己算的话碰到 AVX 指令就会解码错位。
inline int DecodeVexEvexLen(const unsigned char* p, size_t avail)
{
    int map = 0;
    int pos = 0;
    unsigned char op = 0;
    if (p[0] == 0xC5) {
        if (avail < 3) return 0;
        map = 1;            // C5 固定 0F map
        op = p[2];
        pos = 3;
    } else if (p[0] == 0xC4) {
        if (avail < 4) return 0;
        map = p[1] & 0x1F;  // 1=0F 2=0F38 3=0F3A
        op = p[3];
        pos = 4;
    } else if (p[0] == 0x62) {
        if (avail < 5) return 0;
        map = p[1] & 0x07;  // 1=0F 2=0F38 3=0F3A 5=map5 6=map6
        op = p[4];
        pos = 5;
    } else {
        return 0;
    }

    bool hasModrm = true;
    int imm = 0;
    if (map == 3) {
        imm = 1;            // 0F3A：全部带 imm8
    } else if (map == 2) {
        // 0F38：ModRM，无立即数
    } else if (map == 1) {
        if (op == 0x77) {
            hasModrm = false; // vzeroupper / vzeroall
        } else if (op == 0x70 || op == 0x71 || op == 0x72 || op == 0x73 ||
                   op == 0xC2 || op == 0xC4 || op == 0xC5 || op == 0xC6) {
            imm = 1;
        }
    } else if (map == 5 || map == 6) {
        // EVEX map5/6（AVX512-FP16）：ModRM；少数带 imm8
        if (op == 0xC2 || op == 0x70 || op == 0x71 || op == 0x72 || op == 0x73 ||
            op == 0xC4 || op == 0xC5 || op == 0xC6) {
            imm = 1;
        }
    } else {
        return 0;
    }

    if (hasModrm) {
        if (static_cast<size_t>(pos) >= avail) return 0;
        const unsigned char modrm = p[pos++];
        const unsigned char mod = modrm >> 6;
        const unsigned char rm = modrm & 7;
        if (mod != 3) {
            if (rm == 4) {
                if (static_cast<size_t>(pos) >= avail) return 0;
                const unsigned char sib = p[pos++];
                const unsigned char base = sib & 7;
                if (mod == 0) {
                    if (base == 5) pos += 4;
                } else if (mod == 1) {
                    pos += 1;
                } else {
                    pos += 4;
                }
            } else {
                if (mod == 0) {
                    if (rm == 5) pos += 4; // RIP-relative
                } else if (mod == 1) {
                    pos += 1;
                } else {
                    pos += 4;
                }
            }
        }
    }
    pos += imm;
    if (static_cast<size_t>(pos) > avail) return 0;
    return pos;
}

// 解一条指令。avail 为调用方保证可读的字节数（可小于 15）。
inline Instr Decode(const unsigned char* p, size_t avail)
{
    Instr r = { 0, false, 0 };
    if (avail == 0 || p == nullptr) {
        return r;
    }
    if (p[0] == 0xC4 || p[0] == 0xC5 || p[0] == 0x62) {
        r.len = DecodeVexEvexLen(p, avail);
        return r;
    }

    // hde64s 布局（MinHook 的 hde64.h）：[0]=len [11]=opcode [12]=opcode2
    unsigned char hs[128];
    memset(hs, 0, sizeof(hs));
    unsigned char tmp[16];
    const unsigned char* src = p;
    if (avail < 16) {
        memset(tmp, 0, sizeof(tmp));
        memcpy(tmp, p, avail);
        src = tmp;
    }
    const unsigned long long len = hde64_disasm(src, hs);
    if (len == 0 || len > avail || len > 15) {
        return r;
    }
    r.len = static_cast<int>(len);
    if (hs[11] == 0x0F && hs[12] == 0xA2 && len >= 2) {
        r.isCpuid = true;
        r.cpuidOff = static_cast<int>(len) - 2;
    }
    return r;
}

} // namespace antivm_lde
