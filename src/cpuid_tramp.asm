; ============================================================================
;  cpuid_tramp.asm —— 高频 CPUID 站点热升级用的跳板模板（x64 / MASM）
;
;  背景：CPUID 被补成 int3(CC 90) 后每次都要走 #BP → 内核 → VEH 仿真，
;  一次 ~几微秒；VMAware 的 TIMER 用「另一个核心上的软件计数器」测 cpuid
;  与 mfence 的延迟比（阈值 2.75），经 int3+VEH 的 CPUID 延迟是它的几百倍。
;
;  所以对「命中次数很多」的 CPUID 站点，把它从 CC 90 热升级成 5 字节
;  JMP → 本模板生成的一份跳板：跳板首部是一条极短的热路径（直接比 leaf/
;  subleaf，命中就装回缓存的 4 个寄存器结果，~10 条指令，不陷内核、不调
;  真 CPUID），未命中才走慢路径（真 CPUID + spoof）。
;
;  ★ 布局（每份跳板 256 字节，按 64 对齐）：
;      +0    热路径（41 字节）—— 与紧跟其后的「被覆盖原指令 + 跳回原处」
;            拼在同一个 64 字节缓存行里（共 ≤ 59 字节），热路径不用跨行取指；
;      +64   慢路径模板（冷，只在 leaf 变化时走）
;    热路径里的两条 jne 用 DB 75h,00h 留空，运行时按慢路径实际偏移回填；
;    慢路径末尾的 jmp rel32 也用 DB 0E9h / DD 0 留空，运行时回填到尾部。
;    优先级：Pafish 的 rdtsc 计时每次 cpuid 之间 Sleep(500)，冷内存一次
;    ~1000 周期刚好压线；把热路径压到 2 条缓存行（代码 1 行 + 热缓存 1 行）
;    才能稳定低于阈值。
;
;  热路径里两个 64 位立即数是占位符，运行时被换成真实地址：
;    1122334455667788h -> &g_trampHot   （热缓存 {leaf, subleaf, out[4]}）
;    8877665544332211h -> &CpuidFastLookup（慢路径 C 函数）
;  占位符用 movabs 编码（绝对地址），整段模板拷贝到别处后仍有效。
; ============================================================================

_TEXT SEGMENT

PUBLIC CpuidTrampHotTemplate
PUBLIC CpuidTrampHotTemplateEnd
PUBLIC CpuidTrampHotJne1
PUBLIC CpuidTrampHotJne2
PUBLIC CpuidTrampSlowTemplate
PUBLIC CpuidTrampSlowTemplateEnd

CpuidTrampHotTemplate PROC
    push    r11                         ; 热路径只借 r11 当基址，先保住调用方的值
    mov     r11, 1122334455667788h      ; -> &g_trampHot（运行时替换）
    cmp     eax, dword ptr [r11]        ; leaf 命中？
CpuidTrampHotJne1 LABEL BYTE
    DB      75h, 0                      ; jne 慢路径（disp8 运行时回填）
    ; subleaf 校验：cached subMask=0 表示这个 leaf 的 ecx 无意义（忽略），
    ; 否则 (ecx & 0xFFFFFFFF) 必须等于缓存的 sub。edx 会被 cpuid 输出覆盖，可随意用。
    mov     edx, ecx
    and     edx, dword ptr [r11+4]      ; subMask
    cmp     edx, dword ptr [r11+24]     ; masked sub
CpuidTrampHotJne2 LABEL BYTE
    DB      75h, 0                      ; jne 慢路径（disp8 运行时回填）
    mov     ebx, dword ptr [r11+12]     ; out[1] -> ebx
    mov     ecx, dword ptr [r11+16]     ; out[2] -> ecx
    mov     edx, dword ptr [r11+20]     ; out[3] -> edx
    mov     eax, dword ptr [r11+8]      ; out[0] -> eax（最后装，前两行用过 eax/ecx）
    pop     r11
CpuidTrampHotTemplateEnd LABEL BYTE
CpuidTrampHotTemplate ENDP

; 慢路径：保存被 CPUID 约定改掉的寄存器 + xmm0-5 → 调 CpuidFastLookup →
; 装回 CPUID 结果并恢复 → 末尾 jmp 回热路径尾部（紧跟热路径的那段原指令）。
; 调用方负责把末尾 jmp 的 rel32 回填成 (尾部偏移 - 本段末尾)。
CpuidTrampSlowTemplate PROC
    pop     r11                         ; 弹出热路径入口 push 的 r11，恢复调用方原值
    push    r12
    push    rsi
    push    rdi
    push    r8
    push    r9
    push    r10
    push    r11
    push    rbx
    sub     rsp, 128
    movdqu  xmmword ptr [rsp], xmm0
    movdqu  xmmword ptr [rsp+16], xmm1
    movdqu  xmmword ptr [rsp+32], xmm2
    movdqu  xmmword ptr [rsp+48], xmm3
    movdqu  xmmword ptr [rsp+64], xmm4
    movdqu  xmmword ptr [rsp+80], xmm5
    mov     r12d, eax                   ; leaf
    mov     dword ptr [rsp+112], ecx    ; subleaf
    mov     ecx, r12d                   ; arg1 = leaf
    mov     edx, dword ptr [rsp+112]    ; arg2 = subleaf
    lea     r8, [rsp+96]                ; arg3 = out[4]
    mov     r12, rsp                    ; 保存原 rsp（对齐前）
    and     rsp, -16
    sub     rsp, 32                     ; shadow space
    mov     rax, 8877665544332211h      ; -> &CpuidFastLookup（运行时替换）
    call    rax
    mov     rsp, r12
    movdqu  xmm0, xmmword ptr [rsp]
    movdqu  xmm1, xmmword ptr [rsp+16]
    movdqu  xmm2, xmmword ptr [rsp+32]
    movdqu  xmm3, xmmword ptr [rsp+48]
    movdqu  xmm4, xmmword ptr [rsp+64]
    movdqu  xmm5, xmmword ptr [rsp+80]
    add     rsp, 128
    ; 先恢复被我们借用的寄存器（含 rbx），再从栈上装 CPUID 结果：
    ; ★ 以前的顺序是先 mov ebx,[rsp+100] 再 pop rbx —— pop 会把刚装好的
    ;   EBX 结果又盖回调用方旧值（Pafish 品牌串的 EBX 全变成 "Auth" 就是这个：
    ;   调用方 EBX 恰好是 leaf 0 的厂商串 EBX）。所以结果必须最后装。
    pop     rbx
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rdi
    pop     rsi
    pop     r12
    mov     eax, dword ptr [rsp-96]
    mov     ebx, dword ptr [rsp-92]
    mov     ecx, dword ptr [rsp-88]
    mov     edx, dword ptr [rsp-84]
    DB      0E9h                        ; jmp rel32 -> 尾部（运行时回填）
    DD      0
CpuidTrampSlowTemplateEnd LABEL BYTE
CpuidTrampSlowTemplate ENDP

_TEXT ENDS
END
