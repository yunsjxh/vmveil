#!/usr/bin/env bash
# ============================================================================
#  test_antivm.sh —— antivm 工具自检（真机上也能跑，不依赖真实虚拟机）
#
#  思路：在 %TEMP%\antivm_test 和 HKCU 下造出「假虚拟机痕迹」（VBoxGuest.sys、
#  vmGuestLib.dll、VBoxTray.exe 进程 / 窗口 / 注册表键），先用 vmprobe 采基线，
#  再用 antivm-inject --launch 注入 + 测试配置跑一遍，对比 RESULT 行。
#
#  另外几段：
#    · test_cpuid_selftest.ini：把真机反过来伪装成 VMware，证明 CPUID 的
#      int3+VEH 拦截确实在工作（探针应看到 bit31=1 / "VMwareVMware"）。
#    · --pid 注入 + --uninstall：探针 --hold 期间先注入再卸载，验证
#      运行中注入生效、卸载后还原。
#    · antivm-gui.exe --selftest-drop：模拟把 vmprobe 拖进交互界面，
#      验证拖放 → 自动注入并启动 → 写 logs\antivm-gui-YYYYMMDD.log；
#      再把 antivm-gui.exe 单独拷到空目录跑一遍，验证单文件静态版（内嵌注入器/DLL/配置）。
#
#  用法：bash antivm/test_antivm.sh
# ============================================================================
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="$SCRIPT_DIR/bin"
WIN_BIN="$(cygpath -m "$BIN")"

INJECT="$WIN_BIN/antivm-inject.exe"
PROBE="$WIN_BIN/vmprobe.exe"
CFG_NORMAL="$(cygpath -m "$SCRIPT_DIR/test_antivm.ini")"
CFG_SELFTEST="$(cygpath -m "$SCRIPT_DIR/test_cpuid_selftest.ini")"
CFG_NOCONT="$(cygpath -m "$SCRIPT_DIR/test_cpuid_nocont.ini")"
CFG_NODEFER="$(cygpath -m "$SCRIPT_DIR/test_cpuid_nodefer.ini")"
CFG_HYPERV="$(cygpath -m "$SCRIPT_DIR/test_cpuid_hypervroot.ini")"
CFG_DEFERLIST="$(cygpath -m "$SCRIPT_DIR/test_cpuid_deferlist.ini")"

if [ ! -f "$BIN/antivm-hook.dll" ] || [ ! -f "$BIN/antivm-inject.exe" ] || [ ! -f "$BIN/vmprobe.exe" ]; then
    echo "bin 不存在，先跑: bash build_antivm.sh"
    exit 1
fi

TEMP_WIN="${TEMP:-$LOCALAPPDATA/Temp}"
TESTDIR_WIN="$(cygpath -m "$TEMP_WIN" 2>/dev/null || echo "$TEMP_WIN")"
TESTDIR_WIN="${TESTDIR_WIN%/}/antivm_test"
TESTDIR="$TESTDIR_WIN"
export ANTIVM_TEST_DIR="$TESTDIR_WIN"

OUTDIR="$SCRIPT_DIR/test_out"
mkdir -p "$OUTDIR" "$TESTDIR"

TRAY_STARTED=0
cleanup() {
    taskkill //F //IM VBoxTray.exe >/dev/null 2>&1 || true
    MSYS2_ARG_CONV_EXCL="*" reg.exe delete "HKCU\\Software\\VMware, Inc." /f >/dev/null 2>&1 || true
    MSYS2_ARG_CONV_EXCL="*" reg.exe delete "HKCU\\Software\\Oracle\\VirtualBox Guest Additions" /f >/dev/null 2>&1 || true
    rm -rf "$TESTDIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT

FAIL=0
expect() {
    local file="$1" pat="$2" desc="$3"
    if grep -q -- "$pat" "$file" 2>/dev/null; then
        echo "  PASS  $desc"
    else
        echo "  FAIL  $desc   (期望匹配: $pat)"
        FAIL=1
    fi
}
expect_re() {
    local file="$1" pat="$2" desc="$3"
    if grep -Eq -- "$pat" "$file" 2>/dev/null; then
        echo "  PASS  $desc"
    else
        echo "  FAIL  $desc   (期望匹配: $pat)"
        FAIL=1
    fi
}

echo "== 准备假虚拟机痕迹（$TESTDIR_WIN） =="
rm -rf "$TESTDIR" 2>/dev/null || true
mkdir -p "$TESTDIR"
echo "dummy vbox driver" > "$TESTDIR/VBoxGuest.sys"
cp -f "/c/Windows/System32/version.dll" "$TESTDIR/vmGuestLib.dll"
cp -f "/c/Windows/System32/ping.exe" "$TESTDIR/VBoxTray.exe"

MSYS2_ARG_CONV_EXCL="*" reg.exe add "HKCU\\Software\\VMware, Inc.\\VMware Tools" /f >/dev/null 2>&1 || true
MSYS2_ARG_CONV_EXCL="*" reg.exe add "HKCU\\Software\\Oracle\\VirtualBox Guest Additions" /f >/dev/null 2>&1 || true

"$TESTDIR/VBoxTray.exe" -n 120 127.0.0.1 >/dev/null 2>&1 &
TRAY_STARTED=1
sleep 1

# ---------------------------------------------------------------------------
echo ""
echo "== [1/5] 基线（不注入） =="
"$PROBE" > "$OUTDIR/baseline.txt" 2>&1
echo "  输出: $OUTDIR/baseline.txt"
expect_re "$OUTDIR/baseline.txt" "RESULT cpuid_hypervisor_bit = [01]"       "基线: 探针可读 CPUID hypervisor 位（本机若是 Hyper-V 宿主则为 1）"
expect "$OUTDIR/baseline.txt" "RESULT reg_hkcu_vmware_open = opened"        "基线: HKCU\\Software\\VMware, Inc. 可打开"
expect "$OUTDIR/baseline.txt" "RESULT reg_hkcu_vbox_open = opened"          "基线: HKCU\\...\\VirtualBox Guest Additions 可打开"
expect "$OUTDIR/baseline.txt" "RESULT reg_enum_hkcu_vmware = listed"        "基线: 枚举 Software 能看到 VMware, Inc."
expect "$OUTDIR/baseline.txt" "RESULT reg_bios_manufacturer = ASUS"         "基线: BIOS 厂商 = ASUS"
expect "$OUTDIR/baseline.txt" "RESULT fw_smbios_manufacturer = ASUS"        "基线: SMBIOS 厂商 = ASUS"
expect "$OUTDIR/baseline.txt" "RESULT file_vboxguest_attr = exists"         "基线: VBoxGuest.sys 存在"
expect "$OUTDIR/baseline.txt" "RESULT file_vboxguest_open = opened"         "基线: VBoxGuest.sys 可打开"
expect "$OUTDIR/baseline.txt" "RESULT module_load_vmguestlib = loaded"      "基线: vmGuestLib.dll 可加载"
expect "$OUTDIR/baseline.txt" "RESULT module_get_vmguestlib = present"      "基线: GetModuleHandle(vmGuestLib) 非空"
expect "$OUTDIR/baseline.txt" "RESULT window_find_by_title = found"         "基线: FindWindow 标题能找到 VBoxTray"
expect "$OUTDIR/baseline.txt" "RESULT window_find_by_class = found"         "基线: FindWindow 类名能找到 VBoxTrayToolWndClass"
expect "$OUTDIR/baseline.txt" "RESULT window_enum_count = 1"                "基线: EnumWindows 能看到 VBoxTray 窗口"
expect "$OUTDIR/baseline.txt" "RESULT process_vboxtray = listed"            "基线: 进程列表里有 VBoxTray.exe"
expect "$OUTDIR/baseline.txt" "RESULT ntdll_reg_vmware_open = opened"      "基线: NtOpenKey 能打开 HKCU\\Software\\VMware, Inc."
expect "$OUTDIR/baseline.txt" "RESULT ntdll_reg_bios_mfg = ASUS"           "基线: NtQueryValueKey 读到 BIOS 厂商 = ASUS"
expect "$OUTDIR/baseline.txt" "RESULT ntdll_file_vboxguest_attr = exists"  "基线: NtQueryAttributesFile 能看到 VBoxGuest.sys"
expect "$OUTDIR/baseline.txt" "RESULT ntdll_file_vboxguest_open = opened"  "基线: NtOpenFile 能打开 VBoxGuest.sys"
expect "$OUTDIR/baseline.txt" "RESULT ntdll_proc_vboxtray = listed"        "基线: NtQuerySystemInformation 能看到 VBoxTray.exe"
expect "$OUTDIR/baseline.txt" "RESULT ntdll_kdbg = ok:0:1"                 "基线: SystemKernelDebuggerInformation = 未启用/无调试器"
expect_re "$OUTDIR/baseline.txt" "RESULT cpuid_dyn_protect = [01]"        "基线: 运行时生成代码页（RW→RX）里的 CPUID 可读"
expect_re "$OUTDIR/baseline.txt" "RESULT cpuid_dyn_rwx = [01]"            "基线: 运行时生成代码页（RWX）里的 CPUID 可读"
expect_re "$OUTDIR/baseline.txt" "RESULT cpuid_vmpsec_bit = [01]"          "基线: .vmp0 段里的 CPUID 可读"
expect_re "$OUTDIR/baseline.txt" "RESULT cpuid_vmpsec_after_rwx = [01]"    "基线: 改保护后 .vmp0 段里的 CPUID 仍可读"
expect "$OUTDIR/baseline.txt" "RESULT vmp_selfcrc_before = 1"              "基线: .vmp0 段内存字节与磁盘一致（壳自校验能过）"
expect "$OUTDIR/baseline.txt" "RESULT vmp_selfcrc_after = 1"               "基线: 改保护后仍与磁盘一致"
expect_re "$OUTDIR/baseline.txt" "RESULT cpuid_themsec_bit = [01]"         "基线: .themida 段里的 CPUID 可读"
expect_re "$OUTDIR/baseline.txt" "RESULT cpuid_themsec_after_rwx = [01]"   "基线: 改保护后 .themida 段里的 CPUID 仍可读"
expect "$OUTDIR/baseline.txt" "RESULT vmp_tf_rdtsc = 0"                     "基线: VMP 的「TF + rdtsc」单步检查通过（#DB 落在 nop，字节 0x90）"
expect_re "$OUTDIR/baseline.txt" "RESULT vmp_tf_cpuid = [01]"              "基线: VMP 的「TF + cpuid」单步检查（Hyper-V 宿主上 #DB 晚一条指令 ⇒ 1）"
expect "$OUTDIR/baseline.txt" "RESULT vmp_fw_vendor_hits = 0"               "基线: FIRM 固件表里没有 VirtualBox / VMware / Parallels"
expect_re "$OUTDIR/baseline.txt" "RESULT vmp_vm_detect = [01]"             "基线: VMP 复刻判定输出 0/1"
expect_re "$OUTDIR/baseline.txt" "RESULT av_cpuid_vendor_hit = [01]"       "基线: 通用 CPUID hypervisor 厂商命中 0/1"
expect_re "$OUTDIR/baseline.txt" "RESULT av_virt_firmware = [01]"          "基线: IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) 可读"
expect_re "$OUTDIR/baseline.txt" "RESULT av_acpi_oem_hits = 0$"            "基线: ACPI 表头里没有 VM 厂商串"
expect_re "$OUTDIR/baseline.txt" "RESULT av_display_vm_hits = 0$"          "基线: 显示适配器描述/ID 里没有 VM 特征"
expect_re "$OUTDIR/baseline.txt" "RESULT av_dbg_thread_hidden = 1$"        "基线: ThreadHideFromDebugger 藏线程后查得到（1）"
BASE_CPUS="$(sed -n 's/^RESULT sys_cpus = \([0-9]*\)$/\1/p' "$OUTDIR/baseline.txt" | head -1)"
BASE_MEM="$(sed -n 's/^RESULT sys_mem_mb = \([0-9]*\)$/\1/p' "$OUTDIR/baseline.txt" | head -1)"
expect_re "$OUTDIR/baseline.txt" "RESULT sys_active_cpus = ${BASE_CPUS:-?}$"   "基线: GetActiveProcessorCount = 核数"
expect_re "$OUTDIR/baseline.txt" "RESULT sys_mem_mb_legacy = ${BASE_MEM:-?}$"  "基线: 老 API GlobalMemoryStatus = 内存大小"
# 本机原生 CPUID 若是 Hyper-V 根分区（宿主机：bit31=1 + Microsoft Hv + 0x40000003.ebx bit0），
# cpuid_hide 会原样透传（抹成「bit31=0 + 0x40000000 全 0」反而会被 VMAware 判 SVM_EXCEPTIONS/TIMER，
# 也丢掉 VMP 的根分区豁免）。所以注入后 bit/厂商命中的期望值随宿主身份走。
BASE_HVROOT="$(sed -n 's/^RESULT cpuid_hyperv_root = \([01]\)$/\1/p' "$OUTDIR/baseline.txt" | head -1)"
if [ "${BASE_HVROOT:-0}" = "1" ]; then
    EXP_HYP=1
    EXP_VENDOR_HIT=1
    echo "  本机原生 CPUID = Hyper-V 根分区宿主（native_hyperv_root=1）⇒ cpuid_hide 透传，期望 bit=1"
else
    EXP_HYP=0
    EXP_VENDOR_HIT=0
fi

# ---------------------------------------------------------------------------
echo ""
echo "== [2/5] 注入 + 正常反虚拟机配置（test_antivm.ini） =="
"$INJECT" --config "$CFG_NORMAL" --launch "$PROBE" > "$OUTDIR/injected.txt" 2>&1
echo "  输出: $OUTDIR/injected.txt"
expect "$OUTDIR/injected.txt" "AntivmStart returned:"                       "注入: AntivmStart 被调用并返回 hook 数"
expect "$OUTDIR/injected.txt" "RESULT cpuid_hypervisor_bit = ${EXP_HYP}"    "注入: CPUID hypervisor 位被隐藏（宿主上透传=1）"
expect "$OUTDIR/injected.txt" "RESULT cpuid_brand = Antivm Fake CPU 9000"   "注入: CPUID 品牌串被改写"
expect "$OUTDIR/injected.txt" "RESULT reg_hkcu_vmware_open = notfound"      "注入: HKCU\\Software\\VMware, Inc. 被隐藏"
expect "$OUTDIR/injected.txt" "RESULT reg_hkcu_vbox_open = notfound"        "注入: VirtualBox Guest Additions 被隐藏"
expect "$OUTDIR/injected.txt" "RESULT reg_enum_hkcu_vmware = hidden"        "注入: 枚举 Software 看不到 VMware, Inc."
expect "$OUTDIR/injected.txt" "RESULT reg_enum_hkcu_vbox = hidden"          "注入: 枚举 Oracle 看不到 VirtualBox 子键"
expect "$OUTDIR/injected.txt" "RESULT reg_bios_manufacturer = TESTMANUFACTURER" "注入: BIOS 厂商值被替换"
expect "$OUTDIR/injected.txt" "RESULT reg_bios_product = TESTPRODUCT"       "注入: BIOS 产品名被替换"
expect "$OUTDIR/injected.txt" "RESULT fw_smbios_manufacturer = TEST"        "注入: SMBIOS 厂商串被替换"
expect "$OUTDIR/injected.txt" "RESULT file_vboxguest_attr = notfound"       "注入: GetFileAttributes(VBoxGuest.sys) 不存在"
expect "$OUTDIR/injected.txt" "RESULT file_vboxguest_open = notfound"       "注入: CreateFile(VBoxGuest.sys) 失败"
expect "$OUTDIR/injected.txt" "RESULT file_vboxguest_ex = notfound"         "注入: GetFileAttributesEx 不存在"
expect "$OUTDIR/injected.txt" "RESULT file_vboxguest_find = notfound"       "注入: FindFirstFile 不存在"
expect "$OUTDIR/injected.txt" "RESULT device_vboxguest_open = notfound"     "注入: \\\\.\\VBoxGuest 打不开"
expect "$OUTDIR/injected.txt" "RESULT module_load_vmguestlib = null"        "注入: LoadLibrary(vmGuestLib.dll) 被拒"
expect "$OUTDIR/injected.txt" "RESULT module_get_vmguestlib = null"         "注入: GetModuleHandle(vmGuestLib) 为空"
expect "$OUTDIR/injected.txt" "RESULT window_find_by_title = null"          "注入: FindWindow 标题找不到 VBoxTray"
expect "$OUTDIR/injected.txt" "RESULT window_find_by_class = null"          "注入: FindWindow 类名找不到"
expect "$OUTDIR/injected.txt" "RESULT window_findex_by_class = null"        "注入: FindWindowEx 类名找不到"
expect "$OUTDIR/injected.txt" "RESULT window_enum_count = 0"                "注入: EnumWindows 跳过 VBoxTray 窗口"
expect "$OUTDIR/injected.txt" "RESULT process_vboxtray = hidden"            "注入: 进程列表里看不到 VBoxTray.exe"
expect "$OUTDIR/injected.txt" "RESULT net_mac0 = 00-1B-21-AA-BB-CC"         "注入: 网卡 MAC 被强制改写"
expect "$OUTDIR/injected.txt" "RESULT sys_cpus = 8"                         "注入: CPU 数被覆盖为 8"
expect_re "$OUTDIR/injected.txt" "RESULT sys_active_cpus = 8$"              "注入: GetActiveProcessorCount 也被覆盖为 8"
expect "$OUTDIR/injected.txt" "RESULT sys_mem_mb = 32768"                   "注入: 内存被覆盖为 32768MB"
expect_re "$OUTDIR/injected.txt" "RESULT sys_mem_mb_legacy = 4095$"         "注入: 老 API GlobalMemoryStatus 也被覆盖（4GB 截顶 = 4095MB）"
expect_re "$OUTDIR/injected.txt" "RESULT av_cpuid_vendor_hit = ${EXP_VENDOR_HIT}$" "注入: 通用 CPUID hypervisor 厂商命中被清掉（宿主上透传=1）"
expect_re "$OUTDIR/injected.txt" "RESULT av_virt_firmware = 0$"             "注入: PF_VIRT_FIRMWARE_ENABLED 被钉成 0"
expect_re "$OUTDIR/injected.txt" "RESULT av_dbg_thread_hidden = 1$"         "注入: ThreadHideFromDebugger 查询透传（不再钉 FALSE）"
expect_re "$OUTDIR/injected.txt" "RESULT av_acpi_oem_hits = 0$"             "注入: ACPI 表头仍无 VM 串"
expect_re "$OUTDIR/injected.txt" "RESULT av_display_vm_hits = 0$"           "注入: 显示适配器仍无 VM 特征"
expect "$OUTDIR/injected.txt" "RESULT sys_screen = 1920x1080"               "注入: 分辨率被覆盖为 1920x1080"
expect "$OUTDIR/injected.txt" "RESULT ntdll_reg_vmware_open = blocked"      "注入: NtOpenKey 直调也被隐藏"
expect "$OUTDIR/injected.txt" "RESULT ntdll_reg_bios_mfg = TESTMANUFACTURER" "注入: NtQueryValueKey 直调也被改值"
expect "$OUTDIR/injected.txt" "RESULT ntdll_file_vboxguest_attr = notfound" "注入: NtQueryAttributesFile 直调看不到 VBoxGuest.sys"
expect "$OUTDIR/injected.txt" "RESULT ntdll_file_vboxguest_open = blocked"  "注入: NtOpenFile 直调被拒"
expect "$OUTDIR/injected.txt" "RESULT ntdll_proc_vboxtray = hidden"         "注入: NtQuerySystemInformation 进程列表看不到 VBoxTray.exe"
expect "$OUTDIR/injected.txt" "RESULT ntdll_kdbg = ok:0:1"                 "注入: SystemKernelDebuggerInformation 被钉成 未启用/无调试器"
expect "$OUTDIR/injected.txt" "RESULT cpuid_dyn_protect = ${EXP_HYP}"        "注入: 持续拦截（RW→VirtualProtect→RX 的新代码页）CPUID 被改写"
expect "$OUTDIR/injected.txt" "RESULT cpuid_dyn_rwx = ${EXP_HYP}"            "注入: 持续拦截（RWX 热区复扫）CPUID 被改写"
expect "$OUTDIR/injected.txt" "RESULT vmp_tf_rdtsc = 0"                     "注入: TF + rdtsc 单步检查仍通过"
expect "$OUTDIR/injected.txt" "RESULT vmp_tf_cpuid = 0"                     "注入: TF + cpuid 单步检查通过（VEH 让 #DB 正好落在原 nop 上）"
expect "$OUTDIR/injected.txt" "RESULT vmp_fw_vendor_hits = 0"               "注入: VMP 的 FIRM 固件枚举查不到 VM 厂商串"
expect "$OUTDIR/injected.txt" "RESULT vmp_vm_detect = 0"                    "注入: VMP 复刻判定 = 0（不是虚拟机）"
BASE_VMPSEC="$(sed -n 's/^RESULT cpuid_vmpsec_bit = \([01]\)$/\1/p' "$OUTDIR/baseline.txt" | head -1)"
expect "$OUTDIR/injected.txt" "RESULT cpuid_vmpsec_bit = ${BASE_VMPSEC:-?}" "注入: .vmp* 段里的 CPUID 注入时先不补（延迟补丁，等于基线值）"
expect "$OUTDIR/injected.txt" "RESULT cpuid_vmpsec_after_rwx = ${EXP_HYP}"    "注入: 段被重新改保护（RWX，CRC 已过）之后补上"
expect "$OUTDIR/injected.txt" "RESULT vmp_selfcrc_before = 1"               "注入: 延迟补丁让 .vmp0 段在注入后仍与磁盘一致（loader CRC 能过）"
expect "$OUTDIR/injected.txt" "RESULT vmp_selfcrc_after = 0"                "注入: 补完之后 CRC 对不上（memory CRC 那条仍未解决，如实记录）"
BASE_THSEC="$(sed -n 's/^RESULT cpuid_themsec_bit = \([01]\)$/\1/p' "$OUTDIR/baseline.txt" | head -1)"
expect "$OUTDIR/injected.txt" "RESULT cpuid_themsec_bit = ${BASE_THSEC:-?}" "注入: .themida 段（非 VMProtect 名字）也被延迟（auto 模式）"
expect "$OUTDIR/injected.txt" "RESULT cpuid_themsec_after_rwx = ${EXP_HYP}"   "注入: .themida 段改保护后也补上"

# ---------------------------------------------------------------------------
echo ""
echo "== [3/5] CPUID 自检（selftest_fake_hypervisor=1：把真机伪装成 VMware） =="
"$INJECT" --config "$CFG_SELFTEST" --launch "$PROBE" > "$OUTDIR/selftest.txt" 2>&1
echo "  输出: $OUTDIR/selftest.txt"
expect "$OUTDIR/selftest.txt" "RESULT cpuid_hypervisor_bit = 1"             "自检: int3+VEH 真的改写了 CPUID（bit31=1）"
expect "$OUTDIR/selftest.txt" "RESULT cpuid_hypervisor_vendor = VMwareVMware" "自检: hypervisor 厂商串 = VMwareVMware"
expect "$OUTDIR/selftest.txt" "RESULT cpuid_brand = Antivm Fake CPU 9000"   "自检: 品牌串改写生效"
expect "$OUTDIR/selftest.txt" "RESULT reg_hkcu_vmware_open = opened"        "自检: 该配置关闭了注册表 hook（未被隐藏）"
expect "$OUTDIR/selftest.txt" "RESULT file_vboxguest_attr = exists"         "自检: 该配置关闭了文件 hook（未被隐藏）"
expect "$OUTDIR/selftest.txt" "RESULT ntdll_reg_vmware_open = opened"       "自检: ntdll 层同受 registry_hide 开关约束（未隐藏）"
expect "$OUTDIR/selftest.txt" "RESULT cpuid_dyn_protect = 1"                "自检: 动态代码页（RW→RX）里的 CPUID 也进了 VEH（bit31=1）"
expect "$OUTDIR/selftest.txt" "RESULT cpuid_dyn_vendor = reVM"              "自检: 动态代码页的 hypervisor 厂商串第 2 段 = reVM（VMwareVMware）"
expect "$OUTDIR/selftest.txt" "RESULT cpuid_dyn_rwx = 1"                    "自检: 动态 RWX 页里的 CPUID 也进了 VEH"
expect "$OUTDIR/selftest.txt" "RESULT vmp_tf_cpuid = 0"                     "自检: 伪造 hypervisor 时 TF + cpuid 检查也通过"
expect "$OUTDIR/selftest.txt" "RESULT vmp_vm_detect = 1"                    "自检: 伪造 VMware 后 VMP 复刻判定 = 1（判定逻辑真的活着）"
expect_re "$OUTDIR/selftest.txt" "RESULT av_cpuid_vendor_hit = 1$"          "自检: 伪造 VMware 厂商串后通用检查命中"

# ---------------------------------------------------------------------------
echo ""
echo "== [3b] 反向对照：cpuid_continuous=0 时动态代码页不被补 =="
"$INJECT" --config "$CFG_NOCONT" --launch "$PROBE" > "$OUTDIR/nocont.txt" 2>&1
echo "  输出: $OUTDIR/nocont.txt"
BASE_DYN="$(sed -n 's/^RESULT cpuid_dyn_protect = \([01]\)$/\1/p' "$OUTDIR/baseline.txt" | head -1)"
BASE_DYN_RWX="$(sed -n 's/^RESULT cpuid_dyn_rwx = \([01]\)$/\1/p' "$OUTDIR/baseline.txt" | head -1)"
echo "  基线 cpuid_dyn_protect=${BASE_DYN:-?} cpuid_dyn_rwx=${BASE_DYN_RWX:-?}"
expect "$OUTDIR/nocont.txt" "RESULT cpuid_hypervisor_bit = ${EXP_HYP}"        "对照: 关掉持续拦截后静态 CPUID 补丁照旧生效"
expect "$OUTDIR/nocont.txt" "RESULT cpuid_dyn_protect = $BASE_DYN"           "对照: RW→RX 新代码页的 CPUID 维持基线值（没被补）"
expect "$OUTDIR/nocont.txt" "RESULT cpuid_dyn_rwx = $BASE_DYN_RWX"           "对照: RWX 页的 CPUID 维持基线值（没被补）"

# ---------------------------------------------------------------------------
echo ""
echo "== [3c] 反向对照：cpuid_defer_sections=none 时 .vmp0 段注入时就补 =="
"$INJECT" --config "$CFG_NODEFER" --launch "$PROBE" > "$OUTDIR/nodefer.txt" 2>&1
echo "  输出: $OUTDIR/nodefer.txt"
expect "$OUTDIR/nodefer.txt" "RESULT cpuid_vmpsec_bit = ${EXP_HYP}"           "对照: 关掉延迟补丁后 .vmp0 段注入时就被补（不必等改保护）"
expect "$OUTDIR/nodefer.txt" "RESULT cpuid_vmpsec_after_rwx = ${EXP_HYP}"     "对照: 改保护后仍是补上的状态"
expect "$OUTDIR/nodefer.txt" "RESULT vmp_selfcrc_before = 0"                 "对照: 不延迟时注入那一刻 CRC 就对不上（真实 VMP 会报 File corrupted!）"
expect "$OUTDIR/nodefer.txt" "RESULT cpuid_themsec_bit = ${EXP_HYP}"          "对照: 关掉延迟后 .themida 段也是注入时就补"

# ---------------------------------------------------------------------------
echo ""
echo "== [3d] 模拟 Hyper-V 根分区（cpuid_hyperv_root 覆盖 selftest 的 VMware 伪造） =="
"$INJECT" --config "$CFG_HYPERV" --launch "$PROBE" > "$OUTDIR/hypervroot.txt" 2>&1
echo "  输出: $OUTDIR/hypervroot.txt"
expect "$OUTDIR/hypervroot.txt" "RESULT cpuid_hypervisor_bit = 1"             "对照: 根分区伪装 bit31=1"
expect "$OUTDIR/hypervroot.txt" "RESULT cpuid_hypervisor_vendor = Microsoft Hv" "对照: hypervisor 厂商串被改写成 Microsoft Hv"
expect "$OUTDIR/hypervroot.txt" "RESULT vmp_vm_detect = 0"                    "对照: VMP 复刻判定 = 0（走 Hyper-V 根分区豁免快路径）"
expect_re "$OUTDIR/hypervroot.txt" "RESULT av_cpuid_vendor_hit = 1$"          "对照: 通用检查也看到 Microsoft Hv 厂商串"

# ---------------------------------------------------------------------------
echo ""
echo "== [3e] 显式前缀模式：cpuid_defer_sections=.themida 只延迟那一段 =="
"$INJECT" --config "$CFG_DEFERLIST" --launch "$PROBE" > "$OUTDIR/deferlist.txt" 2>&1
echo "  输出: $OUTDIR/deferlist.txt"
expect "$OUTDIR/deferlist.txt" "RESULT cpuid_vmpsec_bit = ${EXP_HYP}"          "对照: .vmp0 不在名单里 ⇒ 注入时就补"
expect "$OUTDIR/deferlist.txt" "RESULT cpuid_themsec_bit = ${BASE_THSEC:-?}" "对照: .themida 在名单里 ⇒ 延迟（等于基线值）"
expect "$OUTDIR/deferlist.txt" "RESULT cpuid_themsec_after_rwx = ${EXP_HYP}"  "对照: .themida 改保护后补上"

# ---------------------------------------------------------------------------
echo ""
echo "== [4/5] 运行中注入（--pid）+ 卸载（--uninstall） =="
"$PROBE" --hold 12000 > "$OUTDIR/late.txt" 2>&1 &
sleep 1
PROBE_WINPID="$(grep -m1 '^vmprobe pid=' "$OUTDIR/late.txt" | sed 's/.*pid=\([0-9]*\).*/\1/')"
echo "  vmprobe pid=$PROBE_WINPID"
"$INJECT" --pid "$PROBE_WINPID" > "$OUTDIR/late_inject.txt" 2>&1
sleep 6
"$INJECT" --pid "$PROBE_WINPID" --uninstall > "$OUTDIR/late_uninstall.txt" 2>&1
wait
echo "  注入: $(grep 'AntivmStart returned' "$OUTDIR/late_inject.txt" | head -1)"
echo "  卸载: $(grep 'AntivmUninstall returned' "$OUTDIR/late_uninstall.txt" | head -1)"
expect "$OUTDIR/late.txt" "RESULT late_file_vboxguest_attr = 0:notfound"    "运行中注入: 第 1 次复查文件已被隐藏"
expect "$OUTDIR/late.txt" "RESULT late_file_vboxguest_attr = 1:exists"      "卸载后: 第 2 次复查文件恢复可见"
expect "$OUTDIR/late.txt" "RESULT late_file_vboxguest_attr = 2:exists"      "卸载后: 第 3 次复查仍可见"
expect "$OUTDIR/late_uninstall.txt" "AntivmUninstall returned: 1"           "卸载: AntivmUninstall 返回 1"

# ---------------------------------------------------------------------------
echo ""
echo "== [5/5] 交互界面（antivm-gui.exe）：模拟拖入 vmprobe.exe → 自动注入并启动 + 写日志 =="
GUI_LOG="$BIN/logs/antivm-gui-$(date +%Y%m%d).log"
GUI_BASE=0
if [ -f "$GUI_LOG" ]; then
    GUI_BASE="$(wc -l < "$GUI_LOG")"
fi
"$WIN_BIN/antivm-gui.exe" --selftest-drop "$PROBE" --config "$CFG_NORMAL" >/dev/null 2>&1 &
GUI_PID=$!
sleep 8
kill "$GUI_PID" >/dev/null 2>&1 || true
wait "$GUI_PID" 2>/dev/null || true
if [ -f "$GUI_LOG" ]; then
    tail -n +$((GUI_BASE + 1)) "$GUI_LOG" > "$OUTDIR/gui.txt"
else
    : > "$OUTDIR/gui.txt"
fi
echo "  输出: $OUTDIR/gui.txt"
expect "$OUTDIR/gui.txt" "===== antivm-gui 启动 ====="                     "GUI: 窗口启动并写日志文件"
expect "$OUTDIR/gui.txt" "vmprobe.exe"                                    "GUI: 拖放（WM_DROPFILES）解析出目标"
expect "$OUTDIR/gui.txt" "===== 开始注入 ====="                            "GUI: 拖入后自动开始注入"
expect "$OUTDIR/gui.txt" "AntivmStart returned:"                          "GUI: 实时捕获到注入器输出"
expect "$OUTDIR/gui.txt" "注入成功：pid="                                  "GUI: 解析出「注入成功 + pid」"
expect_re "$OUTDIR/gui.txt" "\[hook\] \[.*\[antivm\] start pid="          "GUI: 自动带出 hook 日志新增行"

echo "  -- 单文件静态版：只拷 antivm-gui.exe 到空目录（注入器/DLL/默认配置用内嵌的） --"
SA_DIR="$TESTDIR/gui_standalone"
mkdir -p "$SA_DIR"
cp -f "$BIN/antivm-gui.exe" "$SA_DIR/antivm-gui.exe"
SA_WIN="$(cygpath -m "$SA_DIR")"
"$SA_WIN/antivm-gui.exe" --selftest-drop "$PROBE" >/dev/null 2>&1 &
SA_PID=$!
sleep 9
kill "$SA_PID" >/dev/null 2>&1 || true
wait "$SA_PID" 2>/dev/null || true
SA_LOG="$(ls -t "$SA_DIR"/logs/antivm-gui-*.log 2>/dev/null | head -1)"
if [ -n "$SA_LOG" ]; then cp -f "$SA_LOG" "$OUTDIR/gui_standalone.txt"; else : > "$OUTDIR/gui_standalone.txt"; fi
echo "  输出: $OUTDIR/gui_standalone.txt"
expect "$OUTDIR/gui_standalone.txt" "单文件模式"                            "GUI 单文件: 同目录无注入器/DLL ⇒ 用内嵌资源解包"
expect "$OUTDIR/gui_standalone.txt" "默认配置: "                            "GUI 单文件: 用内嵌解包出来的默认配置"
expect "$OUTDIR/gui_standalone.txt" "===== 开始注入 ====="                   "GUI 单文件: 解包后自动注入"
expect "$OUTDIR/gui_standalone.txt" "AntivmStart returned:"                 "GUI 单文件: 内嵌注入器 + 内嵌 DLL 工作正常"
expect "$OUTDIR/gui_standalone.txt" "注入成功：pid="                         "GUI 单文件: 注入成功"
expect_re "$OUTDIR/gui_standalone.txt" "\[hook\] \[.*\[antivm\] start pid=" "GUI 单文件: hook 日志来自解包目录"

# ---------------------------------------------------------------------------
echo ""
echo "== 差异（baseline -> injected 的 RESULT 行） =="
diff <(grep '^RESULT ' "$OUTDIR/baseline.txt") <(grep '^RESULT ' "$OUTDIR/injected.txt") | head -80

echo ""
if [ "$FAIL" -eq 0 ]; then
    echo "ALL PASS"
else
    echo "SOME CHECKS FAILED"
fi
exit "$FAIL"
