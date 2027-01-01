# VMVeil

给目标程序戴一层用户态面纱：隐藏虚拟机痕迹，让跑在 VMware / VirtualBox / QEMU / Hyper-V 里的程序以为自己在一台普通物理机上。

原理是 DLL 注入 + inline hook。注入器把 `antivm-hook.dll` 注入目标进程，hook 掉 Win32 / ntdll / WMI / CPUID 各层查询路径，对虚拟机特征做隐藏或改值；目标进程自己不需要任何改动。

> 纯用户态 inline hook 不是安全边界。它对付的是「程序主动查环境」这一类检测，挡不住内核级检测、也挡不住能读自身代码完整性 / 校验 hook 的对抗样本。详见[能力边界](#能力边界)。

![VMware 虚拟机内用 antivm-gui 注入 vmaware.exe，0/84 未检测](docs/vmaware.png)

## 覆盖的检测面

| 层面 | 手段 |
|---|---|
| CPUID | `int3` + VEH 截 CPUID（含运行时生成代码页），清 hypervisor 位、伪造/清空 hypervisor 厂商串、改 CPU 品牌串；热点站点热升级成 JMP 跳板走快路径 |
| 持续拦截 | `NtProtectVirtualMemory` / `NtAllocateVirtualMemory` 挂通知，内存一变可执行就扫新代码页补 CPUID，并对壳的加密段做延迟补丁（躲过 loader CRC） |
| 注册表 | 隐藏 VMware / VBox / QEMU / Xen / VirtIO 相关键；改写 BIOS、SystemInformation、Disk\Enum、ProcessorNameString 等暴露值 |
| 文件 / 设备 | 隐藏 `\\.\VBox*`、`\\.\vmci`、`\\.\vmware*` 等设备对象与驱动文件、安装目录 |
| 固件 | SMBIOS / ACPI 原始表里的虚拟机厂商标识等长替换（kernel32 与 ntdll 两条路都盖） |
| 模块 / 窗口 / 进程 / 服务 | 隐藏 vbguest、VBoxTray、VMwareTray、VMTools 等模块、窗口、进程、服务 |
| 网络 | 虚拟 OUI 换成 Intel OUI，网卡描述去虚拟化 |
| 系统信息 | 可选覆盖 CPU 核数、内存、分辨率；磁盘容量扩充（`GetDiskFreeSpaceEx` 与 `IOCTL_DISK_GET_LENGTH_INFO` 两路，对付 ≤60GB 判虚拟机） |
| 设备枚举 | 存储设备描述、SetupAPI 设备名、PCI 厂商号（`VEN_15AD` 等）、显示设备描述消毒 |
| WMI | 改 `fastprox!IWbemClassObject::Get`（vtable 槽 4），改 `Win32_BIOS` 的 SerialNumber / Manufacturer / Model 等 |
| ntdll 直调 | `NtOpenKey` / `NtCreateFile` / `NtQueryValueKey` / `NtQuerySystemInformation` / `NtDeviceIoControlFile` 等系统调用层同样隐藏，绕过 Win32 hook 直接调 ntdll 也逃不掉 |
| 反反调试 | `NtQueryInformationProcess` 调试类查询、`NtSystemDebugControl`、内核调试器状态一律报「未调试」 |

完整的开关和取值说明在 [antivm.ini](antivm.ini) 的注释里。

## 用法

构建产物在 `bin/`：

```
antivm-gui.exe      拖入目标 exe 即注入并启动，带独立控制台窗口和日志
antivm-inject.exe   命令行注入器
antivm-hook.dll     注入载荷
vmprobe.exe         自测探针
antivm.ini          默认配置
```

GUI：直接把目标 exe 拖进窗口。

命令行：

```bat
bin\antivm-inject.exe --launch target.exe
bin\antivm-inject.exe --config path\to\antivm.ini --launch target.exe
bin\antivm-inject.exe --pid 1234
bin\antivm-inject.exe --uninstall
```

配置从 DLL 同目录的 `antivm.ini` 读取，也可用环境变量 `ANTIVM_CONFIG` 指定；改完配置要重新注入。

## 构建

需要 MSVC（`cl.exe` / `link.exe` / `ml64.exe`）和 Windows SDK（`rc.exe`），在 Git Bash 里跑：

```bash
bash build.sh          # 只编 x64
bash build.sh --clean  # 先清 obj/
```

工具链路径用 `vswhere` 自动找，找不到就设 `MSVC_ROOT` / `SDK_ROOT`。MinHook 的 x64 静态库已在 `third_party/minhook/`（BSD-2-Clause，许可证同目录）。

## 测试

```bash
bash test_antivm.sh
```

脚本会在 `%TEMP%\antivm_test` 里造一套假的虚拟机痕迹（假 VBoxGuest.sys、VBoxTray.exe 进程/窗口、注册表键），用 `vmprobe.exe` 采基线，再注入对比前后输出，覆盖 host 层、ntdll 层、CPUID 自检、延迟补丁、GUI 拖放、单文件静态包等段落。注意基线断言按作者本机环境写死（BIOS 厂商等），换机器跑需要按输出调期望值。

## 实测

虚拟机检测项全过：

| 靶子 | 结果 |
|---|---|
| VMAware | 注入后 46 项检查 0 检出、bare metal，5 次重复一致 |
| Pafish（x64） | VM 检测项全过：CPUID 厂商串 / Hypervisor 位、rdtsc 强制 VM-exit 计时、磁盘容量两路、WMI 序列号、SMBIOS、进程/窗口/驱动枚举。只剩 6 条交互式反沙箱项（要求真人 3 秒内动鼠标 / 点确认框），与虚拟机无关，不伪造 |
| `test_antivm.sh` | ALL PASS |

## 能力边界

- **纯用户态**。内核驱动、Hypervisor 层面的检查（真实 CPUID 时序、指令行为、MSR、内核结构）改不了；有内核权限的检测方仍能看到虚拟机。
- **不改外部进程**。任务管理器里的进程名、磁盘上的驱动文件名、注册表原始数据本身不动，只对注入进程隐藏。
- **挡不住代码自校验**。inline hook 会改目标进程里的函数头字节，带完整自身完整性校验的样本可能发现。CPU 热路径站点在内存里改，对自读磁盘对比的壳（如 VMProtect 内存校验）没有对抗。
- **交互式反沙箱不伪造**。要求真人操作的检测项（鼠标轨迹、弹窗点击）属于行为判定，伪造没意义。
- 只支持 x64。

## 免责声明

仅用于授权环境下的软件兼容性研究、反虚拟机检测研究、安全教学和取证分析。把它用在未获授权的软件、绕过许可/授权机制或任何违法用途，作者不承担任何责任。

## 作者

yunsjxh · [github.com/yunsjxh](https://github.com/yunsjxh)

Copyright (C) 2027 yunsjxh

## 致谢与许可

- [MinHook](https://github.com/TsudaKageyu/minhook)（BSD-2-Clause）—— API hook 框架，见 `third_party/minhook/LICENSE.txt`。
- CPUID 热路径跳板模板 `src/cpuid_tramp.asm` 为汇编手写。

本项目基于 [GNU General Public License v3.0](LICENSE)。
