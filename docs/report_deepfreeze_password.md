# Deep Freeze 8.63 密码机制与驱动自保护 —— 完整整理

> 目标：解释 Faronics Deep Freeze 8.63（Win10 x64，VMware VM3）如何实现本地管理密码，密码存在哪、如何变换；
> 以及如何用 GDB stub 与自编译测试签名只读驱动在不依赖第三方工具的情况下读取它。
> 所有结论基于静态逆向（Ghidra/capstone）+ 客户机动态验证。

---

## 1. 组件与架构

| 组件 | 说明 |
|---|---|
| \`DeepFrz.sys\` | 磁盘/卷过滤驱动（234376 字节，Ghidra 基址 0x10000）。处理 UI 发来的 IOCTL（0x72070/0x7208C 等），维护配置缓冲与密码记录 |
| \`DfDiskLo.sys\` | 创建 \`\\Device\\DFDiskLow\`（IoCreateDeviceSecure），提供低层磁盘接口 |
| \`DFFilter.sys\` | 文件系统过滤（SFilter 框架） |
| \`FarDisk.sys\` / \`FarSpace.sys\` | 虚拟盘/空间/COW 相关 |
| \`DFServ.exe\` | 服务（SYSTEM），与 FrzState2k 用事件/消息通信 |
| \`FrzState2k.exe\` | 托盘/UI（32 位，manifest \`uiAccess="true"\`） |

重要代码地址（Ghidra VA，镜像基址 0x10000 → 文件 RVA = VA-0x10000）：

| 功能 | Ghidra VA | RVA |
|---|---|---|
| DeviceControl 分发 | FUN_00014190 | 0x4190 |
| 消息入队 | FUN_000177b0 | 0x77b0 |
| 队列 worker（按 IOCTL 码分发） | FUN_00015d20 | 0x5d20 |
| 0x7208C 处理（改密码） | FUN_00013030 | 0x3030 |
| 0x72070 处理（验密码/解锁） | FUN_00012e40 | 0x2e40 |
| 0x72078 处理（另一条密码/密钥流程） | FUN_00012bf0 | 0x2bf0 |
| 0x72024 处理（按 GUID/槽读配置） | FUN_00015b00 | 0x5b00 |
| 密码校验（扫描记录） | FUN_0001d030 | 0xd030 |
| 记录查找/更新 | FUN_0001cef0 | 0xcef0 |
| 记录字符串比较（旧密码） | FUN_0002dfc0 | 0x1dfc0 |
| 记录字符串编码（新密码） | FUN_0002e1d0 | 0x1e1d0 |
| 记录 seed 初始化 | FUN_0002e100 | 0x1e100 |
| 配置缓冲重载/提交 | FUN_00027620 / FUN_000276d0 | 0x17620 / 0x176d0 |

分发：\`FUN_00014190\` 对 0x72028..0x72098（含 0x72070/0x72078/0x7208C/0x72024）在
\`dev+0x30e != 0 && dev+0x311 == 0\` 时把 IRP 挂到队列 \`FUN_000177b0(dev+0x230, irp)\` 并返回 pending；
worker \`FUN_00015d20\` 等待 \`dev+0x288\` 信号量、从 \`dev+0x258\` 取 IRP，按 IoControlCode 调各 handler。

---

## 2. 用户态 ↔ 驱动消息格式

FrzState2k 打开 \`\\\\.\\C:\`（CreateFileA access=0, share=0, OPEN_EXISTING, flags 0x80）发 IOCTL。

消息（0x72070/0x72078/0x7208C 等）由用户态 builder 组装：

1. **内层 0x92 字节结构**，逐字节 \`^0xC0\`（\`0x476e04\`）。
2. **打包**（\`0x4654c0\`）：在末尾追加 12 字节会话 token，然后整包用 16 位 seed 的流异或：
   \`FUN_0002df90\` 在驱动侧负责反向解密。
3. 用户态 writer 内置的 seed 计算/流异或（0x4525a4/0x452654/0x452618）完全可逆；参数来自会话 token，无秘密。

0x7208C 解密后的 292 字节 = 两个 0x92 块：

- **块 1**（请求数据）：偏移 0 是 dword \`0x80000011\`，偏移 0x10 是**新密码明文 ASCII**（本次实测 "456"/"123"/"789"）；
- **块 2**（认证）：偏移 0 是**旧密码明文 ASCII**（NUL 结尾），+0x82 = mode（2），+0x8E = 0x92（大小标记）。

0x72070 解密后 146 字节：偏移 0 是待验证的密码字符串（明文），+0x82 = mode；验证函数 \`FUN_0001d030\`。

> 结论：**传输层里密码就是明文**，外面只有可逆的 XOR 混淆。

---

## 3. 密码存储位置与编码

### 3.1 配置缓冲

- \`X = *(dev_ext + 0x300)\`
- \`buf = *(X + 0x80078)\`，大小 \`size = *(X + 0x80080)\` = **47543** 字节；
- 持久化：\`X + 0x80068\` 是存储对象（slot 0）；\`FUN_00025b40\` 读、\`FUN_00025c50\` 写；
  \`FUN_00027620\` 重载（重分配缓冲），\`FUN_000276d0\` 提交。
- 缓冲头：\`B7 B9 12 17\`（+0x04 为会话/状态 dword）。

### 3.2 记录数组（20 条）

- 记录 i 起始 = \`buf + 0x3AA + i*0x92\`（数组区域从 \`buf+0x27D\` 开始，长度 0xC95）；
- 记录结构：
  - +0x00 dword id/flags（活跃密码记录 id = **0x80000011**；空闲记录多为 0x10）
  - +0x0C dword seed
  - +0x10 编码字符串（0x82 字节）：u16 长度 = 2 + 2*L，随后每字符 2 字节（低字节为密文，高字节 0）

### 3.3 编码算法（可逆 XOR 流）

\`\`\`
state = seed (16 位)
每字符: state = ((state / 0xB1) * 2 + (state % 0xB1) * 0x7F55) & 0xFFFF
        存储[2 + 2*i] = 字符 ^ (state & 0xFF)
        存储[2 + 2*i + 1] = 0
\`\`\`

实测（seed=0x1453F3D6，密文 80 70 C0）= "456"；seed 不变时同一记录换成 "123"、"789"。
没有哈希、没有盐、没有密钥——seed 与密文在同一记录里。

### 3.4 写密码流程

\`0x7208C\` → \`FUN_00013030\`：
1. 解码包，尾部 0x92 块 = 旧密码/权威块，头部 0x92 块 +0x10 = 新密码；
2. \`FUN_0001d030(store, 旧密码串, mode, buf, &id)\`：扫描 20 条记录，用 \`FUN_0002dfc0\`（不区分大小写）比对解码后的字符串，并检查记录 id 标志位/时间窗；
3. \`FUN_0001cef0(store, 旧密码, 新密码结构, buf+0x27D, 0xC95)\`：找到匹配记录后，用 \`FUN_0002e1d0\` 以该记录 seed 重新编码新密码写入；
4. 成功后 \`FUN_000276d0\` 提交、\`FUN_00027620\` 重载（缓冲地址会变），并返回 1 字节结果。

\`0x72070\` → \`FUN_00012e40\`：校验密码；失败累加 \`X+0x80088\` 失败计数（10 次触发节流 \`thunk_FUN_00010390\`），成功清零（\`FUN_00027720\`）。

### 3.5 为什么 0x72024 读不到记录区

\`FUN_00015b00\`（0x72024 handler）：当请求槽位 uVar2==0（主配置槽）且 \`X+0x80060 == 0\` 时，
把输出缓冲 \`+0x27D\` 起 **0xC95 字节清零**。因此用户态 0x72024 永远看不到密码记录。
实测（解锁后）该区域仍全零；静态上 \`+0x80060\` 只由加载/初始化路径写，与 0x72070 解锁无关。

---

## 4. 驱动自保护（实测与线索）

实测（VM 内用户态尝试）：

- \`OpenProcess\` 请求 \`VM_WRITE / VM_OPERATION / CREATE_THREAD\` → ACCESS_DENIED；
- \`TERMINATE / QUERY_LIMITED\` 可获句柄，但 \`taskkill\` 失败（要的权限组合被裁剪）；
- 向受保护进程注入/建线程被拒。

静态线索（DeepFrz/DfDiskLo/DFFilter/FarDisk/FarSpace）：

- 导入 \`MmGetSystemRoutineAddress\`、\`KeBugCheck\`、\`ObOpenObjectByPointer\`；
- **没有** \`ObRegisterCallbacks\` 的静态导入，说明关键 API 是运行时动态解析（名字可混淆）；
- \`KeBugCheck\` 表明检测到篡改时走 fail-closed（蓝屏）。

典型实现方式（合规内核回调，不挂 SSDT）：

1. \`ObRegisterCallbacks(OB_OPERATION_HANDLE_CREATE/DUPLICATE)\`：在 pre-op 里清掉受保护进程的
   \`PROCESS_VM_WRITE|PROCESS_VM_OPERATION|PROCESS_CREATE_THREAD|PROCESS_SET_INFORMATION|PROCESS_SUSPEND_RESUME\`
   等 DesiredAccess（线程同理）；
2. \`PsSetCreateProcessNotifyRoutineEx\` / \`PsSetLoadImageNotifyRoutine\`；
3. \`CmRegisterCallbackEx\` 保护服务注册表键；\`FltRegisterFilter\` 保护驱动/程序文件；
4. \`DriverObject->DriverUnload = NULL\` 防卸载 + 设备对象 SDDL（\`IoCreateDeviceSecure\`）；
5. 系统线程周期性自校验 .text 哈希，异常则 \`KeBugCheckEx\`；
6. PatchGuard 限制下不能挂 SSDT/IDT，所以靠以上正式回调 + 动态 API 解析。

---

## 5. 不使用第三方工具读取密码的两条路

### 5.1 VMware GDB stub（hypervisor 层，验证用）

VMX（关机后加）：

\`\`\`
debugStub.listen.guest64 = "TRUE"
debugStub.listen.guest64.remote = "TRUE"
\`\`\`

开机后 VMware 监听 8864 端口，并且**首次会停在固件等待调试器连接**：连上发 \`c\` 才会启动。
RSP 要点：\`s\` 单步以停机（或等待停机），\`g\` 读通用寄存器，\`m<addr>,<len>\` 读内存（返回长度可能短于请求，需分段重试）。

- 由 RIP 向下按 2MB 扫描找 ntoskrnl 基址；
- \`PsLoadedModuleList\` 在 nt+0xC2A2B0（Win10 19041），遍历 \`KLDR_DATA_TABLE_ENTRY\`（+0x30 DllBase，+0x40 SizeOfImage，+0x48 FullDllName，+0x58 BaseDllName）；
- 找到 DeepFrz 基址后，在 .data 里找指针链 \`v+0x300 → X → X+0x80078 → buf\`；
- 注意：**VMware stub 的 Z0 软件断点不稳定**，命中会让 vmware-vmx 崩溃；只读内存不要断点。
- KASLR 每次重启变化，地址需重找。

### 5.2 自编译测试签名只读驱动（客户机内部，最终方案）

步骤：

1. 实验 VM 中 \`bcdedit /set testsigning on\`（EFI 分区 BCD，不受 DF C: 冻结影响），重启后生效；
   - 交互会话 token 缺少 \`SeSystemEnvironmentPrivilege\`，bcdedit 会报“无法打开启动配置数据存储”，需用
     SYSTEM 计划任务（\`schtasks /create /ru SYSTEM\`）+ 交互外壳创建并运行。
2. 自签代码签名证书 \`CN=DfReader Test\`（New-SelfSignedCertificate, CodeSigningCert），导入
   Root 与 TrustedPublisher；用 signtool 签驱动。
3. 驱动 \`DfReader.sys\`（WDM，WDK 10.0.28000 km 头 + VS vcvars64）：
   - 设备 \`\\Device\\DfReader\` / 符号链接 \`\\DosDevices\\DfReader\`；
   - IOCTL 0x800：读任意内核地址（\`DFREAD_REQ{addr,len}\`）；0x801：查密码缓冲；0x802：诊断。
4. **0x801 查缓冲的实现（不依赖 GDB）**：
   - \`ObReferenceObjectByName(L"\\\\Driver\\\\DeepFrz", ..., *IoDriverObjectType, KernelMode, NULL, &drv)\`；
   - 遍历 \`drv->DeviceObject → NextDevice\`，取 \`DeviceExtension\`，测 \`ext+0x300 → X → X+0x80078/0x80080\` 链，
     校验 size==47543 且头 \`B7 B9 12 17\`；
   - 复制 47543 字节回用户态。
   - 关键坑：\`extern POBJECT_TYPE *IoDriverObjectType;\` 要**解引用**传 \`*IoDriverObjectType\`；传裸符号会
     得到 \`STATUS_OBJECT_TYPE_MISMATCH (0xC0000024)\`（曾让 \`\Driver\Null\` 等所有名字都失败）。
   - 另一条 \`\\Device\\DFDiskLow\` 设备栈路径找不到 DeepFrz 的过滤设备扩展（实测该栈只有 1 个设备），不可用。
5. 最终结果：用户态 \`FindBuf.exe\` → \`IOCTL_DFFINDBUF\` → 47543 字节 → 解码

\`\`\`
record0 id=0x80000011 seed=0x1453F3D6 len=8 → "789"
\`\`\`

（此前用同一方法依次读到过 "456"、"123"，用户随后改成了 "789"。）

### 5.3 失败记录

- 在用户态通过我们的驱动**遍历 .data 扫描内核指针**（每个指针读 +0x300 等）会触发客户机蓝屏/重启
  （BugCheck 未捕获，AutoReboot=0 也没留下屏）；而单次已知地址读取一直正常。因此扫描交给 GDB 或只做
  结构定位（DriverObject/DeviceExtension），不要对任意指针做链式读。

---

## 6. 自保护与安全结论

- 本地密码**不是 SHA1**（SHA1 只用于 Cloud RegisterDFS 流程），也不是任何强加密；
- 存储与传输都是**可逆 XOR 混淆**（seed/会话 token 与数据同处，无秘密）；
- 密码记录的读取被 0x72024 清零挡住了普通读取，但任何 ring0 读原语（GDB stub、内核驱动）都能拿到；
- DF 的自保护主要体现在句柄权限裁剪、文件/服务过滤、动态 API 解析与篡改时 KeBugCheck，属于
  “提高门槛”的 anti-tamper，而不是密码学保护。

---

## 7. 文件清单

| 文件 | 说明 |
|---|---|
| \`df863/report_deepfreeze_password.md\` | 本报告 |
| \`df863/report_password_store.md\` | 早期阶段性报告 |
| \`df863/pwrec.py\` | 记录解码/编码脚本（base 0x3AA） |
| \`slot0_dump.bin\`, \`raw.bin\`, \`found.bin\` | 47543 字节配置缓冲（GDB/驱动/定位接口读出的版本） |
| \`gdbstub.py\`, \`scan_data.py\`, \`findlist2.py\`, \`traverse.py\` | VMware GDB stub RSP 客户端与内核定位脚本 |
| \`DfReader.c\`, \`DfReader.sys\`, \`DfReader.cer\`, \`DfReader.pfx\` | 测试签名只读驱动与证书 |
| \`ReadDf.c\` / \`ReadRaw.c\` / \`FindBuf.c\` 及其 exe | 用户态读取工具 |
| \`builddrv.bat\`, \`buildreaddf.bat\`, \`buildraw.bat\`, \`buildfindbuf.bat\` | 构建脚本 |

## 8. 清理（回到原状）

在客户机管理员 cmd：
\`\`\`
sc stop DfReader
sc delete DfReader
certutil -delstore Root "DfReader Test"
certutil -delstore TrustedPublisher "DfReader Test"
bcdedit /set testsigning off     （或 bcdedit /deletevalue testsigning）
\`\`\`
VMX 回到原状：关闭 VM 后用 \`*.vmx.bak_gdb\` 覆盖 \`*.vmx\`（去掉 debugStub 两行）再开机。
