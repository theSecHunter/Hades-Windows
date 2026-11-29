# Windows 驱动设计与源码审计

审计日期：2026-10-12。范围：`main`，基于 `13e5591` 及当前工作区修改。
重点检查 `sysmondrv`、`netdrv` 的注册回调、事件队列、IRP、共享内存、规则、网络回注和资源释放，并沿用户态 SDK 核对消费方式。
以下是静态源码结论；本轮没有加载驱动或复现蓝屏。P0 表示存在明确的内核越界、生命周期或死锁缺陷，需要优先修复；具体触发条件写在各项中。

2026-11-29 更新：以下保留原始问题证据。P0-01、P0-02 及线程漏报、规则更新提前关闭防护已做最小修复，
当前验证结果见 [本机链路验证](Local_Chain_Verification.md)；其余内核生命周期与边界问题不能视为已经关闭。

## 设计与生产消费关系

整体分层有合理基础，但当前实现尚未形成完整的资源生命周期闭环。
不能把整条链路笼统归为一个多生产、多消费队列。

```mermaid
flowchart TD
    A[进程 / 线程 / 映像 / 注册表 / 会话回调] --> B[各类型非分页事件链表]
    A --> C[事件类型通知链表 g_IoQueryHead]
    B --> D[SysMonDrv 单个 devctrl_ioThread]
    C --> D
    D --> E[共享内存 NF_DATA 批次]
    D --> F[完成 ReadFile：返回 NF_READ_RESULT.length]
    E --> G[sysmondrvlib 单个读取线程]
    F --> G
    G --> H[用户态事件队列]
    H --> I[HadSvc 多个处理线程]
    I --> J[现有 Protobuf Record / Agent 管道]
    K[WFP 多个分类回调] --> L[NetDrv 类型队列与通知链表]
    L --> M[NetDrv 单个读取服务线程]
    M --> N[独立共享内存 / netdrvlib]
    N --> J
```

| 阶段 | 当前实际方式 | 证据与限制 |
| --- | --- | --- |
| SysMonDrv 内核采集 | 多个回调生产，一个 `devctrl_ioThread` 消费 | `sysmondrv/devctrl.c:1858`；回调可在不同 CPU 和 OS 线程上并发执行。 |
| SysMonDrv SDK 读取 | 一个 `nf_workThread` 发起异步读并复制共享内存事件 | `sysmondrvlib/ArkDrvlib.cpp:489`。 |
| HadSvc 内核事件处理 | SDK 入队，多个工作线程出队 | `HadSvc/kmsginterface.cpp:432` 按处理器数创建工作线程。 |
| NetDrv 内核上报 | 多个 WFP 回调生产，一个读取服务线程消费 | 存在另一个注入线程，但它处理不同队列；不能据此认定上报队列有多个消费者。 |
| NetDrv SDK | 当前输入和输出事件队列各配置一个工作线程 | `netdrvlib/workqueue.cpp:16` 默认 `g_nThreads = 1`，输入使用该值，输出使用 `init(1)`。 |

`sysmondrv/process.c:97`、`thread.c:272`、`imagemod.c:153` 等使用头插，消费端使用头取；类型通知链表也采用头插、头取。
这些链表具有后进先出行为。不同类型事件和用户态多个处理线程进一步影响顺序，不能根据接收顺序保证全局因果关系。

### 用户态交互

| 通道 | 实际用途 |
| --- | --- |
| `IOCTL OPEN_SHAREMEM` | 分配 MDL 页并建立内核、用户映射，返回 `NF_BUFFERS` 中的地址和容量。 |
| `ReadFile` | 挂起读 IRP；内核线程将事件批次写入共享内存，读请求仅返回 8 字节 `NF_READ_RESULT`，其中包含批次长度。 |
| `WriteFile` | 用户态先写输出共享内存，再提交长度；NetDrv 据此处理 TCP 连接决策、UDP 发送或接收回注。 |
| SysMonDrv `WriteFile` | 入口存在，但 `devctrl_processRequest` 的业务分支为空，不能视为已经实现的规则下发通道。 |
| 其他 IOCTL | 控制采集、防护开关，更新规则，执行 ARK 枚举等主动查询。 |
| Filter Manager 端口 | 注册表防护同步请求用户态决策，与异步采集上报链路不同。 |

驱动与 SDK 之间传输的是原生 `NF_DATA` 和事件结构；Protobuf 封装在服务层完成。
进程创建阻断通过 `CreationStatus`，目录防护通过 MiniFilter 前置回调拒绝操作，注册表防护等待用户态回复。
网络过滤还涉及挂起分类和 UDP 原包阻断、吸收、后续回注，因此网络采集消费不畅可能影响实际通信。

### IRQL 的含义

回调封装的是进程、路径、操作、网络包等事件数据。IRQL 是执行环境约束，不是这里的一种上报数据类型。
映像通知在 `PASSIVE_LEVEL` 执行，线程通知允许 `PASSIVE_LEVEL` 或 `APC_LEVEL`，WFP 则取决于具体层。
取得这里的排队自旋锁后，临界区在 `DISPATCH_LEVEL` 执行，必须使用适合该 IRQL 的内存和 API，并保持短小。
低 IRQL 回调也可能带有系统锁、APC 禁用等限制，不能仅根据 `KeGetCurrentIrql()` 判断所有操作都安全。
参见微软的 [映像通知约束](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pload_image_notify_routine)、[线程通知约束](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_thread_notify_routine)和[自旋锁限制](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/preventing-errors-and-deadlocks-while-using-spin-locks)。

## P0：需要优先修复

### P0-01：网络清理持锁完成 IRP，且提前返回漏解锁

位置：`MonitorEvent/netdrv/devctrl.c:1331`、`:1348`、`:1349`。
存在挂起读请求且成功取得取消例程所有权时，`devctrl_clean()` 持有 `g_sIolock` 调用 `IoCompleteRequest`，随后直接返回，跳过解锁，也没有清理剩余读请求。
连接关闭和清理路径均可能进入该分支，结果可能是死锁、IRQL 错误或系统停滞。
应在锁内移交请求所有权并摘链，解锁后逐个完成，保证每个 IRP 只由取消、消费或清理中的一个路径完成。
微软明确[禁止持自旋锁完成 IRP](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocompleterequest)。

### P0-02：映像与网络进程路径存在无界复制

位置：`sysmondrv/imagemod.c:140`；`netdrv/callouts.c:190`、`:410`、`:832`。
映像通知把完整 `FullImageName->Length` 复制到栈上的 `imagename[520]`，没有限制目标容量。
网络回调也按 WFP `processPath->size` 复制到固定数组；部分位置没有先检查元数据是否存在及指针是否有效。
超出数组容量的路径可破坏栈或非分页池，缺失元数据可能触发空指针访问。
应统一按字节容量限制 UTF-16 复制，预留终止符，并记录实际复制长度；采集显示可以截断，安全规则匹配不能因截断误判为完整路径。

### P0-03：ARK IOCTL 没有将输出容量传递到枚举函数

位置：`sysmondrv/devctrl.c:420`、`:465`、`:573`、`:575`；`sysprocessinfo.c:264`。
多个入口只检查长度是否非零，部分入口把指针和长度错误地用 `&&` 组合。
`devctrl_DrDevEnum()` 无条件清零 `2048 * sizeof(PROCESS_MOD)`；进程句柄枚举也无条件清零 2048 个元素，下层函数没有收到调用方容量。
当实际 `SystemBuffer` 分配不足时，小请求即可导致内核池越界；管理员 ACL 无法代替边界检查。
应分别检查输入头部、输出容量，向所有枚举函数传递元素上限，在每次写入前检查，并只返回实际写入字节数。
同一模块 `sysprocessinfo.c:255` 扩容后直接 `memset`，分配失败时还会空指针访问，须一起闭环。

### P0-04：网络 METHOD_NEITHER 直接写用户指针

位置：`netdrv/devctrl.h:9`；`netdrv/devctrl.c:253`、`:297`。
打开共享内存的 IOCTL 使用 `METHOD_NEITHER`，输出缓冲区直接取 `irp->UserBuffer` 并写入，没有按 `RequestorMode` 检查用户地址范围及捕获访问异常。
即使长度正确，调用方仍可提供无效地址或并发撤销映射，内核写访问没有受到保护。
应保留现有协议时补齐用户指针捕获、范围检查和异常处理；若调整 IOCTL 传输方式，必须同步修改 SDK，避免 ABI 不一致。
微软要求 [METHOD_NEITHER 用户缓冲区检查及后续访问均受到异常处理保护](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforread)。

### P0-05：共享内存回注缺少外层和嵌套长度边界

位置：`netdrv/devctrl.c:1011`、`:529`、`:556`、`:565`；两个驱动的 `devctrl_write()`。
外层没有完整检查最小帧头、共享内存实际容量、长度加法溢出和 64 位长度转 32 位截断；写入口在检查空 MDL 前就调用 MDL 映射函数。
UDP 已检查选项和远端地址的固定最小长度，但控制数据长度未与剩余帧长度比较，后续 `bufferSize - uoffset` 仍可能无符号下溢，造成越界读取或异常的大分配。
输出共享内存同时可被用户态修改，仅检查一次再使用原指针还存在检查与使用之间的竞争。
应先校验提交长度并捕获一份有界内核快照，再基于快照逐层验证和解析；每一步检查 `所需长度 <= 剩余长度`，避免先做可能溢出的加法。
SysMonDrv 写业务虽然为空，也应先拒绝无效请求，不能保留空共享内存解引用入口。

### P0-06：UDP 普通断开绕过引用计数释放上下文

位置：`netdrv/udpctx.c:267`、`:278`；`netdrv/devctrl.c:631`、`:433`、`:1058`。
异步回注增加 `UDPCTX` 引用，完成回调仍会访问其锁、计数器并调用 `udp_freeCtx()`。
但普通连接关闭直接调用 `udp_clean()`，该函数对非零引用的上下文直接归还 lookaside，未等待在途回注，也没有按最后一个引用释放。
断开与注入完成并发时存在释放后使用，后续还可能对已经复用的对象再次减引用或摘链。
应先停止该连接的新请求和回调访问，移除表持有的引用，再由最后一个使用者释放。
需区分普通关闭和完整卸载：`devctrl_free()` 中已有 `FwpsInjectionHandleDestroy`，该 API [会等待挂起注入完成](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fwpsk/nf-fwpsk-fwpsinjectionhandledestroy0)；普通关闭路径没有这一步，不能用卸载路径替它证明安全。

### P0-07：共享内存缺少连接归属与在途访问保护

位置：`sysmondrv/devctrl.c:43`、`:944`、`:1852`；`netdrv/devctrl.c:1047`。
两个驱动都使用全局共享内存，没有把映射所有者进程和连接状态绑定到文件对象。
关闭时停开关或休眠一段时间后直接清理队列、解除映射，但已经离开队列锁的读取线程仍可能在填充该缓冲区，已进入的回调也没有统一退出保护。
派发表没有专门处理 `IRP_MJ_CLEANUP`，挂起请求的连接归属和异常退出清理也不完整。
正常 SDK 使用不共享的设备打开方式，减少了常规多开，但驱动自身仍未建立可验证的单连接所有权与关闭状态机。
应保存并引用所有者进程、管理每个连接的挂起 IRP，关闭入口拒绝新使用并等待已有使用者归零，再解除映射和释放页。
用户映射必须在[原映射进程上下文解除](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmaplockedpages)。当前直接在关闭上下文或新系统线程中解除映射，无法保证这一条件。
此外 `sysmondrv/devctrl.c:623` 和网络驱动同类函数在高 IRQL 分支调用 `PsCreateSystemThread`；该 API [要求 PASSIVE_LEVEL](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread)。这是错误的兜底分支，并非已经证明常规关闭就在高 IRQL 执行。

### P0-08：网络卸载和初始化失败回滚顺序不闭环

位置：`netdrv/callouts.c:2058`、`:2066`；`netdrv/devctrl.c:1361`；`netdrv/driver.c:168`、`:236`。
`callout_free()` 先删除回调使用的 lookaside，再注销 WFP 回调，且不检查注销结果；已进入的回调可能继续使用这些池。
初始化失败时该函数可能在 `callout_init()` 内和外层 `driver_free()` 各执行一次，资源没有阶段标记保证仅释放一次。
`devctrl_free()` 则先删除事件 lookaside，之后才等待消费线程退出。
`devctrl_init()` 在工作线程启动后因 NDIS 分配失败退出时，直接调用 `devctrl_free()` 的分支没有设置 shutdown；等待线程可能无法结束。
应按实际初始化阶段逆序回滚，使清理可重复调用；停止新生产、处理在途回调和请求、退出工作线程后，才能销毁仍被引用的池和设备。

## P1：资源泄漏、业务正确性与性能

| 编号 | 位置 | 已发现的问题与最小修复方向 |
| --- | --- | --- |
| P1-01 | `sysprocessinfo.c:245`、`:289`、`:362`、`:385` | 查询缓冲区未覆盖所有退出路径释放；复制句柄失败后的 `continue` 漏关进程句柄；取不到 PEB 时漏掉进程对象解引用。应统一退出清理，并明确每个成功获取资源的释放责任。 |
| P1-02 | `thread.c:207`、`:248`；`devctrl.c:1896` | 命中远程线程规则后只提交 `NF_INJECT_INFO` 类型，没有注入事件载荷，也没有对应发送分支，却跳过普通线程事件。这会漏报；线程阻断实现也仍被注释。不能描述为完整的注入检测上报和阻断能力。 |
| P1-03 | `devctrl.c:1169`、`:1180`、`:1187`、`:1194` | 更新规则前先关闭对应防护，进程模式还置零；新规则失败时保留旧内存并不等于旧防护继续生效。应先验证并准备新规则，成功后一起发布规则和有效状态，失败保持原状态。 |
| P1-04 | 两个驱动的类型链表及 `devctrl_pushinfo()` | 缺少队列容量、内存预算和丢弃统计；事件载荷入队后通知节点分配失败，没有配套回滚或可靠重试。慢读可能耗尽非分页池，LIFO 还可能延迟旧事件。应对采集和阻断分别定义有界拥塞策略。 |
| P1-05 | `register.c:242`、`:252`；`kflt.c:88` | 注册表回调持全局资源锁等待用户态，当前相对超时为 3 秒。延迟会串行放大；决策线程再访问受保护注册表还可能形成等待依赖。应缩小锁范围，梳理重入、断开及超时的故障放行语义。 |
| P1-06 | `minifilter.c:712`、`:739`、`:743`、`:755` | 未先区分 MajorFunction 就读 SetInformation 联合体；重命名匹配未正确使用目标路径；字节长度与 `MAX_PATH` 字符数混用；当前进程不总是实际请求进程。可能漏拦或归因错误，需覆盖重命名、长路径及代理 I/O。 |
| P1-07 | `netdrv/tcpctx.c:359`；`udpctx.c:223`；`devctrl.c:1150`、`:1189` | 返回 NTSTATUS 的初始化函数用 `FALSE` 表示失败，实际上零会被当作成功；首个线程创建错误又可能被后续状态覆盖。应逐项检查并返回失败状态，部分成功时按阶段回滚。 |
| P1-08 | `sysmondrv/syswmi.c:29`、`:77`、`:95` | WMI 回调只读取字段，没有形成采集事件；初始化忽略注册失败并返回成功。须明确为未完成能力，不能由函数名称推断已实现完整 WMI 上报。 |
| P1-09 | `sysmondrv/rProcess.c`、`rDirectory.c` 等规则匹配函数 | 持自旋锁遍历字符串规则，规则较大和高频命中时会延长 DISPATCH_LEVEL 临界区。应限制规则数量和长度，减少持锁工作，之后再考虑适合读多写少的索引。 |

## 旧系统与未启用代码

`sysmondrv/driver.c:209` 仅在 Win7 或更早的版本条件下调用 `File_Init()`。
该路径在 `sysfile.c:98`、`:119` 修改内核内部结构，且文件名处理仍有无界复制和 DOS 路径缓冲区释放问题。
若保留旧系统支持，它也必须进入修复范围；不能误认为现代 Windows 默认走该路径。

ARK 中的 DPC、SSDT、通知等枚举有固定偏移和原始链表遍历，部分没有容量或生命周期保护。
`MmIsAddressValid` 不能保证后续访问期间对象仍然存活，也不能证明输出容量充足。
例如 `sysdpctimer.c` 的处理器亲和性、KPRCB 固定偏移和 DPC 链表访问仍需按实际支持的系统版本专项审计。

`minifilter.c` 的目录隐藏回调目前未注册；其中原始目录缓冲区遍历和完成阶段 IRQL 问题属于重新启用前的检查项。
它们与当前启用的创建、设置文件信息回调缺陷应分别记录。
空文件、被注释的回注和阻断代码不能算作已经实现的业务能力。

## 资源所有权闭环

| 资源 | 必须成立的生命周期 | 当前主要缺口 |
| --- | --- | --- |
| 回调参数、UNICODE_STRING、WFP 元数据 | 回调期间按容量复制必需数据；回调结束后不再借用临时指针 | 映像和 WFP 路径容量校验不足。 |
| 非分页事件节点及数据块 | 初始化后入队；消费、丢弃或清理中的唯一所有者释放 | 无容量预算；通知与载荷分开分配；关闭缺少在途生产保护。 |
| 挂起读 IRP | 排队、取消、完成之间原子移交所有权，恰好完成一次 | NetDrv 持锁完成、漏解锁；缺少按连接 Cleanup 的完整闭环。 |
| MDL 页与映射 | 保存所有者进程；所有读写停止后解除映射，释放页和 MDL | 全局连接状态；关闭与工作线程竞争；解除用户映射上下文无保证。 |
| UDPCTX、注入上下文、MDL、NBL | 表、查找者、异步注入分别持有引用；最后一个引用释放，完成回调仅释放自己拥有的资源 | 普通关闭强制归还仍有引用的 UDPCTX。 |
| 进程对象及进程句柄 | 成功引用匹配解引用；成功打开匹配关闭，包括失败和提前返回 | ARK 查询存在泄漏和分配失败处理缺口。 |
| 规则内存和防护状态 | 新规则准备成功后整体发布；读取期间稳定；失败保持旧有效策略 | 内存替换已改进，入口提前关防护仍未闭环。 |
| 系统线程、回调与 lookaside | 失败按阶段回滚；卸载拒绝新使用并等待在途使用结束，最后销毁池 | NetDrv 回滚、池删除和线程退出顺序不完整。 |

已有部分事件结构清零、引用释放及加锁规则替换属于有效改进。
但清零不能代替容量检查，引用计数不能被强制清理绕过，固定休眠也不能代替等待在途访问结束。

## 修复与验证顺序

1. 先修持锁完成 IRP、无界复制、IOCTL 容量和回注解析边界。
2. 建立连接关闭与卸载的状态机：停止新使用，取消或移交挂起请求，等待在途回调、读取和注入完成，再释放上下文、映射、缓存池和设备。
3. 补齐初始化失败回滚、对象与句柄释放、规则更新失败保持原有效策略。
4. 再处理漏报、MiniFilter 路径语义、队列预算和慢读策略；保持现有事件编号和上报协议。

真实内核验证应在可恢复的测试机完成，按问题选择 Driver Verifier 的 Special Pool、Pool Tracking、IRQL、I/O、Deadlock 和低资源检查。
至少覆盖正常采集、长路径、小输出缓冲区、畸形嵌套长度、取消读、Agent 异常退出、UDP 在途断开、反复打开关闭、规则更新失败及带流量卸载。
同时核对正常事件上报、故障放行、允许与阻断结果，避免只验证没有蓝屏而遗漏业务回归。
之前的用户态规则和管道单元测试以及 Release 构建不能代替这些内核生命周期验证。
