# NetDrv 最小安全修复记录

日期：2026-11-29。按 UTF-8 阅读 `Documentation/Driver_Design_Review.md` 后，以任务开始时的工作区为基线。没有加载、安装驱动，没有提交 Git。

## 本轮修改

仅修改已有 `devctrl.c`、`callouts.c`，新增本记录及 `tests/` 专用用户态回归。构建、基线和测试产物均放在 `Release/SafetyRegression/`，未修改工程配置或 SDK ABI。

### P0：清理挂起读请求

`devctrl.c:1312` 的 `devctrl_clean()` 原先取得取消例程所有权后，持 `g_sIolock` 完成第一个 IRP 并直接返回，既漏解锁又遗漏剩余请求。

修复后在锁内遍历，预存下一个链表节点；只有 `IoSetCancelRoutine(irp, NULL)` 返回非空的请求才摘入局部完成队列。释放队列锁后逐一完成，不分配额外池内存。保留原来的 `STATUS_INSUFFICIENT_RESOURCES` 和零返回长度，避免附带改变关闭协议。

取消例程已取得所有权的请求仍留在原队列，由 `devctrl_cancelRead()` 在同一队列锁下摘除并完成。消费线程也使用同一锁和取消例程交换操作取得所有权，已取走的请求不会再被清理完成。此修复不负责等待已经进入的消费线程，也没有建立连接关闭屏障；不能据此认为共享内存关闭竞争已经解决。

### P0：固定 UTF-16 进程路径

`callouts.c:80` 新增文件内辅助函数，三个调用点为 `callouts.c:221`、`:441`、`:862`，分别覆盖 TCP/UDP flow-established 和 TCP connect-redirect。

- 检查元数据指针、`FWPS_METADATA_FIELD_PROCESS_PATH`、blob 和 data；不可用时返回空路径、零长度。
- 按目标字节容量限制复制，预留一个 `WCHAR`，向下对齐到完整 UTF-16 码元，显式补终止符。
- `processPathSize` 保存实际复制字节数，不再保存可能超出目标数组的源长度。源数据本身包含的终止符仍计入复制字节数，额外写入的终止符不计入。
- 520 个 WCHAR 的数组最多复制 1038 字节；超长路径只保留前缀，未修改结构布局、事件编号或过滤动作。

当前 netdrv 中未发现以这些 `processPath` 字段直接进行完整路径规则匹配；已查看的 SDK 消费用于事件显示。现有 ABI 没有截断标记，长度达到容量减一个 WCHAR 的记录应视为可能截断，不能据此证明完整路径相等。外部规则消费者的语义不在本轮验证范围。四处独立的 `ALE_APP_ID -> processName` 尾部复制保留原状，本轮没有将其作为同一问题重写。

## P1：确认存在，暂不修改

`tcpctx.c:362`、`:368` 和 `udpctx.c:225`、`:229` 确实从 NTSTATUS 初始化函数返回 `FALSE`，值为零，会通过 `NT_SUCCESS`。第二次 hash 分配失败时还已持有第一张表和 lookaside 资源。

不能只将这四处替换为失败 NTSTATUS：`driver.c:194`、`:200` 发现失败后进入无阶段判断的 `driver_free()`。TCP 初始化失败时 UDP 尚未初始化，仍会执行 `udp_free()`，访问未初始化链表并删除 lookaside；TCP/UDP 失败时 WFP 初始化尚未执行，`callouts.c:2093` 的 `callout_free()` 仍无条件删除两张 lookaside。TCP 的 `g_initialized` 目前没有在 `tcp_free()` 中用于防护，UDP 也没有相应阶段标记。

因此仅更换返回值会把错误成功转成不安全回滚。闭环需要一并明确各模块部分初始化的资源所有权、未进入模块的跳过条件和 WFP 清理幂等性。按本轮“仅小改可安全闭环”和“不扩大卸载状态机改动”的要求，保留代码并报告；P1-07 尚未修复。

## 只审计的生命周期风险

| 范围 | 当前代码证据 | 后续需要闭环的事项 |
| --- | --- | --- |
| 共享内存所有权与关闭 | `devctrl.c:36` 使用全局输入/输出映射；`:1047` 关闭后直接清队列、解除映射；`:1790` 起消费可在队列锁外访问映射 | 按文件对象绑定连接和所有者进程，拒绝关闭后的新使用，等待已进入的读写归零，在正确进程上下文解除用户映射。清空挂起 IRP 不等于等待已出队的消费完成。 |
| 高 IRQL 释放兜底 | `devctrl.c:112` 高 IRQL 分支调用 `PsCreateSystemThread` | 线程创建需要合适的低 IRQL 调用环境；不能把该分支当作任意 IRQL 下安全释放的保证。 |
| UDP 普通断开与异步回注 | `udpctx.c:237` / `:278` 的 `udp_clean()` 将非零引用上下文直接归还 lookaside；`devctrl.c:403` 的注入完成回调仍访问上下文锁、计数并释放引用；`:1047` 关闭调用 `udp_clean()` | 阻止新注入、摘除表持有的引用、由最后使用者释放；普通断开不执行卸载中的 injection-handle 销毁等待，不能混同两条路径。 |
| WFP 注销与卸载 | `callouts.c:2093` 先销毁 lookaside，随后注销回调且不处理注销结果；初始化内部失败和外层均可能调用清理 | 先停止并等待使用者，再释放缓存池；建立初始化阶段及可重复清理规则。 |
| 工作线程与事件池 | `devctrl.c:1357` 清理先删除查询 lookaside，之后等待工作线程；`:1150` 的首次线程创建结果可能被 `:1189` 覆盖；`driver.c:168` 初始化失败分支没有先设置 shutdown 就清理 | 逐项保留失败状态、停止并等待线程后删除资源，覆盖部分启动失败，避免等待不退出的线程。 |

设计审查中的 METHOD_NEITHER 用户指针、共享内存回注嵌套长度/快照等其他条目本轮未修改，也不标记为已解决。

## 验证结果

### 专用回归

`tests/run_safety_regressions.py` 从当前源码提取实际的 `devctrl_clean()`、取消例程、读取服务函数和路径复制函数，用 VS2019 x64 用户态桩编译执行；同时检查三个回调都使用统一路径复制函数。不是另外复制一份修复算法进行自测。

在 VS2019 x64 Native Tools 命令行、仓库根目录运行：

```bat
py -3.10 MonitorEvent\netdrv\tests\run_safety_regressions.py
```

结果：`/W4 /WX` 编译通过，全部回归通过。

- 486 组确定性取消时序组合：正常清理、取消已完成、取消抢先取得所有权；取消在解锁时完成或清理返回后完成。断言不持锁完成、恰好完成一次、队列无损坏、锁平衡、事件节点无遗漏；还覆盖空队列、重复清理及消费先取走请求的成功/映射失败情况。
- 路径覆盖缺失元数据/标志/blob/data、空路径、普通带终止符路径、奇数字节长度、容量边界、4096 字节及 UINT32_MAX 声明长度；校验目标哨兵、复制上限、实际字节数和终止符。
- 用任务开始时的两个文件作为 `--source-dir`，旧清理代码触发 `FAIL: IRP completion while holding g_sIolock`；从旧 TCP flow-established 复制语句提取的路径测试触发 `FAIL: path destination overflow`。两项均返回 1，修复版本返回 0。

这些是用户态边界及所有权交接模拟，不是实际内核并发、IRQL 或 Driver Verifier 运行结果。本机未加载驱动。

### Release x64 构建

VS2019 Community MSBuild 16 / WDK `10.0.19041.0`，独立构建 `wfpdriver.vcxproj`：**退出码 0，0 错误，102 警告**。警告包括匿名结构、已有类型不匹配、未用变量、不可达代码和 INF 1205；没有为消除这些警告扩大修改。

可复现的 PowerShell 命令（仓库根目录）：

```powershell
& 'D:\Microsoft Visual Studio\2019\Community\MSBuild\Current\Bin\MSBuild.exe' `
  MonitorEvent\netdrv\wfpdriver.vcxproj /t:Build `
  /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.19041.0 `
  /p:OutDir=E:\Hades\Hades-Windows\MonitorEvent\netdrv\Release\SafetyRegression\driver\ `
  /p:IntDir=E:\Hades\Hades-Windows\MonitorEvent\netdrv\Release\SafetyRegression\obj\ `
  /p:SignMode=Off /p:RunInf2Cat=false /m:1 /nologo /verbosity:minimal /fl `
  '/flp:logfile=E:\Hades\Hades-Windows\MonitorEvent\netdrv\Release\SafetyRegression\build.log;verbosity=normal'
```

日志：`Release/SafetyRegression/build.log`。产物：`Release/SafetyRegression/driver/hadesndr.sys`，SHA256 `21DD5DFA9C3A4B76B7AF1E2650101421FDB19018F35D8EAB9E7CA760279B7A0C`。设置了 `SignMode=Off`；此工具链仍执行了 Inf2Cat 并生成目录文件，未进行签名或部署。

### 工作区和编码

- 开始时保存两份源码原始字节、既有 netdrv diff 和工作区文件哈希，位于 `Release/SafetyRegression/baseline/`。
- 两个修改文件均恢复为 CP936/GBK、CRLF；未修改行复用基线原始字节，所有含非 ASCII 字节的行逐行一致；没有增加行内注释。
- 既有 `callouts.c` 的 action-rights 修复完整保留；`driver.c` 与开始时哈希一致，其已有安全设备创建等修改未覆盖。HadSvc、sysmondrv 基线文件哈希一致。
- 发现 sysmonuserlib、相关库产物及既有 UnitTest 文件在本轮期间有并行变化，本任务没有编辑、构建或回滚这些范围。未把其他任务的变化纳入本轮补丁。
- `git diff --check -- MonitorEvent/netdrv` 通过。没有 commit。
