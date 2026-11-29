# Windows 驱动链路审计

本记录针对当前 `main` 源码，区分已经修复的实现问题与仍需验证的框架风险。
编译成功只能确认构建成立，不能据此认定驱动卸载、压力场景和主动防御全部正确。

2026-10-12 的详细复核见 [驱动设计与源码审计](Driver_Design_Review.md)。
2026-11-29 已修复网络清理漏解锁、映像及三处 WFP 路径复制越界，并验证用户态实际采集和上报。
结果及剩余 IOCTL、共享内存、UDP 生命周期风险见 [本机链路验证](Local_Chain_Verification.md)。

## 框架与业务边界

- `MonitorEvent/sysmondrv` 通过进程、线程、映像、注册表等回调采集事件，
  MiniFilter 处理文件操作和目录规则。
- 驱动事件通过非分页缓存、事件队列和共享内存进入 `sysmondrvlib`，再由
  `HadSvc` 转成现有 Protobuf `Record`。插件模式使用带长度前缀的标准管道。
- 进程和目录规则在内核匹配；注册表规则还经过 Filter Manager 通信端口，
  由用户态回复放行或阻断。采集开关与阻断开关是不同的状态。
- `MonitorEvent/netdrv` 使用 WFP 做网络采集、重定向及 UDP 注入，拥有独立的
  控制设备、流上下文、共享内存和工作线程。
- 内核有多个事件生产者，用户态也有多个消费线程。当前链路不能视为严格的
  单消费、全局 FIFO 框架，不能依靠收到数据的先后顺序还原所有因果关系。

这些分层具备合理基础，但资源生命周期、访问权限和拥塞处理必须单独成立，
才能支撑稳定的 EDR 业务。

## 此前修改覆盖范围

- 保留 Filter Manager 默认管理员和 SYSTEM 权限，移除无条件放开的空 DACL；
  两个控制设备使用明确的 SYSTEM/管理员访问描述符。
- 系统驱动按初始化阶段回滚，真实返回失败状态；回调队列准备好后再发布设备，
  所有依赖准备好后启动过滤。
- SysMonDrv 先停止事件消费线程、注销回调，再释放对应缓存、规则和队列；关闭系统线程
  句柄。核心采集回调返回注册失败状态；NetDrv 生命周期和 WMI 初始化仍有缺口。
- 进程、注册表、线程和目录规则在新内存准备完成后加锁替换，分配失败保留旧
  规则。校验 UTF-16 长度并追加双终止符，目录模式直接校验字符 `1` 至 `4`。
  保留 `|` 分隔、黑白名单及原有大小写匹配约定。
  2026-11-29 同时移除更新入口提前关闭防护、清零模式的操作；更新失败保留旧状态，但多个 IOCTL 仍不是整体事务。
- 通信端口返回真实发送状态，只有完整、成功的回复才作为阻断依据；超时继续
  保持原有故障放行行为。采集关闭时仍保留已经得到的阻断结果。
- 用户态回复去除结构尾部填充，过期回复不终止整个接收循环；停止时等待线程
  和未完成 I/O，再释放消息缓冲区。
- 修正 WFP 写入动作权限时误改 `flags` 的错误，改为操作 `rights`。
- 修正进程退出事件未唤醒上报，以及远程线程目标进程名称的指针类型和引用释放。
- 插件管道按长度帧重组拆分与合并读取，限制单条输入为 1 MiB；检查写入结果并
  补齐短写，停止后拒绝继续入队。

## 尚需处理与验证

| 优先级 | 源码位置 | 风险与建议 |
| --- | --- | --- |
| P1 | `HadSvc/DataHandler.cpp` | 消费者退出通知和句柄释放顺序已修复；Task.token / 5100 ACK、规则重载失败的完整结果传播仍未闭环。 |
| P1 | `HadSvc/AnonymousPipe.cpp`、内核事件队列 | 队列缺少完整的容量、背压与丢失统计。Agent 读慢时仍可能累计内存；需要先明确业务允许的拥塞策略。 |
| P0 | 两个驱动的 `devctrl.c` | IOCTL 容量检查、共享内存归属及关闭时在途访问仍待处理；网络 IRP 清理已修复并通过用户态桩回归。设备 ACL 不能替代边界和生命周期检查。 |
| P0 | `MonitorEvent/netdrv/devctrl.c`、`callouts.c`、`udpctx.c` | 回注嵌套长度校验不足、UDP 普通关闭绕过引用计数及网络卸载顺序缺陷仍需修复后做内核验证。 |
| P1 | `MonitorEvent/sysmondrv/register.c` | 注册表回调持有资源锁同步等待用户态，单次等待为 3 秒。用户态缓慢时会放大其他注册表操作延迟；需要压力测试和延迟统计。 |
| P1 | `MonitorEvent/sysmonuserlib/uetw.cpp` | Win8+ 已改独立 SystemLogger，旧系统不抢占已有会话；六类事件和重复启停实测通过。DNS 状态传播、长期负载及旧系统兼容性仍需验证。 |
| P2 | `MonitorEvent/sysmondrv/sysfile.c`、内核枚举模块 | 旧系统路径修改内核内部结构，部分枚举依赖版本布局；不能把兼容所有 Windows 版本作为已验证能力。 |
| P1 | `MonitorEvent/sysmondrv/minifilter.c` | 启用的前置回调存在路径长度单位、重命名目标与请求进程归属问题。未注册的目录隐藏回调另列为重新启用前检查项。 |

## 验证范围

- `UnitTest/pipe_frame_tests.cpp`：拆分帧、合并帧、超过 64 KiB 的任务与非法长度。
- `UnitTest/driver_rule_tests.cpp`：在用户态模拟内存和锁，验证双终止符、非法长度、
  分配失败保留旧规则，以及并发规则替换。此测试不替代真实内核验证。
- 使用 VS2019/WDK 构建 `SysMonDrv`、`NetDrv` 和 `HadesSvc` 的 x64 Release。
  没有在当前主机安装或加载新驱动。
- 仍需在隔离测试机启用 Driver Verifier，覆盖安装、反复连接和卸载、规则热更新、
  高频进程/注册表/网络事件，以及 Agent 断开与慢读。还需走部署 Agent 和 server
  检查真实上报、任务确认与阻断结果。

在 VS2019 的 x64 Native Tools 命令提示符中，从仓库根目录运行独立回归：

```bat
cl /nologo /EHsc /std:c++14 /W4 /O2 UnitTest\pipe_frame_tests.cpp /Fe:"%TEMP%\hades-pipe-frame-tests.exe" /Fo:"%TEMP%\hades-pipe-frame-tests.obj"
"%TEMP%\hades-pipe-frame-tests.exe"
cl /nologo /EHsc /std:c++14 /W4 /O2 UnitTest\driver_rule_tests.cpp /Fe:"%TEMP%\hades-driver-rule-tests.exe" /Fo:"%TEMP%\hades-driver-rule-tests.obj"
"%TEMP%\hades-driver-rule-tests.exe"
```

API 边界参考微软的 [FilterReplyMessage 回复长度约定](https://learn.microsoft.com/en-us/windows/win32/api/fltuser/nf-fltuser-filterreplymessage)
和 [独立系统 ETW 会话配置](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-a-systemtraceprovider-session)。
