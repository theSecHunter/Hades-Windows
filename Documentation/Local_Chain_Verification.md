# Windows 本机链路验证

日期：2026-11-29。范围为 `main` 当前工作区，保留此前未提交的驱动与管道修复。
本轮使用 VS2019 / WDK 的 x64 Release 产物，未安装或加载 Hades 内核驱动，未提交或推送代码。

## 结论与验证边界

采集、服务封装、插件管道和服务端接收的分层是合理的，但不能据此认定整套主动防御已经稳定。
本轮实际启动 `HadesSvc64.exe`，通过继承的 stdin/stdout 管道下发任务并读取生产代码生成的 Protobuf。
测试进程命名为 `HadesAgent64.exe`，用于满足现有启动检查；它是测试宿主，并非完整的 Go Windows Agent 服务。

测试保存真实上报帧，再通过 Hades-Linux 的正式 `TransferHandler`、本机 gRPC 和临时 MongoDB 验证。
最终一次共核对 **30,300 条、13 类记录**，比较类型、时间戳及全部字段，并保留重复记录的计数。
这是实际采集和实际服务端的分段联调；没有把回放描述为完整 Agent 实时转发、server 下发规则或真实内核阻断验收。

| 链路 / 场景 | 实际结果 |
| --- | --- |
| 200 / 202 / 203 / 207 / 208 / 209 / 210 | 均返回可解码记录；校验 JSON 字段为字符串、类型一致、Unix 秒时间戳。进程匹配测试宿主 PID / 名称，目录匹配夹具文件数，文件匹配 `abc` 的已知 MD5，服务记录保留分类标记。 |
| 401 → ETW → 402 | 连续两轮启动、采集、停止通过；退出后无 Hades ETW 会话残留。 |
| ETW 300 / 301 / 302 | 分别匹配本次创建的 `cmd.exe` 的 PID，避免用其他进程的背景事件判定成功。 |
| ETW 303 | 匹配测试进程 PID 和本机 TCP 回环端口。 |
| ETW 304 | 匹配临时 HKCU 注册表键，测试后删除。 |
| ETW 305 | 匹配临时文件名称 / 路径，测试后删除。 |
| 管道异常 | 输入 EOF、超大帧长度、输出端关闭、宿主不读输出后关闭输入，服务均在测试期限内正常退出。 |
| server / MongoDB | 13 类真实采集帧全部入库，类型、时间与字段多重集合一致；临时数据库测试后删除。 |
| SysMonDrv / NetDrv | x64 Release 构建通过；规则、路径、线程通知及 IRP 取消/清理使用实际源码配合用户态桩测试。未验证真实 IRQL、内核并发、卸载及阻断。 |

## 本轮修复

- 移除七处会写入协议 stdout 的重复采集日志，保留 `OutputDebugString`。
  修复前，任务 200 的日志被当作帧头，真实管道测试直接失败。
- 将 `Record.timestamp` 从开机毫秒数改为 Unix 秒，与 server / Rust 插件约定一致；
  保留原有事件编号、Protobuf 结构和 `udata` 字段名称。
- 修复 208 服务分类标记被 `j.clear()` 删除，以及 210 的 WCHAR MD5 数组被输出成 JSON 数字数组。
  后者修复前被实际字段类型测试检出。服务状态本身原来就是字符串，不改变其含义。
- 映像时间字段使用采集结构中的 `TimeDateStamp`，去除常量 `123`。
- 先准备队列和消费者，再接收命令；串行执行任务，避免并发修改全局采集状态及规则状态。
  关闭时停止接受实际任务执行，等待当前任务结束，再停止生产者和消费者、释放管道及退出事件。
- 消费者退出标志使用原子变量；自动复位事件在退出分支继续唤醒其他等待者，等待线程结束后才关闭句柄。
  出队消息使用与 `new char[]` 匹配的释放方式，并在异常路径自动释放。
- 管道读写失败通知主程序退出；反复取消仍未结束的同步 I/O，覆盖一次取消发生在阻塞调用之前的竞态。
- ETW 改用独立 SystemLogger，限制缓冲区，分别管理内核与 DNS 消费句柄；
  启动失败回滚自有资源，停止后可以重启，补回已实现的注册表采集开关。
  旧系统遇到已有 Kernel Logger 时返回失败，不停止其他采集器的会话。
- 目录枚举在每次写入前检查既有数量上限，限定路径复制，跳过重解析点，限制递归深度为 64，保护共享游标。
  保留现有 ABI；长路径可能截断，32 位大小字段仍有表达上限。
- 驱动规则列表更新不再提前关闭防护、清零模式；分配或校验失败保留旧规则和开关。
  修复映像 / WFP 路径复制越界、线程规则命中后的普通事件漏报，以及 NetDrv 持锁完成 IRP、漏解锁和遗漏请求。

## 可重复运行

在 VS2019 x64 Native Tools 命令行，从仓库根目录运行。先通过原工程生成 x64 Release 的四个 SDK 库和 `HadesSvc`。
以下测试不会安装 Hades 驱动；实际 ETW 测试需要当前用户具有启动系统跟踪会话的权限。
若已经运行 HadesSvc，链路测试会拒绝启动，避免影响现有实例。

```bat
mkdir UnitTest\x64
cl /nologo /EHsc /std:c++14 /O2 /MT /DWIN32 /DNDEBUG /I HadesSdk\protobuf\include /I HadesSdk\nlohmannjson\single_include\nlohmann UnitTest\service_chain_tests.cpp HadSvc\transfer.pb.cc /Fe:UnitTest\x64\HadesAgent64.exe /Fo:UnitTest\x64\ /link HadesSdk\protobuf\lib\libprotobuf64.lib
UnitTest\x64\HadesAgent64.exe "%CD%\bin\x64\Release\HadesSvc64.exe" "%CD%\UnitTest\x64\cpp-chain-etw-records.bin" --etw
```

将最后一个参数分别换成 `--eof`、`--oversized`、`--broken-output`、`--slow-reader`，输出文件换成另一文件，可单独验证四种管道退出场景。
采集文件含真实本机进程、路径等数据，仅供本地验证；`UnitTest/x64/` 已列入忽略规则。

其他回归在同一开发者命令行运行：

```bat
cl /nologo /EHsc /std:c++14 /W4 /O2 UnitTest\pipe_frame_tests.cpp /Fe:UnitTest\x64\pipe_frame_tests.exe /Fo:UnitTest\x64\pipe_frame_tests.obj
UnitTest\x64\pipe_frame_tests.exe
python UnitTest\run_driver_regressions.py
python UnitTest\run_ufile_regressions.py
python MonitorEvent\netdrv\tests\run_safety_regressions.py
```

ETW 生命周期桩测试使用 VS2022 x64 工具链验证，直接包含生产 `uetw.cpp`，不链接生产 DLL、不创建真实会话：

```bat
cl /nologo /EHa /std:c++14 /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /I HadesSdk\include UnitTest\etw_lifecycle_tests.cpp /Fo:UnitTest\x64\etw_lifecycle_tests.obj /Fe:UnitTest\x64\etw_lifecycle_tests.exe /link advapi32.lib ole32.lib iphlpapi.lib
UnitTest\x64\etw_lifecycle_tests.exe
```

服务端回放使用 `UnitTest/cpp_server_chain_test.go`，通过 Go overlay 加入 Hades-Linux 的测试包，不修改该仓库源码。
要求相邻 Hades-Linux 的 `dev-win-plugins-rs` 已包含 Windows handler 入库修复，MongoDB 仅绑定本机回环地址。
在 PowerShell 设置实际 MongoDB 端口后运行：

```powershell
$windowsRepo = (Get-Location).Path
$serverRepo = [IO.Path]::GetFullPath((Join-Path $windowsRepo '..\Hades-Linux\server\webconsole'))
$overlayPath = Join-Path $windowsRepo 'UnitTest\x64\cpp-server-overlay.json'
$replace = @{}
$replace[(Join-Path $serverRepo 'grpc\transfer\handler\cpp_chain_windows_test.go')] = Join-Path $windowsRepo 'UnitTest\cpp_server_chain_test.go'
@{Replace = $replace} | ConvertTo-Json | Set-Content -Encoding Ascii $overlayPath
$env:HADES_CPP_CAPTURE = Join-Path $windowsRepo 'UnitTest\x64\cpp-chain-etw-records.bin'
$env:HADES_TEST_MONGO_URI = 'mongodb://127.0.0.1:27017'
Push-Location $serverRepo
go test "-overlay=$overlayPath" ./grpc/transfer/handler -run '^TestCPPServiceReportsGRPCMongo$' -count=1 -v
Pop-Location
```

测试只创建并删除独立的 `hades_cpp_test_*` 数据库，不使用已有业务集合。
本次临时 MongoDB 已停止；递归清理其磁盘目录被自动安全审核以 `blocked by policy` 拦截，因此保留该目录，未换用其他方式删除。

## 尚未闭环

| 优先级 | 已确认的边界 / 风险 |
| --- | --- |
| P0 | 两个驱动的共享内存连接归属、关闭与在途读取的竞争、部分 IOCTL / 回注长度校验仍需专项修复。 |
| P0 | NetDrv 普通断开时 UDP 引用释放、WFP 注销与缓存池销毁顺序仍不完整。清理 IRP 的修复不等于修复整个卸载状态机。 |
| P1 | C++ 服务仍未保留 Task.token 并发送 server 所需的 5100 ACK；401 等旧式 `Success` 记录不等价于 server 任务完成。规则下发至阻断结果的完整闭环未通过本轮验证。 |
| P1 | 规则内存更新安全并不代表多个 IOCTL 是原子事务；用户态重载失败的状态传播、注册表同步决策延迟还需联动验证。 |
| P1 | 生产队列缺少完整容量、背压和丢弃统计；本次短时实测不是长期高负载、慢 Agent 场景的容量证明。 |
| P1 | 任务串行可避免共享状态竞争，但耗时采集仍可能延迟控制指令和退出；尚未实现可取消任务。 |
| P1 | DNS 启动结果仍独立于主 ETW 状态；本轮 300～305 夹具没有覆盖 DNS 功能。 |
| 验证范围 | 未覆盖完整 Go Agent 服务、真实驱动加载 / 阻断 / 卸载、Driver Verifier、x86、Win7 和长期压测。 |

驱动详细边界见 [设计审计](Driver_Design_Review.md)；NetDrv 本轮修复及暂缓项见
[安全修复记录](../MonitorEvent/netdrv/Safety_Fix_Report.md)。
