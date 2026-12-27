# Windows VPN 平台边界

本文维护 MSIX 安装包中的官方 `Windows.Networking.Vpn` / `windows-rs` 路径。完整代理运行时位于每会话 Session Host；AppContainer Provider 只负责 Windows VPN 平台资源和失败关闭。普通桌面进程的 Wintun 适配见 [TUN 平台层](tun-platform.md#windows-wintun)，两条路径共用内核且不互相降级。

Windows 包构建显式启用 `ffi,windows-uwp`。`invoke` 提供共用业务 dispatcher，`ffi`
仅包装 C ABI/JNI；`windows-uwp` 单独启用 WinRT VPN 功能、Provider/Session Host 与包集成。
普通 CLI 使用 `cli,windows-wintun`，两种后端在 Windows 编译时互斥，UWP 不拉入
tun-rs 的 Wintun 后端，也不依赖外置 `wintun.dll`。Wintun 的 interruptible I/O
会间接使用 Windows Win32 bindings；这不启用 `Networking_Vpn` 等 WinRT 包功能。

## 安装包边界

- 最低目标系统：Windows 10 20H2 build 19042。
- 目标架构：ARM64 和 x64。
- 分发形式：具有 package identity 的 MSIX。
- 前台：调用 Windows 桥接接口的完全信任宿主。
- Provider：同 package family 的 AppContainer 应用。
- Session Host：同一主 Application 的完全信任 extension，每个 VPN 会话一个独立进程，可选拥有同包 session backend。
- Windows 依赖：`windows = 0.101.0`。
- Manifest：包含 `networkingVpnProvider` 和 `runFullTrust`，不配置产品级 loopback exemption。

未安装的普通桌面进程没有 package identity，Windows VPN 桥接会失败关闭。

### COM / WinRT 生命周期

`VoleWindowsVpnInvoke` 在调用线程上配对执行 `RoInitialize(MTA)` / `RoUninitialize`。
调用线程可以尚未显式初始化 COM，或已经是 MTA；STA/ASTA 调用失败，不改变调用方的 apartment。

桥接首次成功进入 MTA 时，通过 `CoIncrementMTAUsage` 保留一份进程寿命的 MTA 引用，
与 `windows-rs` 的静态 agile factory 缓存同寿命。即使调用线程退出、调用方释放自己的
MTA，或两次请求之间没有显式 MTA 线程，缓存也不会跨越 MTA 拆卸后被再次使用。
这是一份固定引用，不随请求增长；不在逐次返回或 DLL/process teardown 时释放，
也不在 loader lock 内执行 COM 清理。获取失败仍配对释放本次初始化，并返回失败。

宿主无需额外持有 MTA，可以从不同的短生命周期工作线程串行调用。返回后，原本未显式
初始化的线程可能属于进程的 implicit MTA；桥接不会遗留该线程的显式初始化计数。
命令仍不允许重叠，不增加工作队列，也不改变包身份、profile 或会话生命周期。

## `IVpnPlugIn` 回调

Provider 实现：

- `Connect`：选择物理网络、建立包通道、等待 Session Host 就绪，再调用 `StartWithMainTransport`；
- `Encapsulate`：复制 Windows 交付的 L3 包、归还系统缓冲区，并非阻塞地提交到有界入站队列；
- `Decapsulate`：排空已就绪的出站包，填充 `VpnPacketBuffer` 并 flush；
- `Disconnect`：停止包通道、等待有界确认、清理传输并调用 channel Stop；
- `GetKeepAlivePayload`：不承载业务数据。

所有回调都按可并发处理。Provider 只保留回调安全状态和一个会话所有者；panic 不能越过 COM 边界。

### 缓冲区所有权

- 回调内把 `IBuffer` 内容复制到 Vole 持有的内存；
- 不在回调之后保存裸 slice、`VpnPacketBuffer` 或系统列表；
- 每个系统缓冲区只归还一次；成功取得缓冲区后，任何后续本地错误都必须先归还缓冲区再传播；归还 API 自身失败时传播平台错误并失败关闭；
- Windows 交付的入站队列满时丢当前包并计数，回调不等待容量；容量用尽时先归还系统缓冲区，省去复制。

## 原始 IP 数据面

```text
Windows route
  -> VpnChannel callback
  -> Provider 有界入站队列
  -> 共享包队列
  -> Session Host WindowsTunIo
  -> vole-netstack
  -> DNS / 规则 / 出站图
  -> 共享包队列
  -> Provider 有界出站队列
  -> Decapsulate
```

每个共享队列槽包含 `u16` 包长和 1 至 1,500 字节的原始 IP 包。

- 两个方向各有 64 个槽，并各有一个写端和一个读端。写端等消费游标释放容量，读端等写入游标发布数据；
- 数据管道在启动时传递映射句柄值，运行时传递单字节的进度通知和 Provider 出站就绪通知；
- EOF、非法进度标记、异常游标和非法包长会停止当前会话；
- Session Host 继续按原始包规则验证入站内容。Provider 按顺序交付已通过校验的出站包，遇到无效包时停止会话；
- 写端等待首包后，最多合并另外 31 个已经就绪的包。不等待计时器或未来数据；
- 读端每次最多交付 32 个已发布且通过长度校验的包。包字节从共享槽复制到读端持有的缓冲，下游接受后才归还这些槽；
- Provider 入站容量为 1024，出站容量为 512；Session Host 每侧容量为 256，TUN 读写每批最多处理 32 个就绪包；
- 异步数据通道和 Session Host 的 TUN 写入在队列满时等待容量，停止可以取消等待；Windows 回调继续在队列外处理系统缓冲区，空闲出站队列收到数据后唤醒 `Decapsulate`；
- `Decapsulate` 批量取出已就绪的包，在每次回调内返还 WinRT 缓冲区。回调错误会停止会话。
- Session Host 为每轮 TCP 套接字发送扫描预留可用出站槽位，上限为原始队列容量，减少反压下固定扫描顺序对早建连接的偏向；入站 ACK 和会话维护继续处理。

`tun.mtu` 同时用于 Provider 的 `StartWithMainTransport`、Session Host netstack 和包校验，最大 frame 为 MTU 加 12。WinRT 接口 MTU 上限为 1400；配置必须显式填写受支持值，例如 `mtu: 1400`。内核通用默认 9000 在此路径会报错，不会被静默截断。TUN/XUDP 与 DNS UDP 响应负载保守限制为 MTU 减 48；MTU 1400 时为 1352 字节。共享槽的 1500 字节上限是结构边界。

`tun.file-descriptor` 必须省略或为 0。`startVpn` 在发布 Session Snapshot 前拒绝非零值；
Provider 和 Session Host 读取配置时执行相同的平台校验。通用配置校验仍允许 Unix fd。

控制消息使用独立管道，避免包背压阻塞启动和停止。

## 回包唤醒

`VpnChannel` 要求 Provider 关联受管理传输。Provider 把绑定物理地址的 `DatagramSocket` 交给 `AssociateTransport` 和 `StartWithMainTransport`。Session Host 用相同物理源地址和接口索引绑定配对 UDP socket，经既有控制握手交换端口。

- Provider 的空闲出站队列收到首批包后，在归还共享槽之前发布共享就绪状态。DATA 发送合并通知，让 Session Host 及时检查此状态并通过主 socket 唤醒 `Decapsulate`。
- Session Host 同时观察共享队列的写入、消费游标和 Provider 的出站就绪状态。回包在其中任一队列等待且 40 毫秒内没有推进时才补发唤醒。两处都读空时取消等待。
- `Decapsulate` 继续取出就绪原始包直到观察到空队列。已安排唤醒或正在排空时，新入队的包共用这次唤醒。

哑数据报只用于调度，不承载业务包。主 socket 不能绑定回环地址；Windows 必须从它识别物理接口，才能把 local/CIDR exclusion route 落到物理出口。

业务 IP 包在共享包队列和 Session Host 的出站 socket 之间流转。Provider 在 `Encapsulate` 接收业务包或 `Decapsulate` 成功注入业务包后，可通过 Windows 管理的主 socket 提交一个本机活动数据报。两个方向共享每会话 30 秒的速率限制，Session Host 消费活动标记。Provider 断开日志分别记录提交和接收的活动数据报数量。

## 路由与 DNS

默认对每个启用的地址族分配两条 `/1` inclusion route。

```text
IPv4: 0.0.0.0/1, 128.0.0.0/1
IPv6: ::/1, 8000::/1
```

顶层 `ipv6` 默认为 `true`。设为 `false` 时，Provider 只安装 IPv4 路由，只分配 IPv4 TUN 地址，并且只向 Windows 注册 IPv4 DNS；不会安装或分配任何 IPv6 项。传给 `StartWithMainTransport` 的 IPv6 client-address 参数必须是 null，而不是空集合；Windows 11 ARM64 对空集合返回 `0x8007000E`。

启用 `tun.auto-route: true` 后，Provider 将 `route-address` 和 `route-exclude-address` 交给共享的 CIDR 规划器。按族计算捕获范围，某族没有指定范围时仍捕获该族的默认范围。排除项优先于更具体的捕获项。自定义范围仍保留 VPN DNS 主机路由。与必需 DNS 或受保护局域网冲突的 YAML 排除项会使启动失败。总路由数上限为 4096。省略或关闭开关保留原有的 Windows VPN 分配。固定测试出口始终使用独立的测试策略。

Windows profile 固定覆盖所有应用，不使用 AppTriggers、traffic filters 或流量身份。每次会话还应用完整 policy：

- `allowLocalNetwork: true` 设置 `VpnRouteAssignment.SetExcludeLocalSubnets(true)`；
- `allowLocalNetwork: false` 清除该标志，并为物理适配器的每个去重 on-link prefix（包括 link-local）生成更具体的 inclusion routes，避免 `/1` inclusion route 因优先级较低而旁路 VPN；
- `excludedCidrs` 按地址族加入 exclusion routes，自定义捕获范围还会先减去这些排除项；生成本地 inclusion routes 前先减去全部显式排除范围，确保排除项不会被更具体的本地 inclusion 覆盖；
- `alwaysOn` 写入 profile capability；实际自动连接仍由 Windows 用户设置和 active profile 决定。

排除项最多 64 条，必须是规范 network/prefix；重复、host bits、`/0`、禁用 IPv6 时的 IPv6 项和包含 VPN DNS 的项都会在接触 WinRT 前失败关闭。

不能把 IPv4 两条 `/1` 合并为 `/0`。Windows 包环境中的验证表明，VPN `/0` 会使按产品要求绑定物理源地址和接口索引的外层 socket 返回 `WSAENETUNREACH`，而两条 `/1` 可以保持物理出口。

前台宿主在 `startVpn` payload 中提供当前会话的 TUN IPv4/IPv6、DNS IPv4/IPv6 和 policy。四个地址与三个 policy 字段始终严格必填并经过验证；即使顶层 `ipv6: false`，两个 IPv6 地址仍保留在桥接契约中，但 Provider 不使用。桥接把地址、顶层 IPv6 开关、policy 与 Session token 写入 profile custom configuration，Provider 再按开关传给 `StartWithMainTransport`。这些字段不写入用户 RAW YAML。

Provider 为后缀 `.` 安装外部 DNS 地址：

- `dns.enable: true`：目标端口 53 由 Vole 运行时 DNS 处理；
- `dns.enable: false`：TCP/UDP 53 保留原 DNS 目标，作为普通业务流量执行规则。

Windows DNS assignment 本身不提供解析器或 NAT。

## 物理出口防递归

Provider 在安装路由前确定系统主传输及路由约束。它记录以下信息。

- 适配器 GUID；
- 网络 profile 和 network identity；
- 每个可用地址族从非 link-local 地址中选定的一个源 IP 和对应非零接口索引；
- 独立于源地址选择保留的、物理适配器上全部去重的 on-link prefixes，包括 link-local。

`tun.auto-route: false` 不取消 Windows VPN 所需的路由和 DNS 分配。业务出口由 Session Host 管理。启动日志同时记录两个开关的配置值、实际路由和 DNS 管理者，以及业务出口的生效模式。

| `tun.auto-detect-interface` | 业务出口 |
| --- | --- |
| `false`，或省略且 `tun.auto-route` 未开启 | 固定使用会话启动时选定的各族源地址和接口索引。 |
| `true`，或省略且 `tun.auto-route: true` | 先监听 IP Helper 变化，再从分族快照选择实际物理首跳。主传输双向唤醒验证通过后，其他符合路由策略的适配器也可获得批准。宿主可通过 `runtimeOverrides.tun.autoDetectInterface` 显式锁定。 |

Session Host 的每个非回环出站 socket 都必须同时绑定源地址和出口接口。

```text
源地址 bind + IP_UNICAST_IF / IPV6_UNICAST_IF
```

只绑定其中一项不满足契约。只有配置中显式使用 `127.0.0.0/8` 范围内的 IPv4 字面量或 `::1` 的本地出站可以跳过；物理代理服务器的域名在准备阶段解析到任何回环地址都会失败关闭。局域网和私有地址不属于例外。缺少地址族、源地址绑定或接口设置失败时，当前连接失败关闭。

符合 [VLESS XHTTP/H3 条件](xhttp.md#http-transport-复用) 的发送前缀沿用首包已经绑定的 UDP socket 和原会话所有权。该操作只处理当前队列中已就绪的包。

测试包显式配置 `policy.testIpv4Egress` 后保持固定绑定，不参加动态选卡。启用 `interop-test` 的 UWP 构建可通过 `policy.testIpv4Egress` 为 TCP 和 UDP 验证指定 `adapterId` 和最多三个私网 IPv4 `destinations`。Provider 在安装路由前校验备用网卡和可用的同链路源地址，为这些目标添加精确 IPv4 inclusion，并把固定的源地址与接口索引交给 Session Host。DNS 和 QUIC 的物理 UDP socket 沿用该绑定，DIRECT 按实际出口分开复用 UDP socket。该策略要求 `allowLocalNetwork: false`，目标须避开显式排除和 VPN DNS 地址。发布构建拒绝此字段。

在该对象中设置 `captureOnlyDestinations: true` 时，测试 VPN 只安装这些目的地址及显式 `dnsIpv4Address` 的 IPv4 /32 路由。测试进程用该 DNS 地址显式发起查询，Provider 的域名分配为空。此模式要求 `ipv6: false`、`alwaysOn: false`、空 `excludedCidrs` 和位于 `198.18.0.0/15` 的 `dnsIpv4Address`。默认继续安装普通 VPN 路由和 DNS 分配。

范围限定模式可显式设置 `tunCaptureAliases: ["198.19.254.4", "198.19.254.5"]`。Provider 保留已校验的目的地址和原测试 DNS 地址的 IPv4 /32 路由，再追加这两个固定别名的 /32 路由。每个捕获地址只出现一次，地址冲突时拒绝启动。两个别名也须与物理源 IPv4 和 VPN 本地 IPv4 不同。Session Host 收到原物理绑定，备用物理出口仍只允许 `destinations` 指定的地址。

同时启用 `interop-test` 和 `interop-test-hy2-hop` 的 Windows 测试包可在 `startVpn` 中传入 `hy2HopWitness`，字段为 `runID`、`windowID`、`acceptanceWindowID`、`profileID` 和 `processingMode`。会话必须使用限定 IPv4 捕获，省略 `tunCaptureAliases`，并配置单一使用私网 IPv4 目的地址且带 2–64 个跳端口的 HY2 节点（目的地址须包含在已校验的 `destinations` 内）。Session Host 使用 QPC 记录有界的连接代次、认证、端口路径和 UDP 注册事件。正常 Stop 后将带范围、目标对端、候选端口、事件数和 SHA-256 的完整收据追加到现有 Session Host 日志。仅当日志的已打开文件身份、所有者和容量校验通过时才追加。发生器 ACK、对端计数及实际通过资格由外部测试工具核对。

全局和节点的 `interface-name`、普通 DNS 的 `#接口` 必须落在允许的物理出口上。友好名、系统接口名和 GUID 由 Windows SDK 转成接口身份。节点覆盖全局指定，无法满足约束时该次拨号失败。非零 `routing-mark` 在 Windows 上不可用。
桌面 Wintun 使用独立的[自动路由与选卡契约](tun-platform.md)，不经过 Provider。

`AssociateTransport` 只用于 Provider 的受管理唤醒传输，不用于普通代理流。Session Host 不持有 `VpnChannel`，不能给逐流 socket 获取同类豁免。

显式 `system` DNS 由 Session Host 按需读取物理适配器 GUID 的 DNS 数据。固定模式使用初始绑定，动态模式从已批准的出口中选择。来源元数据缓存 20 秒，实际拨号仍需校验源 IP 和接口索引。`GetInterfaceDnsSettings` v3 不可用或存在无法满足的加密要求时来源不可用。原生 IPv6 DNS 的加密策略无法通过该只读查询确认，也保持不可用。无法确认 DHCP option 6 来源时 `dhcp://<接口>` 不可用。系统 DNS 发现不配置或恢复系统网络，App 仍负责原有网络设置和生命周期。

## 网络变化

Provider 订阅 `NetworkStatusChanged`。普通变化稳定 2 秒后复验主传输的适配器 GUID、源地址、接口索引及网络身份。默认还核对两族初始地址和全部直连前缀。动态模式仅在 `allowLocalNetwork: true` 且无显式 CIDR 排除时，允许另一地址族重新选址而不停止有效的主传输。主传输失效或无法确认时，Provider 停止会话。

自动选卡且未启用 Always On 时，如果主适配器明确掉线或消失，并且有其他可用的物理默认出口，Provider 在至少 250 毫秒后复验。两次确认主卡离线且备用路由一致，才提前停止旧通道。相同状态的通知不会延长这段确认时间。备用出口变化、网卡状态不明或枚举失败时，短确认作废。该检查只影响停止时机，恢复前仍需独立核实当前 WinRT 网络与默认出口。

固定模式保留 VLESS REALITY/H2 stream-one 的 IPv4 路由监听。动态模式由 Session Host 的 [Windows 网络监听器](../src/windows_network/monitor.rs) 更新业务快照，按本机地址、最长直连前缀及默认路由选择出口。接口约束、路由及源 IP 仍须通过实际拨号校验。新流停止复用旧路径，原绑定仍有效的活动流可以排空。原绑定消失时撤销对应的连接和在途拨号。已有 TCP 连接不会迁移。

动态通道用随机 128 位 ID 和递增序号确认候选地址。Provider 校验系统主传输和本地端点，不接收业务目的地。Session Host 拒绝跨通道、乱序或未提议的批准。旧请求的确认若已被更新快照取代，就不再生效。启动必须取得包含当前主传输的有效批准。批准过期时在启动期限内重新提议。运行中失去批准会立即撤销出口并清空唤醒证据。网络或唤醒状态更新可提前触发重提，连续通知合并，保留 500 毫秒定时重试和 12 次上限。持续不可用时停止会话。

有其他候选网卡时，Session Host 通过主传输发送随机挑战。Provider 在 Decapsulate 中原样回送，Session Host 确认本代次的回包后再提议跨卡。仅调整优先级时，系统主传输可以保持在原网卡上。禁止局域网旁路时，Provider 核对所有可用物理接口的本地路由要求。需要改变现有分配时重新建立通道。

自动选卡且未启用 Always On 的普通会话可在网络恢复后重新激活。仅当 Provider 确认主传输或必需路由失效、发出有序停止、旧运行时和受管进程已清理、Provider 正常退出且原 profile 已断开时，旧 Session Host 才等待物理默认出口。重新核对包、配置和当前启动意图后，每代最多请求一次 [ConnectProfileAsync](https://learn.microsoft.com/en-us/uwp/api/windows.networking.vpn.vpnmanagementagent.connectprofileasync)。新通道单独握手、分配队列和建立连接。单独的唤醒错误、EOF、进程异常或身份不符均不授权恢复。Always On 由 Windows 管理。

旧 Session Host 等待 Provider 进程退出信号，最多每 100 毫秒复核停止意图。断开中的 Profile 可由 WinRT 通知提前复查，保留 100 毫秒定时复查。待网阶段监听 WinRT 和 IP Helper 变化，保留 500 毫秒定时复查。通知只触发检查，不能单独授权重连。

`stopVpn` 可取消待网和进行中的重连。系统设置已经显示断开时，无法再次从该界面获知用户的停止意图，宿主应提供取消入口。停机与重新激活之间可能出现系统旁路。

### 签名测试包的切网验证

仅在 `interop-test` 构建时设置 `VOLE_UWP_VERIFY_BINDING=1`，启用专用绑定检查。Provider 只接受 `Vole.BindingProbe.Dev`、IPv4 单目标 `10.253.0.5/32`、MTU 1400、自动选卡和自动路由均开启的隔离配置。使用 `198.18.0.2` 及保留的 DNS 地址 `198.18.0.1`，关闭 DNS、Always On 和固定出口，允许本地网络，无额外排除项。该构建不注册系统 DNS。Session Host 每次换路后用业务 Dialer 核对 TCP 和 UDP 的源 IP 与 `IP_UNICAST_IF`。仅记录本机绑定和批准状态，未向测试目的地发送数据。发布构建没有这个开关。

Provider 仅在 Session Host 停止握手、通道停止和传输清理均成功后，在本次会话独有的共享映射中写入断开确认。Session Host 等待已认证的 Provider 进程结束后读取确认。Windows 的 `CoreApplication::Exit` 可能产生退出码 1，因此只在具备断开确认且退出码为 0 或 1 时继续核对启动意图及 profile。缺失确认、其他退出码或新一次用户操作都会阻止旧会话重新激活。

普通动态包分别验证双卡在线时的优先级切换，以及只断开主卡、备用卡始终在线时的自动恢复。对照业务 socket、对端来源、系统路由和 DNS。只观察到选卡变化只能确认本地选择。双卡同时离线属于单独场景。以下两个附加探针要求 `interop-test` 及显式自动选卡。

- 编译时设置 `VOLE_UWP_VERIFY_REPLACEMENT=1`，启动期间在同一物理地址上用未连接的 UDP socket 调用 [ReplaceAndAssociateTransport](https://learn.microsoft.com/en-us/uwp/api/windows.networking.vpn.vpnchannel.replaceandassociatetransport)。交换新端口后，Session Host 验证地址、端口及随机挑战回包。该探针只验证同地址换端口。空闲唤醒、实际来源、旧资源释放和跨卡替换仍需单独验收。
- 编译时设置 `VOLE_UWP_VERIFY_REBUILD=1`，将重建限制为配置摘要匹配的前台显式启动和限定时间内的一次请求，排除 Always On 和固定测试出口。
- 分别在 x64 和 ARM64 的签名包中验证自动恢复和用户取消，核对实际断流时间、系统绕行、重复激活、遗留进程和路由。必须观察到新一轮握手和独立队列。未完成这些验证前，不承诺无缝接管或持续断网保护。

## AppContainer 与 Session Host

- Provider 创建 AppContainer 本地控制管道和数据管道；
- `GetAppContainerNamedObjectPath` 提供限定对象路径；
- Provider 通过无参数 `FullTrustProcessLauncher` 激活同一 Application 的 Session Host；
- Session Host 使用当前 Windows session ID 构造限定路径并连接；
- 两端校验同一对端进程同时拥有 CONTROL 和 DATA。Provider 在控制管道验证 profile token 后，通过 DATA 提交匿名、非继承映射的句柄值；
- Session Host 校验已安装 Provider 镜像及 Windows session，只复制此映射的读写句柄。共享队列沿用当前进程访问控制，不新增对象名、ACL 或进程权限授予；
- 前台宿主退出不停止 Provider 或 Session Host，重新启动后从系统 profile 恢复状态。

会合记录只包含协议版本、Session token、相对对象路径和固定管道名称，不包含 YAML、backend 描述、参数、secret、PID、物理绑定或任意文件路径。Provider 是唯一发布者和清理者。

## 安装包与 profile

安装包必须包含：

```text
HostApplication.exe
vole.dll
vole-windows-vpn-host.exe
vole-windows-session-host.exe
```

- manifest 只有一个主 Application，三个可执行参与者相互独立；产物架构一致，UWP 的 Rust 和原生依赖统一使用动态 CRT，安装包负责声明并部署对应架构的 Visual C++ Runtime 依赖；
- Session Host 是 `windows.fullTrustProcess` extension，不显示在应用列表，也不注册 StartupTask 或 URI；
- Provider 的 `windows.backgroundTasks` extension 显式使用 `windowsApp + appContainer`；
- Provider activation class 来自 `vole.dll`；
- 宿主为同一 package 使用一个稳定的 VPN profile 名称；`startVpn`、`getVpnStatus`、`stopVpn` 的可选 `profileName` 缺省为 `Vole`，匹配和改名边界见 [Invoke API](invoke-api.md#vpn-profile-名称)。同包仍只允许一个活动会话；
- custom configuration 是最大 4 KiB 的严格 JSON，只含修订版 4、Session token、顶层 IPv6 开关、四个网络地址和完整 policy；
- Session Snapshot 是 `LocalState/vole/windows/sessions/<sha256>.json`，revision 2 覆盖完整 YAML、可选 `runtimeOverrides`、可选 HTTP 插件（原始文档或托管 `httpPlugins`）及可选进程顺序、路径和参数；读取验证大小、普通文件、reparse point、规范 JSON、摘要和每个 executable。参数引用的文件由宿主保持存在且不可变，Vole 不读取其内容；
- 运行态回执是 `LocalState/vole/windows/runtime-state.json`（≤ 8 KiB 普通文件，拒绝 reparse point），由 Session Host 在发送 `RuntimeReady` 前及完成全部停机清理后原子更新，仅记录 `snapshotToken`、阶段、`cleanedUp`、实际绑定的 `controllerHttp`、`configDigest` 与只读 `physicalEgress`，不包含 YAML、Controller `secret` 或 CA 私钥。`stopVpn` 有界等待系统断开与清理回执完成；
- 活动 Session token、IPv6 开关、网络地址或 policy 不同时必须先显式 Stop，不能热切换；
- 安装包更新只能在 VPN 已断开时进行，并要求版本递增。

## 失败关闭

| 事件 | 结果 |
| --- | --- |
| 前台宿主退出 | VPN 和 Session Host 继续运行 |
| Provider 退出 | Windows 清理 VPN，Session Host 因 EOF 退出 |
| Session Host 退出 | Job 清理受管进程，Provider 触发 channel Stop |
| 控制或数据管道非法/EOF | 停止当前会话 |
| 物理网络变化 | 动态模式更新受影响路径。主传输或系统分配失效时停止当前会话 |
| 受管进程退出 | 清理同 Job 进程并停止当前 VPN |
| 本地 SOCKS 流失败且服务进程仍存活 | 只失败当前流 |
| 显式 Stop | 有界确认后清理路由、记录、Controller 和会话进程 |
| 启动失败 | Provider Connect 失败；未完成握手的 Session Host 最多等待 15 秒后退出 |

当前实测范围和未完成平台门禁见 [验收矩阵](acceptance.md)。

## 参与者与所有权

```text
前台宿主（完全信任）
  ├─ VoleInvoke
  └─ VoleWindowsVpnInvoke
       ├─ Session Snapshot / profile
       └─ ConnectProfileAsync
              │ Windows 激活
              ▼
vole-windows-vpn-host.exe + vole.dll（AppContainer）
  ├─ VpnChannel / 路由 / DNS / 物理网络
  ├─ VpnPacketBuffer / 有界回调队列 / 失败关闭
  └─ FullTrustProcessLauncher
              │ 无参数激活
              ▼
vole-windows-session-host.exe
  ├─ 校验不可变 Session Snapshot
  ├─ 可选 Windows session backend / Job Object
  ├─ PreparedCore / RunningCore
  ├─ DNS / 规则 / GeoData / 嗅探器 / select 代理组
  ├─ 统一出站图 / 业务出口选择与复用
  └─ 运行时 Controller（TUN 流量 / 代理组选择）
              ▲
              └─ 同包控制与进度管道 + 共享包队列
```

| 参与者 | 拥有 | 不拥有 |
| --- | --- | --- |
| 前台宿主 | 用户命令、会话记录、UI 状态 | TUN 运行时、包通道、Provider 状态 |
| Windows 桥接 | Session Snapshot、profile、连接/断开命令 | 数据包、代理流、Session Host 进程 |
| Session Host | 单次 Vole 运行时、业务选卡、连接池、可选 session backend、Controller、GeoData、包客户端 | `VpnChannel`、系统路由、进程业务配置 |
| Provider | `VpnChannel`、WinRT 缓冲区、系统路由和 DNS、主传输、端点约束、管道服务端、Session Host 激活 | 逐流选卡、代理图、Controller、GeoData、backend 描述 |
| SOCKS 服务 | 自身监听器、外层 socket 和绕过策略 | Vole 代理图和 Windows profile |

Session Host 每次连接新建一个进程，不常驻、不复用运行时，也不处理 URI 或 StartupTask。


## 启动顺序

1. 前台宿主调用 `startVpn(configYaml, networkSettings, policy, sessionBackend?, profileName?)`，后续查询和停止使用同一 profile 名称。
2. 桥接验证配置、四个地址、policy 和进程描述，发布不可变 Session Snapshot，并把解析后的顶层 IPv6 开关和 policy 写入 profile configuration。
3. 桥接按当前 package family 和请求的名称查找并写入 VPN profile，再调用 `ConnectProfileAsync`；它不接管其它 profile，也不启动或持有 Session Host。
4. Windows 激活 AppContainer Provider。
5. Provider 从 profile configuration 取得权威 token，选择主传输物理绑定并准备基础资源。
6. Provider 清理陈旧会合记录，通过无参数 `FullTrustProcessLauncher` 激活 Session Host。
7. Session Host 不读取动态命令行参数，等待 Provider 会合记录。
8. Provider 创建控制/数据管道服务端并原子发布会合记录。
9. Session Host 严格解析会合记录，把其中的 token 作为候选值，构造限定对象路径并连接两条管道。两端各自核对两条管道的对端 PID 一致。
10. Provider 准备匿名共享映射。Session Host 发送 `SessionHello`，Provider 把候选 token 与 profile token 精确比较后，通过数据管道传递映射句柄值，并通过控制管道返回 `ProviderHello`、主传输绑定、主 socket 端口和可选动态通道 ID。
11. Session Host 验证 `ProviderHello` 的 token、Provider 的 Windows 会话和已安装包内的可执行文件路径，复制句柄并映射共享队列，绑定配对 UDP socket。动态模式先交换 `EgressProposal` 和 `EgressApproval`，再读取 Snapshot。若存在 backend，则用一个 kill-on-close Job Object 按顺序启动全部进程。
12. Session Host 准备并启动完整 Vole 运行时、静态代理组状态和 Controller。
13. Session Host 确认受管进程尚未退出，动态模式还须核对当前批准仍有效，再通过 `RuntimeReady` 返回配对端口。
14. Provider 连接配对端口并调用 `StartWithMainTransport`，再经 `ProviderOnline` 启用 Session Host 唤醒任务并启动失败关闭监视器。
15. 连接成功后，桥接向前台宿主返回当前系统 VPN 状态。

任一步失败都必须关闭包通道并收敛为 Disconnected，只返回有界脱敏错误；未完成握手的 Session Host 最多等待 15 秒后退出。

Session Host 的路径读取和启动失败日志必须在同一次 WinRT 初始化周期内完成；`RoUninitialize` 后不能再次查询缓存的 `ApplicationData` factory。没有 package identity 的裸启动快速、安全退出，不进入握手、不启动 backend，也不回退到普通用户数据目录。


## 会合记录

`LocalState/vole/windows/rendezvous.json` 最大 4 KiB：

```json
{
  "protocolVersion": 6,
  "snapshotToken": "vole-session-v2:...",
  "objectPath": "AppContainerNamedObjects\\S-1-15-2-...",
  "controlLeaf": "Vole.Vpn.Control.v6",
  "dataLeaf": "Vole.Vpn.Data.v6"
}
```

- Provider 是唯一发布者和清理者；
- 使用同目录暂存文件和原子重命名；
- 只接受规范 token、AppContainer 相对路径和固定 leaf；
- 非普通文件、reparse point、超限或未知字段都会失败关闭；候选 token 与 profile token 的绑定只在双向握手中完成；
- 握手完成后删除，新连接前清理断开状态下的陈旧记录。


## 控制协议

```text
u32 大端序 JSON 长度
严格 UTF-8 JSON
```

- 单帧最大 16 KiB；
- DTO 拒绝未知字段、错误版本和错误顺序；
- 错误码最大 128 字节，脱敏信息最大 4 KiB；
- 不传 YAML、Controller secret、SOCKS 凭据、日志或 Invoke 请求。

包内控制协议版本为 6。下表按 Rust 消息及字段名列出发布构建的内容，公开的桥接、profile 与快照版本保持不变。

```text
SessionHello { version, snapshot_token }
ProviderHello { version, snapshot_token, physical_binding, front_port, dynamic_channel }
EgressProposal { version, proposal }
EgressApproval { version, approval }
RuntimeReady { version, back_port }
ProviderOnline { version }
RuntimeFailed { version, code, redacted_message }
Stop { version, packet_counters, network_rebuild }
Stopped { version, packet_counters, transport_counters }
```

动态模式按通道串行提案。只允许一个待确认序号，Stop 优先于提案。读取分段控制帧期间发生网络通知，仍须完成原帧。提案包含 `wakeConfirmed` 和 `wakeFailed`。只有确认的网络失效允许设置 `Stop.network_rebuild`。测试包另有 `ProviderOnline.replacement_port`。

启动超时 15 秒，有序停止时每次控制帧等待上限 10 秒。活动包流没有空闲超时或 heartbeat。


## Windows session backend

`sessionBackend` 可以省略；存在时包含 `1..=8` 个进程。每个进程只声明：

```json
{
  "executableRelativePath": "bin\\proxy-core.exe",
  "arguments": ["run", "--mode", "vpn"]
}
```

- executable 必须是 package installed location 内不经过 reparse point 的规范 `.exe` 相对路径；
- argv 项数、单项大小、总大小和最终 UTF-16 command line 均有界；
- 不经过 shell，不展开环境变量，工作目录固定为 package installed location；
- Session Host 使用 `CreateProcessW(CREATE_SUSPENDED)`，先加入设置了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Job，再恢复主线程；
- 所有进程都是关键进程；任一退出都会停止 Vole、终止同 Job 中的其余进程并使 Provider 失败关闭；
- Stop 先停止 Vole，再终止 Job，确认活动进程归零后才返回 `Stopped`；
- 第一版不提供 port、UDP、readiness、heartbeat、restart、environment、working directory 或单进程控制；
- `RuntimeReady` 只表示进程仍存活且 Vole 已启动，不表示进程内部协议已就绪。


## Controller 与本地 SOCKS

- Controller 由 Session Host 按 YAML 的 `external-controller` 地址监听；
- `RuntimeReady` 前必须完成绑定，失败则连接失败；
- 前台宿主持有配置中的端口和 secret，并调用 `GET /traffic`、`GET /group`、`GET /group/{name}`、`GET /proxies/{name}` 或 `PUT /proxies/{name}`；
- `secret` 可省略或为空；配置非空 `secret` 时保护全部路由，与是否配置代理组无关；
- 代理组选择属于 Session Host 中实际 Running Session 的内存状态，不经过 Windows bridge、Provider 控制管道或 Session Snapshot 写回；
- 成功切换只影响之后新建的物理 TCP、UDP 和 DNS transport，不迁移既有连接、UDP association、DNS 状态或 TCP pool，也不执行自动 failover；
- 宿主如需跨 VPN session 保留选择，必须自行持久化，并在下次 `startVpn` 的 YAML 中注入对应 `default-selected`；
- 前台宿主退出后 Controller 和运行时继续，重新启动后恢复查询；
- Stop 关闭 Controller，销毁本次代理组选择；下一会话重新采用 YAML 初始选择并从零计数；
- 回环 SOCKS5 是普通 Vole 出站；其服务可以由外部宿主管理，也可以恰好运行在 session backend 中，但 Vole 不从 backend 描述推断端口或 readiness；
- 单个 SOCKS 流失败不停止 VPN。


## 官方 API

- [`IVpnPlugIn`](https://learn.microsoft.com/uwp/api/windows.networking.vpn.ivpnplugin)
- [`VpnChannel`](https://learn.microsoft.com/uwp/api/windows.networking.vpn.vpnchannel)
- [`VpnChannel.StartWithMainTransport`](https://learn.microsoft.com/uwp/api/windows.networking.vpn.vpnchannel.startwithmaintransport)
- [`VpnChannel.AssociateTransport`](https://learn.microsoft.com/uwp/api/windows.networking.vpn.vpnchannel.associatetransport)
- [`VpnPacketBuffer`](https://learn.microsoft.com/uwp/api/windows.networking.vpn.vpnpacketbuffer)
- [`VpnManagementAgent`](https://learn.microsoft.com/uwp/api/windows.networking.vpn.vpnmanagementagent)
- [`FullTrustProcessLauncher`](https://learn.microsoft.com/uwp/api/windows.applicationmodel.fulltrustprocesslauncher)
- [Package identity](https://learn.microsoft.com/windows/apps/desktop/modernize/package-identity-overview)
- [UWP 与 C Runtime](https://learn.microsoft.com/cpp/c-runtime-library/windows-store-apps-the-windows-runtime-and-the-c-run-time)
- [`RoInitialize`](https://learn.microsoft.com/windows/win32/api/roapi/nf-roapi-roinitialize)
- [`CoIncrementMTAUsage`](https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-coincrementmtausage)


`startVpn` 使用 `httpConfigYaml`、有序 `httpConfigYamls` 或托管 `httpPlugins`（三者互斥）接收[独立 HTTP 插件](http-processing.md)原文及宿主预取脚本缓存，通过 `httpContext` 接收本机设置及私密 CA，并可传入 `runtimeOverrides`（在 Session Host 启动和在线 `PUT /configs` 重放宿主绑定）。canonical Session Snapshot 固定主设置、`runtimeOverrides`、插件输入、本机非私密设置和公开 CA 指纹，参与 token。私钥仅在当前用户 DPAPI sidecar 中，entropy 绑定 package family 与 token，先发布 sidecar 再发布普通快照。随机密文不参与 token。

Session Host 完成 token 握手后初始化 `LocalState/vole` 数据目录与 Provider 路径上下文，读取并解密 sidecar，复验 token、CA 身份和证私匹配，根据快照中的原文或托管插件编译规则。私密 sidecar 随当前／上一份快照保留并同步清理。

主配置上限 8 MiB，独立 HTTP 插件原文合计最多 1 MiB，`runtimeOverrides` 最多 16 KiB。非私密 HTTP 设置最多 160 KiB，包含最多 512 个 MITM 排除域名。普通 Session Snapshot 在写出前精确计算 JSON 转义后的大小，只预留实际所需字节。`startVpn` 按字段有界准入，其余控制方法上限 64 KiB。公开 CA 身份使用证书 DER 的 SHA-256，使用时验证有效期、CA 约束和证私匹配。实际 Windows DPAPI 与 VPN 需在目标平台验证。
