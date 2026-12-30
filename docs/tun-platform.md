# TUN 平台层

Vole 的 netstack、DNS、规则和出站只处理完整的原始 IPv4/IPv6 数据包。平台差异集中在 `platform::TunIo`；Windows 通过互斥的 `windows-wintun` / `windows-uwp` feature 选择桌面 Wintun 或安装包 WinRT VPN，两者共用其后的运行时和代理图。

## Unix 借用 fd

```text
TunRuntime -> TunRsIo -> 宿主持有的 TUN fd 副本
```

- Apple 平台：宿主提供 utun 文件描述符，适配器处理四字节 packet-information 头。
- Android：`VpnService` 提供 raw-IP 文件描述符。
- Linux：真实单队列 TUN，使用 `IFF_TUN | IFF_NO_PI`、无 VNET header；接口实际 MTU
  必须与 `tun.mtu` 一致。借用 fd 的地址、网络命名空间和路由由宿主负责。

`tun.file-descriptor` 缺省或 0 时，Linux / macOS 由 core 打开本机 TUN，Android / iOS /
tvOS 仍需宿主提供 fd。`tun.device` 控制原生打开的接口名：空值在 Linux 使用 `Vole`，
macOS 自动选择 utun。macOS 只设置自有接口的 MTU 和 nonblocking，网络配置仍由宿主负责。
Linux 自建接口的自动网络配置见下节；关闭自动路由时只设置 MTU/nonblocking。
Stop 关闭自有句柄，不承诺删除宿主已有接口。创建失败没有备用数据面。
正数 `tun.file-descriptor` 优先于 `tun.device`。fd 必须在运行 Core 的进程内有效，
借用失败直接返回启动错误。CLI 不增加专用 fd 参数。

宿主始终拥有原始文件描述符。Vole 启动时：

1. 验证文件描述符有效且已设置 `O_NONBLOCK`；
2. 通过 `F_DUPFD_CLOEXEC` 创建 Vole 持有的副本；
3. 把副本交给 `tun-rs::SyncDevice::from_fd`，再用 Tokio `AsyncFd::register` 驱动；
4. 停止时只关闭副本。

借用路径不调用会修改共享 open-file-description 标志的异步构造器，也不重配置接口。
帧格式是平台内部固定约定：Apple 使用 utun packet-information，Android 和 Linux 使用
raw IP；YAML 和 Invoke 不提供 framing 参数。借用 fd 时以真实接口身份为准，`device`
不重命名已有接口。配置校验不取得 fd 或创建接口；资源检查发生在核心启动阶段。

Linux 启动前查询真实 TUN 及其所属网络命名空间，验证内核链接参数、实际 MTU 和
raw-IP 格式；普通 socket/pipe、TAP、PI、VNET header 或多队列设备失败关闭。
需要可读 procfs 和 TUN 所属 user namespace 的 `CAP_NET_ADMIN`，即使 fd 与
Vole 在同一网络 namespace，也必须能执行 `TUNGETDEVNETNS`；借用一个有效 fd
不能绕过此权限检查。
跨命名空间检查仅在专属短线程切换 namespace，完成并 join 后再启动运行时，
不改变 Invoke 或业务工作线程的 namespace；宿主还需提供 `CAP_SYS_ADMIN` 等
相应 `setns` 权限。同 namespace 不执行 `setns`。
宿主原 fd 保持有效、非阻塞，运行期间不得改变接口格式或 MTU。

Linux 压测可以把 TUN 创建在客户端 namespace，再把借用 fd 交给正常出口 namespace
中的 Vole：客户端业务经 TUN，Vole 的普通 TCP/UDP socket 经正常物理出口。
接口创建、路由隔离和清理由宿主完成；Vole 不隐式设置 default route 或保护标记。
首轮验证为 GNU/glibc 原生构建与容器真实 TUN；musl、其他架构、安装交付和设备验收
不由一次 Linux 容器压测推导。Linux RSS/VmHWM 与 Apple physical footprint 分开报告。

tvOS 首版为 17.0+、ARM64 真机和 Apple Silicon 模拟器，共用 TunIo、netstack 和
Dialer。所有平台使用统一的 TUN 内存诊断、allocator 配置和 Stop 后回收策略，
缓冲、队列和线程策略跨平台共享。内存验证按[验收边界](acceptance.md#内存与环境)
记录各平台的实际观测进程及指标。

macOS 的 Packet Tunnel Provider 无论打包为 App Extension 还是 System Extension，
都在扩展进程内使用同一 Invoke 接口。Provider 先应用系统网络设置，再将本进程中已设
`O_NONBLOCK` 的 utun fd 写入 `tun.file-descriptor`，并让 `tun.mtu` 与系统设置一致。
如果 Provider 未取得 fd，应由它报告启动失败；省略 fd 或填 0 会选择自建 utun。
Apple 的公开 `NEPacketTunnelFlow` API 提供包读写。宿主取得 raw fd 的方式、签名与
entitlement、系统路由、设备生命周期及物理内存须独立验收。

包 I/O 规则：

- `recv == 0` 表示设备关闭；
- 首个半字节必须表示 IPv4 或 IPv6；
- 单次读取缓冲区按配置 MTU 复用，缺省或零值为 9,000 字节；
- 写入必须一次完成整个包，部分写入立即失败；
- Apple 写入的瞬时 `ENOBUFS` 不终止整个运行时：只保留当前尚未接受的包，异步退让
  1 ms 后重试，Stop/取消仍直接释放该 future；不新建后台重试任务、不扩大宿主 socket
  缓冲，也不重发已经成功写出的包。其他错误和部分写入仍失败关闭；
- Apple PI 头不进入 netstack，也不计入流量。

公共 TUN 循环等到首包后只收取已经就绪的包。Android 和 Windows（含 UWP 与 Wintun）的 reader 和 writer
一批最多处理 32 包，其余平台一批最多处理 8 包，
不等待计时器或未来数据。Unix 在同一次 readiness guard 下逐包读写；每次系统调用仍
对应一个独立 IP 包，不使用 `readv/writev` 拼接多个包。Windows 的包适配器在同一队列临界区内
批量交接，保留非阻塞丢当前包的语义。UWP 出站队列每轮排空只唤醒一次，Wintun reader 保留逐包边界。

Unix 读缓冲区和公共批次容器复用；非法包只丢该槽位，不丢合法邻包。批次中途发生错误或
取消时保留已经完成的逐包结果，流量只统计有效的已完成前缀，未完成包不得重放已完成
前缀。批次预算和协作调度保证停止与其他任务可推进，不改变 fd 标志、线程策略
或宿主 API；不新增 Apple packetFlow 接入或私有系统调用。

公共 reader 在进入 netstack 前同步分流 UDP，直接非阻塞提交到按源地址拥有的
关联队列；DNS 劫持提交受跟踪的查询任务。普通 UDP 不进入 TCP Driver，也没有
共享 UDP 入站中转队列。TCP/ICMP 使用独立有界 ingress；满时丢当前完整 IP 包并
计数，TCP 可重传，不等待容量而阻塞其他来源的 UDP/DNS。

唯一 writer 公平轮转 TCP/ICMP raw、普通 UDP 响应和 DNS 响应；Linux 真实 Echo 另有独立有界通道。
UDP 直接在复用的 MTU frame 中构包，不再经过 response writer 和 raw output
的二次交接；Android 和 Windows 每批最多处理 32 个已就绪项目，其他平台最多 8 个，非法响应也消耗工作预算。DNS permit
保留到对应包被平台接受、最终丢弃或取消，ENOBUFS 待重试时不释放；Windows
WinRT Adapter 成功处理仍不承诺 Windows 框架最终交付。

netstack 驱动默认最多连续消费 8 个已就绪入站包。Android 的服务端 raw-IP 路径和
Windows 的被动公平出队 TCP 路径最多连续消费 32 包，Windows 的主动客户端路径
（WireGuard 与 MASQUE）最多连续消费 128 包。每批完成后执行全量 TCP
socket / 应用缓冲维护及 egress polling。TCP 协议 ingress 仍逐包推进，保证相邻
SYN 的连接归属，不让未推进的 TCP 包误抑制相邻 ICMP；不把 ingress 延迟到凑满批次。
TCP egress 可延后到批次后的维护，不承诺 TCP 与即时 ICMP 响应之间的输出顺序不变。
每次取下一包前检查取消与输出容量，输出满时后缀留在原 raw 入站队列；
不预取额外后缀、不新建积压队列，输入关闭时已消费前缀仍经过维护后退出。
合作调度预算按实际消费包数记账，避免 `try_recv()` 绕过逐包扣账；最多先处理
当前有界批次，再按已消费数量扣账和退让。

Device 仅保留一个尚未消费的 ingress 包，不再保留 RX/TX 双 deque。smoltcp
TxToken 在消费 RX 前预留现有 raw egress 的槽位，生成包后直接提交；未使用的
token 归还容量。满输出保留尚未处理的 TCP 包和协议状态，低优先级 ICMP 仍可
丢当前请求。writer 消费包会显式唤醒 Driver；满输出不以零延迟 timer 忙重试，
输出端关闭则停止 Driver、释放 socket 并唤醒全部等待者。

netstack 的 TCP 接收与发送缓冲可独立配置，各方向的容量包含 smoltcp 缓冲与应用
队列，两层上限各占一半。Android TUN 的被动 TCP 套接字延迟 ACK 上限为 2 ms。
生产 TUN 的接收总预算在 Android 和 Windows WinRT Session Host 为 64 KiB（每层 32 KiB），
其他生产路径默认 32 KiB（每层 16 KiB）。默认发送总预算为 128 KiB（每层 64 KiB），
合计每流分别为 192 KiB 和 160 KiB。Rust `ResourceLimits` 的
`tcp_buffer_per_direction` 与独立的 `tun_tcp_send_buffer` 分别映射到 TUN 接收与发送，
保留调用者显式容量。WinRT Session Host 在创建 TUN 运行时应用接收预算，出站节点使用共享流缓冲预算。
通用 netstack 默认收发仍各 32 KiB，不新增 YAML 或 Invoke 字段。资源入口拒绝零值，
netstack 启动时继续要求每方向总预算为至少 4 KiB 的偶数。
应用队列有界并按需扩展。Unix 上的较大发送队列可使用匿名映射，分配不可用时继续使用有界 VecDeque。其缓存、停止顺序与内存覆盖范围见 [运行时资源策略](runtime-resource-policy.md#tcp-与握手)。

Linux 创建或借用的 raw-IP TUN 保留原 MTU、包格式及 fd 标志，GRO、GSO 与 VNET header 均关闭；`recv_multiple` 本身只使用现有设备能力。

## Android 应用范围

宿主通过 `VpnService` 设置应用捕获范围。若宿主提供[来源 UID 回调](invoke-api.md#android-protect)
且配置了 `include-uid`、`include-uid-range`、`exclude-uid` 或 `exclude-uid-range`，
Core 会额外核验交给 TUN 的 TCP 连接和 UDP 请求，包括 DNS。排除优先于包含。
使用 `include-uid` 拦截系统 DNS 时，宿主应按需包含系统解析器 UID（如 `0:9999` 或 `AID_DNS` `1051`），否则劫持到的系统 DNS 请求会被丢弃。
回调抛错、超时、返回负值或 JNI 调用失败时丢弃对应请求；Android 9（API < 29）无 `getConnectionOwnerUid` 时，宿主不应在 controller 上暴露始终返回 `-1` 的回调方法。未实现回调的宿主继续自行管理应用范围，并在首次命中 UID 过滤时记录告警日志。

Android 的四类 UID 选择器合计最多 4096 项，每个范围计一项，其他网络输入合计最多 256 项。
其他平台仍将 UID 选择器计入 256 项总额。

## Linux 自建 TUN 的系统网络

`tun.file-descriptor: 0` 的 Linux 路径支持 `auto-route` 和 `auto-detect-interface`，
两者缺省 true。Windows 在显式启用 `auto-route: true` 且省略 `auto-detect-interface` 时亦默认启用 `auto-detect-interface`，其余平台或未开启 `auto-route` 时缺省 false；借用 fd 路径不修改宿主网络，无论这两个字段的值。

- `auto-detect-interface` 启用后，Linux 和 OpenWrt 使用 Netlink 跟踪链路、地址和主表路由。
  物理首跳按地址族选择本机地址、最长直连前缀或最低 metric 的默认路由，排除本次 TUN。
  TCP、UDP 和 ICMP 在建连时绑定物理接口及源地址。回环目标保留本机路径。
  无可用路由时对应拨号失败。通知丢失时重新获取快照，读取失败时撤销旧路径并重试。
  已建立的 TCP 不迁移。出口改变后新流使用新路径，旧地址仍在时活动流可排空。
  全局/节点 `interface-name` 的显式非空值优先于自动识别，DNS `#接口` 优先于全局接口；
  system/DHCP 来源保留自己的物理接口约束。显式接口不存在或绑定失败不会回退自动识别。
- `auto-route` 独占创建配置命名的 raw-IP TUN，已有同名接口失败。IPv4 使用
  `dns.fake-ip-range` 所属网段首个 /30 的首个可用主机地址（即网络地址 + 1，默认 `198.18.0.1/30`；
  相邻的 +2 为 DNS 端点，默认 `198.18.0.2`），前缀固定 /30；IPv6 地址从 `inet6-address` 读取。
  路由表 `iproute2-table-index`（缺省/0 为 2022）、规则优先级
  `iproute2-rule-index` 到 `+8`（缺省/0 从 9000 开始）必须空闲；保留主表的非默认路由，
  缺省仅本机未标记流量经 TUN，显式输入接口作用域见下节。物理 socket 保留全局/节点
  继承后的非零 `routing-mark`；只有零 mark 才注入内部防环值，两者均绕过本会话捕获。
  不依靠 source IP 避免递归，也不新增覆盖用户策略路由的旁路规则。配置接口与路由直接
  通过内核接口完成，不调用 ip 子进程。动态 Provider 候选沿用相同 socket 策略。
  回环物理目标继续忽略公开 mark/接口并使用私有隔离；system/DHCP 保留其精确物理绑定。
  借用 fd 和关闭 auto-route 的路径不注入私有 mark，保留原配置 mark。
- 自动路由启用，且 `dns.enable: true`、`dns-hijack` 匹配接口 IPv4 下一地址的 53 端口时，
  通过 systemd-resolved 给新接口设置 DNS（默认 `198.18.0.2`）、路由域 `~.` 和 default-route。
  系统须使用 systemd-resolved；调用 `/usr/bin/resolvectl --no-ask-password`，
  每次最多五秒并收回子进程。未启用 DNS 或关闭匹配劫持时保留系统 DNS 行为。
  不覆盖 `/etc/resolv.conf` 或其他接口设置，也不新增 DNS 配置字段。
- 启动失败逆序撤销已应用的操作；正常 Stop 先停止业务，再恢复 DNS、规则与路由，
  最后释放自建接口。清理期间额外持有接口 fd，避免接口索引被提前复用。
  已被外部移除的自有路由视为完成，其他清理错误作为停止错误返回。

安装包负责权限：`packaging/linux/post-install` 为 `/usr/bin/vole` 设置 `0755`
与 `CAP_NET_ADMIN`（无需额外的系统用户组或重新登录，本机用户均可直接运行），
将 `50-vole-resolved.rules` 安装到 `/usr/share/polkit-1/rules.d/` 以授权本地活跃桌面会话
（`subject.local && subject.active`），并依赖 systemd-resolved、polkit 与提供 setcap 的包。
deb postinst / rpm %post / Arch pacman `post_install` 与 `post_upgrade` 每次更新二进制后执行该配置。
无头服务器、SSH 会话或非 root `systemd` 后台服务不满足该桌面会话规则，需以 `root` 运行或由管理员配置专用 Polkit 规则。
运行时不弹出提权请求，不使用 sudo，也不把 capability 传给 resolvectl 子进程；
后者使用已安装的 [resolve1 授权](https://github.com/systemd/systemd/blob/main/src/resolve/org.freedesktop.resolve1.policy)。
CLI 的进程启动与后台管理仍由调用方负责。

### Linux 捕获范围

`inet6-address` 是接口地址列表，保留地址的 host bits，缺省为
`fdfe:dcba:9876::1/126`；显式 `[]` 不配置 IPv6 捕获，顶层 `ipv6: false`
也不配置该地址族。IPv4 地址仍从有效 fake-IP 范围导出 `/30`，不新增独立 IPv4 地址字段。

`route-address` 与 `route-exclude-address` 接受统一的 IPv4/IPv6 CIDR，同时支持按地址族拆分的
`inet4-route-address`、`inet6-route-address`、`inet4-route-exclude-address` 与
`inet6-route-exclude-address`（校验地址族并合并入同一项数预算）。
每个可用地址族没有指定捕获网段时使用默认网段；排除网段优先，先做精确 CIDR 相减，
再安装本会话独占表中的路由。保留 main 表的非默认路由；仅当 `tun.dns-hijack` 匹配 53 端口时，
53 端口才先尝试捕获表，排除网段仍可绕过。捕获作用域内的未标记流量进入规则，Core 的非零公开或私有出口 mark 不进入捕获。

`include-interface/exclude-interface` 是 Linux RPDB 的输入接口名称筛选，不是物理出口。
本机 output 使用 `lo`。非空 include 仅捕获所列输入，优先于 exclude（此时不使用 exclude）；
要同时捕获本机须列出 `lo`。include 为空、exclude 非空时捕获未排除的输入和本机；
两者均空保留仅本机的缺省作用域。TUN 自身输入与 Core 的带标记物理 socket 始终绕过。
接口名在配置阶段按 Linux 名称语法与 15 字节上限验证，不要求接口已存在；
缺失或消失的名称不匹配其他输入，之后出现或恢复同名接口可再次匹配，无需监视任务或重建规则。
IPv4/IPv6 使用相同接口筛选；只改变本会话的捕获，不设置 forwarding、NAT 或防火墙。

当设备作为同网段 IPv4 网关时，客户端把设备选为下一跳，宿主在实际接收流量的接口上启用转发。
将该接口加入 `include-interface` 即可捕获到达的流量。物理出站可以使用同一个接口，
Core 的出站 socket mark 仍绕过捕获。客户端的默认网关、DHCP、RA、防火墙、NAT 和 ICMP redirect 由宿主配置。

`include-uid/include-uid-range` 限定本机 UID 捕获范围；省略时为全部 UID。
`exclude-uid/exclude-uid-range` 优先排除，端口排除使用
`exclude-src-port/exclude-src-port-range/exclude-dst-port/exclude-dst-port-range`。
范围格式为 `start:end`，不枚举范围内每个 UID 或端口。排除流量跳过本会话捕获规则，
由后续系统路由决定去向。UID 仅排除本机应用，端口排除作用于所选输入流量；这些选项不改变出口的 protect/物理绑定。

`strict-route: true` 在自动路由中拒绝所选输入使用没有 TUN 地址的 IPv6 族，
UID/端口的显式旁路仍生效。它不代替宿主防火墙、权限设置或网络故障时的独立 kill switch。
配置最多 256 项网络输入、派生最多 4096 条 CIDR 路由；超过预算在创建接口前失败。
路由索引、输入接口、UID、端口和 CIDR 改动需要重建捕获计划，运行期应用会返回需要重连。

这些自动设置仅用于 Core 自建 Linux TUN 且 `auto-route: true` 的路径。
借用 fd 与 Apple/Android/UWP 的接口地址、捕获范围、DNS 和权限由宿主应用。
Wintun 的独立系统网络选项见下文。
Core 不修改借用接口或将跨平台解析成功视为系统网络配置完成。

## Linux 物理 ICMP Echo

Linux 的真实 Echo 在公共 TUN reader 进入 netstack 前分流，复用共享 Dialer 的受控物理出口，
只走 DIRECT，不解释 TCP/UDP 代理图。`tun.icmp-timeout` 缺省或 0 为 10 秒；
`disable-icmp-forwarding` 缺省 false。其他平台忽略这两个字段，继续在本地合成 Echo 回复。
归一化后的 timeout 或 disable 变化由整个 TunConfig 的现有重连门禁处理。

真实 TUN 地址前缀在启动时从实际接口及其 network namespace 读取；这些前缀、启用的 fake-IP 池
及禁用转发的合法 Echo 使用原本地回应。物理失败、权限不足或容量不足不合成成功。
Linux 通过普通 DGRAM ping socket 收发 IPv4/IPv6，安装器或宿主须预先用
`net.ipv4.ping_group_range` 授权运行组；现有 TUN 所需 CAP_NET_ADMIN 不替代此授权。
Core 不改 sysctl、不运行提权命令、不回退 IP raw socket，也不修改借用 TUN 的地址、路由或 fd 标志。

一个驱动最多持有每族一个物理 ping socket、合计 64 个请求许可，入站/响应队列各 8 项；
真实包上限为 `min(tun.mtu, 2048)`，发送后的 pending 只留元数据与摘要。
答复验证实际物理源地址、校验和、标识、长度、摘要和期限后，由现有唯一 TUN writer 公平写回。
Stop 取消并等待全部所有者，清理 pending、队列、许可和 ping socket；停止后不得再回包。
详细输入和合成边界见 [ICMP 契约](tun-icmp-dns.md#icmp-echo)。

## Windows Wintun

桌面 Wintun 使用宿主提供的动态库与原始 IP 适配器，通过同一 `TunIo` 边界进入
TunRuntime、netstack、DNS、规则和出站图。启用 TUN 的普通 Windows 业务运行时
走这条路径，不要求 MSIX 包身份，也不借用 WinRT Provider 或 packet channel。
实际启动调用见 [Invoke API](invoke-api.md#start)。

宿主提供与程序架构一致的官方 `wintun.dll`。加载路径固定为进程可执行文件所在目录下的
`wintun.dll`。适配器名由 `tun.device` 控制，空值为 `Vole`。
Vole 不下载或打包该动态库，不搜索 PATH 或启动工作目录。
YAML 不提供 DLL 路径。两个网络选项在 Wintun 上默认关闭。

| `auto-route` | `auto-detect-interface` | 行为 |
|---|---|---|
| 关 | 关 | 宿主配置地址、路由、DNS 和防递归，允许打开同名适配器 |
| 关 | 开 | 宿主仍配置捕获范围、地址和 DNS，Core 按目标选择并跟踪物理出口 |
| 开 | 关 | 需要全局 `interface-name`，选定接口不可用时不得回退其他接口 |
| 开 | 开 | Core 配置捕获范围、地址和按需 DNS，显式出站接口优先于自动选择 |

自动路由要求有权限创建独立适配器并存在可绑定的物理默认出口。已有同名接口会阻止启动。
Core 验证新接口的 GUID 后再配置 MTU、IPv4（`dns.fake-ip-range` 规范网段的首个可用地址，默认
`198.18.0.1/30`）和启用的 `inet6-address`。每个启用的地址族独立处理
`route-address`，先减去 `route-exclude-address`。完整默认捕获拆为两条 /1，
保留原物理默认路由，更具体的系统路由继续按 Windows 路由表生效。
Linux 的策略表、UID、入接口和端口筛选不应用到 Wintun。
当 `dns.enable` 为真且 `dns-hijack` 匹配接口 IPv4 下一地址的 53 端口，
Core 将该地址配置为本次 Wintun 接口的 DNS。接口和 DNS 使用 Fake-IP 池保留的前两个主机地址，不能与物理地址冲突。改变系统 DNS 指向需要重启隧道。启动中途失败和正常停止均只清理本次成功添加的设置。

Wintun 使用配置的 MTU，共享原始包校验、IPv6 政策、局部队列预算和同步停止屏障。
UWP 的 1400 MTU 上限只适用于该安装包路径；超过上限明确拒绝，不静默截断。
Windows 不接受 Unix file-descriptor 借用路径。

平台 I/O 使用 `tun-rs` 的可中断 `SyncDevice`。唯一 reader 线程逐包收取 Wintun ring，
非阻塞地提交到既有 `WindowsPacketAdapter` 的 256 包入站队列；队列满只丢当前包。
写端直接提交到 2 MiB Wintun ring，ring 暂满时只保留当前尚未接受的包，异步退让
1 ms 后重试；取消会释放待写包，不创建后台写任务或重放已成功提交的包。
Stop 唤醒阻塞 reader 并等待线程结束，设备所有者随后关闭 Vole 持有的 session 和原生句柄。
这不承诺移除宿主已有的接口，也不卸载系统驱动。

驱动加载、权限、真实接口收发、物理出口与 Stop 后的设备资源释放须在 Windows 上
独立验证；非 Windows 编译和内存回归不能作为 Wintun 设备通过证据。

## Windows WinRT VPN

```text
VpnChannel callback
  -> WindowsPacketAdapter
  -> 有界队列
  -> 同包 packet channel
  -> WindowsTunIo
  -> TunRuntime
```

WinRT VPN 使用 `Windows.Networking.Vpn` 回调，不使用文件描述符或 Wintun ring：

- Provider 在回调内复制 `VpnPacketBuffer` 字节，不保存系统缓冲区的借用；
- 顶层 `ipv6: false` 时，Provider 向 `StartWithMainTransport` 传 null IPv6 client-address 参数，不分配 IPv6 TUN 地址，也不安装 IPv6 路由或 DNS；`startVpn` 的 IPv6 地址字段仍严格必填并经过验证；
- Windows profile 固定覆盖所有应用；Provider 按 policy 设置本地子网旁路，并把最多 64 条规范目标 CIDR 加入 exclusion routes；
- 系统和 Provider 创建的缓冲区都按 WinRT 所有权规则归还；
- 回调不等待管道 I/O，入站和出站队列保持有界；
- Session Host 通过绑定物理地址的本地 UDP 传输唤醒 `Decapsulate`；触发条件为 Provider 出站队列新就绪，或实际回包在共享队列或 Provider 出站队列中积压且没有交付进展；
- Provider 校验主传输和系统约束，Session Host 只向业务拨号器发布本会话已确认的物理出口。双方通过匿名共享映射交换原始 IP 包。安装包命名空间中的控制管道负责生命周期，DATA 管道传递队列进度和 Provider 出站就绪通知；
- 每个方向的共享队列包含 64 个槽，每槽为 `u16` 长度加 `1..=1500` 字节数据。写端最多合并 32 个就绪包，读端每批提交至多 32 个已校验的包；
- Provider 入站队列容纳 1024 个包，耗尽时在 Windows 回调内丢当前包；Provider 出站队列容纳 512 个包，Session Host 数据面队列各为 256，异步任务可等待容量并响应停止取消；
- EOF、截断、超限、任务异常和进程退出都会停止当前会话。

完整契约见 [Windows VPN 平台边界](windows-vpn.md) 和 [Windows 会话运行时](windows-vpn.md)。

## MTU 与结构上限

`tun.mtu` 缺省或零值为 9000，接受 1280–65535，贯通平台 I/O、netstack 及 UDP 回包预算。
借用 fd 的实际接口 MTU 由宿主预先设置并保持一致，Linux 启动时验证真实值。
UWP 因 `StartWithMainTransport` 平台上限要求配置不超过 1400；packet channel 保留
1500 字节 wire 结构上限，包适配器同时执行更小的配置 MTU。

```text
原始 TUN 包                   配置 MTU（默认 9,000）
最终代理 UDP 负载             配置 MTU - 48（默认 8,952；UWP 1400 时 1,352）
包队列                        256
普通事件 / TCP accept         128
每关联 UDP 入站               64
普通 UDP 响应                 256
DNS 响应                      128
```

TCP 会话、普通 UDP 关联、半开连接和出站握手不设固定业务数量上限。结构安全由有界队列、每流缓冲区、解析大小、超时、空闲清理和缓存提供。

每关联入站、普通响应和 DNS 响应是独立内部队列预算，不扩大 TCP accept。
入站或 DNS 响应队列满时只丢当前数据报；普通响应队列满时，每源关联最多暂持一个
已接收响应并暂停继续接收，等待容量期间仍可发送请求或取消。取消或错误时丢弃未提交响应。
容量不构成公开配置或活动业务数量上限。TUN 使用 TCP-only
netstack 端点及纯 UDP codec，独立 crate 的通用 UDP endpoint 不在生产 TUN 路径上。
写回受阻时 reader 仍可处理新请求。停止会取消并等待唯一 writer、reader 所有的
关联/DNS 任务和 netstack，不依赖输出队列腾出容量。

规则/建链在 TCP 握手完成前拒绝连接时，netstack 保留已 abort 的 socket，直到 smoltcp
将 RST 交给现有有界发送队列，再回收逐流状态；不因直接移除 socket 而吞掉关闭报文。
发送队列暂满仍等待原有驱动推进，Stop 可同步释放全部状态，不另建重试任务。

## 物理出口

- Linux：自建接口使用上述自动出口与内部路由隔离；借用 fd 继续由宿主负责命名空间
  或等效路由隔离。仅绑定 source IP 不能作为绕路保证。
- Android：每个出站 TCP/UDP socket 在 connect 前调用宿主 protect；失败则当前连接失败关闭。
- Windows WinRT：Provider 为当前会话选择不可变的物理网络绑定；每个地址族只从非 link-local 地址中选择一个源 IP 和接口索引交给 Session Host，同时独立保留物理适配器全部去重的 on-link prefixes（包括 link-local）用于 VPN 路由。普通出站 socket 必须同时绑定源地址和 WinSock 接口索引。
- Windows WinRT 只有配置中显式使用 `127.0.0.0/8` 范围内的 IPv4 字面量或 `::1` 的本地出站可以跳过物理绑定；物理代理服务器的域名解析到任何回环地址都会失败关闭。
- Windows Wintun 在启用自动选卡或自动路由时监听地址、接口及路由变更，排除当前 Wintun。按本机地址、直连前缀、默认路由和接口与路由的合计 metric 选择出口。创建物理 socket 时以接口和源地址复核目标路由。旧绑定失效时停止复用，物理路径仍有效的活动连接可以排空。
- UWP 的 Provider 通过 VpnChannel 配置路由和 DNS。开启 `auto-route` 时应用捕获与排除范围。开启 `auto-detect-interface`（显式配置，或 `auto-route: true` 且省略时默认启用）后，Session Host 可在已批准的网卡之间调整新流。主传输失效或必需路由变化时，Provider 消抖复验后停止旧会话。符合条件的动态会话在清理完成并重新确认物理出口后请求重新连接，见 [Windows VPN](windows-vpn.md#网络变化)。

主机测试只能证明帧、所有权、队列和生命周期逻辑；平台实测范围见 [验收矩阵](acceptance.md)。
