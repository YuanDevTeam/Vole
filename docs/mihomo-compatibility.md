# Mihomo 兼容原则与范围

## 兼容原则

Vole Core 的性能优化综合评估**吞吐、CPU、内存和丢包率的实测收益与代价**，所有指标都允许渐进式改进；优化采纳与最终验收分别遵循[验收边界](acceptance.md#性能采纳标准)。与 Mihomo 的兼容要求是：在 Vole 支持的协议和模式范围内，与 **Mihomo listener 和官方协议 server 端互通**，不寻求配置字段行为完全一致。

TUIC v5 的 native／quic 服务端互通目标为官方 [Itsusinn/tuic](https://github.com/Itsusinn/tuic)。
官方服务端未提供的 UoT v2 与服务端 mTLS 客户端证书认证使用 Mihomo 验证，分别保留对应对端的验收范围。

实现策略、默认值、窗口、缓冲区、定时器和资源生命周期可按 Vole 的性能目标取舍。差异必须在对应契约中明确说明，并保持协议数据正确性、认证和安全边界。字段名称继续参考 Mihomo，Vole 消费的配置字段以自身文档为准。

兼容验收以真实对端的握手、认证、数据传输和关闭验证为依据；内存与吞吐通过相同输入和目标负载的压力测试验证。逐字段对照用于确认支持范围和说明差异，不以字段行为相等作为验收门槛。性能对照客户端固定为 Vole 和 Mihomo；兼容问题独立记录，实际收发吞吐包含错误数据，CPU、内存和丢包率照常比较。逐指标判据与测量边界见[验收边界](acceptance.md#性能采纳标准)，服务端互通目标保持。

## 当前支持范围

配置名称以 [Mihomo v1.19.32](https://github.com/MetaCubeX/mihomo/tree/88dcbf7f1614a67c3b36b848ee3592dfa92ada36) 为参考。
Vole 消费的字段与限制以 [config.yaml](config.yaml) 为准。
校验和启动忽略主 YAML 中的未知或已移除字段，跳过不支持的代理协议以及多节点配置中单个校验失败的节点，
再删除不存在的代理组成员并级联剔除依赖该节点的 `dialer-proxy`；若已声明的支持协议节点全部校验失败，
仍返回首个节点错误。保留对有效配置结构、已支持字段取值、文件身份边界和剩余依赖图的校验。
VLESS/VMess/Trojan 接受 `network: raw` 作为 `tcp` 别名；URI 订阅逐行跳过非法或不支持的单条节点（预算/取消与全量失败仍拒绝）。旧版 `dns.fallback-filter.geosite` 会被忽略，
`nameserver-policy` 支持 geosite 选择器。

| 范围 | 当前支持 |
| --- | --- |
| 配置与选路 | YAML anchor/merge；rule/global/direct；内置 DIRECT/COMPATIBLE/REJECT/REJECT-DROP；域名、地址、端口、网络、GeoData、RULE-SET 和 AND/OR/NOT |
| 物理出口 | 全局/节点 interface-name、Linux routing-mark、节点 tfo/mptcp 与 Provider 对应 override、物理 TCP 与指定 UDP 节点的 IP4P 转换、普通 DNS #接口；平台约束和 auto-route 防环见出站与 TUN 契约 |
| 资源 | HTTP/file/inline proxy/rule providers；YAML/URI/标准 Base64 订阅、AGE；共享流式 gzip/URL Basic；动态成员、筛选、覆盖、健康检查；Provider dialer-proxy 与 HTTP 订阅信息；YAML/Text 与 domain/ipcidr MRS；有界离线规则bundle；失败保留旧代 |
| 策略组 | select/url-test/fallback/load-balance；默认和持久选择；延迟容差、恢复、三种负载均衡策略；旧连接保持原路径 |
| DNS | hosts（含启动 LAN 地址快照）、独立 UDP/TCP `dns.listen`、bootstrap/节点/直连解析角色、policy、respect-rules；UDP/TCP/DoH/DoT/DoQ、DoH/H3；fallback；redir-host/fake-IP 与映射持久化 |
| mixed-port | HTTP/SOCKS5 TCP 与 SOCKS5 UDP；LAN 地址限制、多用户认证、认证跳过网段；allow-lan 不强制认证 |
| 出站 | 具名 direct/dns/reject；HTTP(S) CONNECT、SOCKS5、AnyTLS、Trojan、VMess AEAD、VLESS、Hysteria2、TUIC v5、Shadowsocks 2022、标准 WireGuard 单/多 peer、TrustTunnel H2/H3、Mieru TCP/UDP 载体、MASQUE H2/H3 IP 与 H3 L4；协议依赖启用的 Cargo feature |
| sing-mux | h2mux/smux v1/yamux、padding、TCP/UDP；brutal-opts 远端带宽协商及受限 Linux 本地发送侧设置 |
| QUIC 配置 | HY2 独立 initial/max 接收窗口、秒 handshake-timeout；TUIC v5 入口ip、毫秒heartbeat、反向命名的stream/connection窗口、所有者池阈值、frame/fragment限制、PMTUD与UoT v2 |
| 客户端 TLS | tls.custom-certifactes 证书内容；启动时合并可读系统根、WebPKI 与显式根并跨组件共享；TUIC v5 与其它 TLS 节点复用 cert/private-key 身份加载 |
| 嗅探 | TUN/mixed TCP 的 HTTP1/HTTP2/TLS；TUN 与授权 SOCKS5 UDP 共用 QUIC v1/v2；域名/地址排除、强制条件和目标覆盖 |
| Linux 自建设备 | auto-detect-interface、auto-route、IPv6 地址、CIDR 捕获/排除、输入接口与 UID/端口作用域、路由索引、strict-route 与 systemd-resolved DNS 接管；失败和停止时恢复本次修改 |
| 运行状态 | 连接快照、流量计数和关闭；组与资源状态；规则命中、有效配置、受限 DNS 诊断 |

[业务 HTTP 处理](http-processing.md) 是独立扩展：URL rewrite 与选择性 HTTPS MITM 使用单独输入，
不向 Mihomo 主配置增加字段；CA 信任与安全存储归宿主管理。

## 必须保留的边界

- 业务入口只有 mixed-port 与 TUN；不支持 port、socks-port、listeners、redir/tproxy 或服务端协议配置。
- tls 同时接受客户端信任根及 Controller 服务端 TLS 配置；无效显式客户端信任根拒绝配置，Mihomo 会跳过无效项。iOS/tvOS、Android 不保证取得完整系统信任库；
  所有后端仍使用 WebPKI 校验，未复制 Go 的原生系统验证器。详细范围见 [TLS 契约](tls-client-fingerprint.md)。
  独立测量 YAML 只接受 proxies 与同名客户端 tls 子集，不接受 TLS 服务端配置。
- Shadowsocks 只支持三个 2022 cipher；插件支持 obfs 的 http/tls、v2ray-plugin/gost-plugin 的 websocket、JLS 和 strict ShadowTLS v3，UoT 仅 v2。
  通用 ShadowTLS v3/JLS 与 VMess/Trojan 的流式 REALITY 沿实际 TCP TLS 消费路径接入，
  各协议和 XHTTP 两腿的组合门禁见出站契约；不把公共字段推导成所有载体均可使用。
- `dns.listen` 在 `dns.enable: true` 时提供独立 UDP/TCP DNS 监听；`allow-lan: false` 时非回环地址自动收敛到 `127.0.0.1:PORT`，端口小于 1024 时自动绑定其他大于 1024 的空闲端口；内部上游指向自身 `dns.listen` 时在进程内自动短路，避免回环与 Fake-IP 泄漏。DoQ、DoH/H3、prefer-h3、ECS、上游类型过滤、TLS 验证参数、
  DoT 独立禁用复用、LRU/ARC 与显式 system/DHCP 上游已支持，
  来源发现和物理绑定的可用平台及参考差异以 DNS 契约为准。
  DoH 使用 GET、URL Basic 与实际 H3/H2/H1；详细解析角色、缓存、预算与过滤行为见 [DNS 契约](tun-icmp-dns.md)。
- Provider/group 名称筛选、改名和 DOMAIN-REGEX 使用有界的常用复杂表达式子集，
  支持 lookahead、定长 lookbehind、数字/ASCII 命名 backreference 与两种命名拼写。
  混合捕获按 .NET 的未命名优先、命名随后编号，匹配与名称替换使用同一编号；
  普通表达式保留 Rust regex 快速路径。不支持重复命名、显式数字组、递归、条件/平衡组或
  完整 .NET 方言。编译、执行和输出预算保持；GeoSite regex 的现有线性语义不扩展。
- gRPC 三协议共用选项和节点连接池。负 ping-interval 明确拒绝，不复制固定参考
  HTTP/2 客户端的立即重复 PING；超出本机可表示期限的正秒数也明确拒绝，不复制 Duration 溢出。
- 出站 mTLS 的文件身份由既有资源工作器检查，整对校验后供新物理连接使用；旧连接可继续，
  更新不重建代理图或重置健康状态。活跃文件对的已发布 PEM 输入合计最多 8 MiB，超限或失败保旧；
  内联身份与业务 HTTP/MITM CA 固定，详见 [TLS 身份](tls-client-fingerprint.md)。
- 订阅元信息只在成功候选或合法 304 后发布，失败响应或坏候选保留旧值；
  与 Mihomo 在读取响应头时更新的时点不同。数值仅接受有限且可表示的十进制数，
  不保留非有限/溢出浮点转换的参考行为。
- URI 转换接受 SIP003 的 obfs、v2ray-plugin 参数，不把插件 URI 参数通透转为 YAML。空 host 沿严格插件的默认值，
  WebSocket TLS 仅由明确的 `tls` 标记启用。URI 转换仍受支持的节点和协议版本范围限制；HTTPS URI 节点默认校验证书，不复制参考
  转换器的隐式跳过校验。Provider 缓存按精确 URL 与实际 header/UA 摘要隔离，
  GeoData 按精确 URL 摘要隔离；凭据不写入来源元数据或 Debug。
- WireGuard 使用标准用户态单/多 peer、最长前缀选择、reserved（数组或 Base64）、节点远端 DNS 与按需端点更新；
  每个本地地址族最多一个地址，MTU 至少1280。无 peers 时顶层 allowed-ips 与参考一致地忽略。
  peer 仅在实际使用时解析/建链；Mihomo 在节点初始化时解析所有 peer。
- `mptcp` 是物理 TCP 首跳的可选能力，不改变协议报文。仅 Linux 的宿主管理、无
  protector、显式/自动接口、专用 DNS binding 或源 IP 约束路径尝试；其余路径使用普通
  受控 TCP，保留原保护与绑定的失败关闭。本机/对端不支持时允许 TCP 回退；
  系统路径管理器、额外子流与出口网络配置仍归宿主，不将初始 socket 绑定推导为全部子流受控。
  这比 Mihomo 的统一 MPTCP 开关更保守；原生 UDP/QUIC 不消费该字段。
- `smux.brutal-opts.enabled/up/down` 的远端协商不限定客户端平台，要求对端实际启用
  TCP Brutal；本地模块缺失不否定有效远端协商。Linux 仅对可确认独占的直连物理
  TCP 尝试本地设置，不解包代理 hop、共享 H2/gRPC、XHTTP 多腿或 QUIC 的逻辑流，
  `mptcp: true` 同样不设置本地 Brutal。Core 不加载模块或修改系统规则；单会话与
  退役等待保持有界，详见 [sing-mux 契约](xhttp.md#通用-sing-mux)。
- VLESS `packet-encoding` 省略、`xudp` 或 `none` 均使用 XUDP；`packetaddr` / `packet` 保留逐包 IP 地址编码，Vision 可使用 `none`。
- Hysteria2/TUIC 的业务 UDP 始终可用；节点 `udp` 可省略或填 true/false，均不禁用它，组 `disable-udp` 仍生效。
- 节点 UDP 能力按 [出站契约](outbounds.md) 声明；rule 模式跳过不支持 UDP 的目标，继续匹配后续规则。
  global 模式和显式 DNS 出口不执行此跳过。负载均衡组按其声明能力参与规则匹配，实际选中成员仍须支持 UDP。
- 未启用 mixed-port 或 TUN 时仍可运行 Controller 和资源任务。Controller 接受通配 IP、localhost 和空 host；secret 可选，见 [Controller API](controller-api.md)。
  CORS 按 origins/预检/私网字段处理；HTTP 与 HTTPS H2/H1 共用 handler 与 Bearer，支持服务端证书文件更新和五种客户端认证模式。
  /dns/query 查询真实上游；连接表按 UDP 目标流管理，memory 返回当前进程 resident bytes，平台口径不同。
- fake-IP TTL 最小一秒；映射生命周期独立于 TTL。本地选择和映射存储不保证与 Mihomo 数据库互读。
- DNS、fake-IP 与嗅探的 classical selector 对完整 AND/OR/NOT 求值；参考只提供域名或目标 IP，
  其余元数据沿零值 TCP/HTTP、端口0、空入口名和未知身份，不伪造业务来源、53端口或进程身份。
  selector 不发起额外地址解析或进程扫描，仍共用原决策预算。业务 IN-NAME 使用固定的
  DEFAULT-TUN/DEFAULT-MIXED，内部请求没有业务入口名，不新增 listeners。
- Apple、Android、Windows UWP 的网络设置、权限和 App 生命周期仍归宿主。Windows Wintun 使用外置 DLL。
  借用 Unix fd 只复制并保留原描述符。Linux 自建 TUN 可按输入接口捕获本机和已送到网关的转发流量。
  客户端下一跳、转发、DHCP、RA、防火墙和 NAT 由宿主及网络配置管理。捕获范围与恢复见 [TUN 契约](tun-platform.md#linux-捕获范围)。
  六类进程规则与 find-process-mode 按真实可获取的本机身份工作，UID 仅 Linux/Android；
  不复制 port-only、跨 namespace 或任一同 UID 进程的弱归属推断。权限、预算或平台无法证明时未知，
  不提权。Android 可通过[宿主回调](invoke-api.md#android-protect)确认来源 UID；
  回调返回已确认 UID 或 Unknown 时直接采纳结果、不再扫描 `/proc`，仅回调不可用时回退 `/proc`。
  范围和扫描预算见配置契约。

平台编译、内存回归、CLI 对照诊断、协议互通和压力测试是不同的验证层次，见
[验收边界](acceptance.md)。任一层通过都不代表所有字段取值、组合、平台或真机行为已验证。

QUIC 使用官方 Quinn 固定 Middle 接收窗口：每流为 max(initial, min(maximum, 4 MiB))，
连接为 initial，不复现 Mihomo 的自适应窗口。initial>max 保留初值，max 大于 VarInt clamp，
无法编码的 initial 明确拒绝；credit 通告沿 Quinn 原生实现。
HY2 默认每流 64 KiB、连接 initial 4 MiB，优先多流公平性与接收驻留；
较高 RTT 的单流可显式增大窗口，配置不按这些默认值钳位。
HY2 正 handshake-timeout 的共享建链由节点持有，单次调用退出不会提前销毁它；
每个等待调用仍受自己的期限约束，失败与 Stop 等待驱动清理。TUIC max-open-streams=1 接受但实际不能取得业务所有权；
frame 无法容纳 TUIC 头时可解析，业务 UDP 发送失败，不额外拒绝TCP配置。支持模式的互通与窗口增大后的 RSS/吞吐/UDP loss 不由
这些内存 fixture 证明，由最终 CLI/container 对照分别记录。

Provider override 表达式的 upcase/downcase 使用 Rust 标准 Unicode 全映射，可能产生多个字符；
输出、取消和计算预算保持。它不固定到 Go 的 Unicode 15 单字符映射，也不改变 IDNA 域名处理。
