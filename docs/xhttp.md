# XHTTP 与通用 sing-mux

XHTTP 和 sing-mux 忽略未知 YAML 字段。已支持字段仍校验类型、取值与组合，在网络 IO 前拒绝无效配置。
REALITY、JLS、ECH 的身份规则见 [VLESS](vless.md)，实际验证边界见[验收说明](acceptance.md)。

## HTTP 版本和连接模式

`network: xhttp` 使用现有 Dialer、上游图、保护接口与 SecurityClient，不另建系统解析器或裸 socket。`alpn: [http/1.1]` 选择 H1；空列表、`[h2]` 或包含 H1/H2 的列表选择 H2；只有独占 `[h3]` 选择 H3。不会静默降级 HTTP 版本。

H1/H2 可使用明文、标准 TLS 1.3、REALITY（经典默认、显式混合模式）、JLS 或 ShadowTLS v3。H3 使用官方 h3/h3-quinn 与 Quinn，必须使用标准 TLS 1.3，不允许同腿明文、REALITY、JLS 或 ShadowTLS。QUIC 收发走受控数据报，上游任一方向有效预算小于 1200 字节即拒绝，不绕开代理、protect 或接口绑定；发送从 1200 字节起探测 MTU，探测上限受发送预算约束，接收广告独立使用实际接收预算。

`xhttp-opts.mode` 接受 `auto`（省略或空串默认）、`packet-up`、`stream-up`、`stream-one`。auto 在 REALITY 无下载配置时选择 stream-one，有下载配置时选择 stream-up，其余选择 packet-up。stream-one 是一条双工 POST，不允许 `download-settings`；其余模式以同一会话 ID 关联上传与下载。`path` 省略或空串默认 `/`，`host` 显式非空优先，否则使用该腿 servername/server；IPv6 authority 使用方括号。主腿与下载腿的 host 均禁止 userinfo（`@`）。

Windows 的 TUN 直接选中 VLESS XHTTP/H2 `stream-one` 时，上行 TCP 中继缓冲最高为 16 KiB，并受 XHTTP 上传块上限约束。此路径要求未配置 sing-mux 或 `dialer-proxy`，且 VLESS Encryption 关闭。下行 TCP 中继缓冲为 4 KiB。

## 请求字段

区间字段接受字符串 `"N"` 或 `"N-M"`；`x-padding-bytes`、`uplink-chunk-size`、`sc-max-each-post-bytes`、`sc-min-posts-interval-ms` 以及 `reuse-settings` 中的各区间字段还接受 YAML 整数与显式 `null`（按省略处理），使用相同的范围与配套校验。空串或纯空白使用字段默认，字符串中的数字及区间两端允许外围空白和正号。所有字段均拒绝浮点数、布尔值、负数、倒置区间或溢出。每次采样保持在闭区间内。

| 字段 | 默认及约束 |
| --- | --- |
| `headers` | 字符串 map；最多 100 项 / 8 KiB。禁止 Host、定界/逐跳头、CRLF、大小写重复及与生成字段冲突。值不进入 Debug |
| `no-grpc-header` | false；true 关闭流式请求的 application/grpc，packet-up 不接受 true |
| `x-padding-bytes` | `"100-1000"`，0–4096；`"0"` 或 `0` 关闭填充 |
| `x-padding-obfs-mode` | false：固定 Referer 中的 `x_padding`、queryInHeader、repeat-x |
| `x-padding-placement` | 混淆开启时必填：queryInHeader/header/query/cookie |
| `x-padding-key` | 混淆 queryInHeader/query/cookie 时必填；header 不使用此字段 |
| `x-padding-header` | 混淆 header/queryInHeader 时必填合法头名；其他位置不使用 |
| `x-padding-method` | repeat-x；开启混淆后也可 tokenish，按 HPACK 编码后的长度生成 |
| `uplink-http-method` | 默认 POST，接受合法的自定义 HTTP method token；GET 下载与 OPTIONS 预检不能用于上传 |
| `session-placement` / `session-key` | path（不填写 key）；header 默认 X-Session，query/cookie 默认 x_session |
| `session-table` | 空：32 字符随机 hex；uuid：标准 UUID v4；或预定义/自定义去重 ASCII 字符表 |
| `session-length` | 字符表模式默认 `"16-32"`，1–128；全部长度构成的命名空间至少 2^31。空表/uuid 不接受显式长度 |
| `seq-placement` / `seq-key` | 仅 packet-up；path，或 header 默认 X-Seq、query/cookie 默认 x_seq |
| `uplink-data-placement` | body，auto 归一 body；header/cookie 仅用于 packet-up |
| `uplink-data-key` | header/cookie payload 必填，body 不接受 |
| `uplink-chunk-size` | header/cookie 默认 `"0"` 自适应；非零区间小于64归一到64，上限8192。自适应 header 3072–4096、cookie 2048–3072 |
| `sc-max-each-post-bytes` | packet-up，`"1000000"`，1–16 MiB；这是 POST 上限，不是预分配缓冲大小 |
| `sc-min-posts-interval-ms` | packet-up，`"30"`，0–60000 且最大值须为正；允许 `"0-N"`，不允许纯零 |

session/sequence 均支持 path/query/header/cookie。键使用至多 64 字节的 HTTP 安全 token，禁止互相冲突以及覆盖 padding、payload 或既有 query/header。字符表预定义值包括 `ALPHABET`、`Alphabet`、`alphabet`、`BASE36`、`base36`、`Base62`、`HEX`、`hex`、`number`。

路径遵循 Mihomo：session 或 sequence 任一放在 path 时补尾斜杠，否则保留显式路径。原生 Xray 的 handler 始终补尾斜杠；因此与 Xray 互通且两项均不在 path 时，须显式配置带尾斜杠的路径（例如 `/proxy/`）。这是对端路径配置差异，不通过修改 Vole 的默认规范化规则解决。

header/cookie payload 使用无填充 Base64URL，并按实际请求预算拆块；完整请求（URI、生成字段和自定义头）不超过 16 KiB / 128 项。业务数据按有界块处理，不把整个 POST 限额、对端声明或业务流读入无界 Vec。

H3 响应 HEADERS 的解码字段预算为 16 KiB，编码 payload 预算为其 1.5 倍（24 KiB），在帧声明长度到达时检查；SETTINGS payload 最多 256 字节，携带单个 varint 的控制帧为 1–8 字节。未知非 DATA 帧也受 24 KiB 编码预算限制，超额提前拒绝，不等待完整 payload。这比 quiche 路径最多 16 MiB、流式跳过未知帧的范围更窄，以避免官方 h3 解码器累计整帧造成内存增长；DATA 仍增量交付，不受该整帧预算限制。

Quinn H3 接收适配层分别交付帧头和正文，不跨帧预读；至多保留一个原生接收块的剩余切片，
与原块共享内存。这使应用的读取进度持续约束 QUIC 接收额度，避免合并小 DATA 帧在解码层积压。

Android 上，VLESS UDP 关联独占外层 H2 连接时，每条物理连接为短 DATA 帧的管理开销预留最多 256 KiB 额度。应用消费帧后归还额度。每条连接和每条流的 DATA 接收窗口均为 128 KiB，连接内的流共用连接额度。空 DATA 帧另受独立上限约束。

Android 上，缺省配置为每条 VLESS UDP 关联分配独立的外层 H3 连接。关联内的目的地址继续共用该连接，独立下载腿按同一规则分配。每条关联的长响应流可使用该连接已有的 128 KiB 总接收信用。常规共享载体每流仍为 64 KiB。业务 TCP 仍共享活动载体，显式 `reuse-settings` 决定相应腿的复用方式。
允许 UDP 的 sing-mux 将多条业务流放入同一条 H3 响应流。Android 在该接收腿使用合计 512 KiB 的 QUIC 接收额度，所有内层业务流共用。独立下载腿优先承担接收，显式 `reuse-settings` 使用配置对应的常规载体策略。

packet-up 在发送间隔内聚合小块写入，而不是把每个 write 变成一个 POST。最多保留一个批次，包括 HTTP 正在发送的正文；H1 与普通 H3 单响应路径每批最多 48 KiB，H2 每批最多 64 KiB，下述共享 H3 多响应路径每批最多 128 KiB，均与本连接采样的 POST 上限取较小值。普通路径在 POST 在途时向写入方施加背压，不另外积累下一批；头部 payload 仍按请求预算拆分。write 完成只表示数据已进入有界缓冲，flush 等待对应 POST 确认；计时器无需调用方再次读写即可发送。shutdown 立即尝试 flush 未发送批次，卡住的 POST 仍受一秒上限控制。计时器/上传任务归节点所有，Stop 同步等待。

批次缓冲按需扩容，分配容量也受该批次上限约束，避免不规则帧尺寸使倍增扩容超过预算；writer 不预分配完整批次。普通路径在 POST 确认后复用已独占的正文 backing；HTTP 尚持有引用时释放本地引用，不为回收再复制正文。每个 writer 至多保留这一批缓冲，逻辑连接关闭时释放。H3 的批次 backing 上限不等于进程 RSS 增量；HTTP/QUIC 编码及发送窗口可能同时持有其它有界数据。

节点创建时，实际载体声明写入是否可以自行推进，以及上传是否为 Packet-up 或单腿 H3 Packet-up Body。sing-mux 按该能力和自身的协议、padding 与流量设置选择自主写入、合并 flush 和独立 UDP 通道。VLESS 的 XUDP 与 packetaddr 写入使用同一份载体能力。加密写入器保留自己的最终 flush。

h2mux 接收信用为每流 128 KiB、每连接 1 MiB，帧上限 16 KiB。共享 H3 PacketUp 载体的连接信用为 1.5 MiB。Windows TUN 的单连接 h2mux 满足下述专项调参条件后，该连接使用 3 MiB 总接收信用，每流初始接收信用为 192 KiB，本地 H2 发送缓冲每流最多 64 KiB。12 条流各占满接收额度时，连接还可向其他流交付 768 KiB。其他 h2mux 载体的每流发送缓冲为 16 KiB。连接信用由多个流共享，按实际消耗归还。业务 HTTP/2 和普通 gRPC 使用各自的窗口。满足同一专项条件的 Windows TUN UDP 流按需直接读入逐包地址解析缓冲，每次最多读取一个 16 KiB H2 DATA 帧。短读立即交付，跨次接收保留未完成记录。

Windows UWP TUN 可从已建立的 sing-mux 连接取得同源业务复用资格。单腿 H3 Body 使用固定标准 TLS 身份和隐式连接池时，驱动记录实际 IPv4 对端及接口代际；底层本身支持 WinRT 绑定同源复用的普通 TCP／流式载体在建链时绑定其路由与安全身份代际。每次复用按池的流数和连接数策略选取载体，并核对当前内层路由证明与协议本身的准入。h2mux 核对 H2 流额度，smux 核对流标识与仍在工作的写端，yamux 核对可用流配额与驱动。两者的建流命令队列满时，已选连接在原握手截止时间内等候空位。路由撤销或载体关闭时收回资格。H2 接收信用、Packet-up 应答重叠和 UDP 发送额度沿用各自的传输条件。

h2mux 的专项参数另要求 `max-connections: 1`、无 padding、Brutal、MPTCP 或链式上游，且 `only-tcp: false`（覆盖单腿 H3 Packet-up Body 与 VLESS 普通 TCP 绑定载体）。使用默认聚合间隔时，写入一批的首字节和达到提前提交阈值时分别通知 POST 发送任务，部分批次由计时器提交。符合原站复用条件的其他连接数配置使用原有流控和批次参数。

无 Encryption、无显式下载、无 padding 且 `only-tcp: false` 的 VLESS h2mux／yamux，H3 PacketUp 的 body/auto 上传可持有两个有序响应槽。仅使用一个最多 128 KiB 的正文工作区，真实发送 FIN 和最后正文引用释放后才复用。满足上述专项条件的 Windows h2mux 使用默认聚合间隔时可持有三个有序响应槽，并可在等待应答时填充已归还的同一个工作区。槽满时暂停提交新 POST，乱序到达的响应也占一个槽，直到前面的响应完成。按顺序收到 200 及读完最多 16 KiB 的响应体后确认连续前缀。错误取消未完成的上传，Stop 等待所有者退出。

Windows TUN 的直连 VLESS XUDP 使用单腿 H3 Packet-up Body、默认发送间隔和隐式复用时，串行写入在等上次 POST 应答期间遇到背压，下一批从重新接收的首字节起计时 10 ms。48 KiB 满批和 shutdown 可立即提交。空闲期间没有写入受阻时，沿用上次 POST 开始时间。flush 仍须收到真实应答。

macOS、iOS、tvOS 的 TUN XUDP 通过直连 VLESS 节点的 H3 PacketUp body/auto 上传时，也可使用两个有序响应槽。此路径要求无 VLESS Encryption、sing-mux、独立下载腿或显式复用设置，沿用单个最多 48 KiB 的正文工作区和 10 ms 默认聚合间隔。显式间隔照常生效，原物理载体池和 QUIC 发送预算保持。

合格 h2mux 的发送留存从 64 KiB 起，在同一物理连接成功写入并 flush 首个 mux UDP 请求的元数据后升至 256 KiB。合格 yamux 固定为 128 KiB。预算资格在工厂发布前固定，不同资格使用独立池。

合格 Smux v1（同样无 Encryption、无显式下载、enabled、无 padding、only-tcp=false）
只共享上述 H3 packet-up body/auto 双响应 geometry：唯一 128 KiB 正文、两个有序响应槽，
省略间隔时使用 2 ms。Smux physical 仍为 64 KiB 发送留存，无 UDP 升档 control；
不借用 Yamux 的 128 KiB 或 h2mux 的 256 KiB 资格。首 UDP、显式 flush、FIN、
取消偏移与节点 Stop 保持真实屏障，其它版本、模式和排除条件保持原路径。

body/auto 模式的 POST 共享已冻结批次的不可变 backing，不额外复制一份业务负载；
发送任务和批次所有者分别释放引用，头部/cookie 模式继续使用有界编码。
H1 编码保留正文 backing，不将整批正文再次拼入头部写缓冲；每次向所供应 IO 提供的正文片段最多 16 KiB，避免一次提交整批正文使 TLS 同时缓冲多个记录，
并保留原有 flush 确认与 Stop 屏障。
H1 请求命令队列以指针槽持有完整请求，避免底层分块队列为空槽预留整个请求对象；
逻辑队列容量、请求顺序、正文共享及取消/Stop 所有权保持不变。

省略或留空间隔时，普通路径的部分批次使用 10 ms 聚合，上述共享 H3 双响应路径使用 2 ms。
Linux 或 Apple TUN 建立的 H2Mux 会话取得实际 VLESS H3 PacketUp Body 载体的 capture 且未启用 Brutal 时，
部分批次使用 1 ms。该载体资格要求无独立下载腿、VLESS Encryption、padding 和 only-tcp。
Windows TUN 的单连接 h2mux 在实际 H3 请求通道核验通过后，默认最多等 1 ms 聚合上传。累积到 64 KiB 或达到更小的配置容量时即可提交。如果发送任务尚未被调度，当前批次仍可继续填到原有的 128 KiB 上限。显式配置的间隔按原值执行。
达到对应批次上限后立即提交，正文仍只使用一个有界工作区。
显式配置的间隔与范围保持原值，满批仍遵守该间隔。
未满批次及显式间隔以 POST 发起时间计时，前次交换和空闲时间计入间隔。
空闲超过间隔后可立即发送新批次。底层准入和网络可能推迟发送，计时不代表线上首字节间隔。

## 独立下载腿

`download-settings` 缺省和 `{}` 不等价：存在即启用独立下载连接/池，但仍共用一次 VLESS 握手、会话 ID 和建链上下文。两腿必须汇聚到**同一个原生 XHTTP handler 的会话表**；两个独立 listener 不能构成共享会话。

可覆盖 `server/port/tls/servername/alpn/host/path/headers`、`client-fingerprint`、普通 TLS 的 `skip-cert-verify/name-cert-verify/fingerprint/certificate/private-key/ech-opts`、`reality-opts`、`jls-opts`、`shadow-tls-opts` 和 `reuse-settings`。

- 缺省叶字段继承主腿。headers 是整体替换，`{}` 清空；显式空 host 恢复下载认证名/server 推导。
- `skip-cert-verify: false` 必须覆盖主腿 true；空 name-cert-verify/fingerprint 清除对应 override/pin。
- `client-fingerprint` 缺省继承，显式名称覆盖，`none` / 空串清除。下载腿切到明文或 H3 前必须清除继承的已启用 profile；它不属于证书策略，不因切换 TLS/REALITY 自动清除。十值/八模板见 [TLS 指纹](tls-client-fingerprint.md)。
- certificate/private-key 必须配对替换或同时空串清除；PEM 与密钥匹配在 IO 前检查。
- reality-opts 缺省继承整个对象，未指定任何支持字段的对象（如 `{}`）清除；否则必须提供 public-key，short-id 缺省空、support-x25519mlkem768 缺省 false，不按叶合并旧对象。仅提供混合开关不等同空对象，仍须提供 public-key。null 拒绝。
- jls-opts 缺省继承整个身份，未指定 username/password 的对象（如 `{}`）清除；否则必须完整替换两项。同腿与 REALITY 和证书策略互斥，切换时须显式清除旧对象。JLS 仅 H1/H2，实际 TLS1.3，无恢复；完整约束见 [JLS](vless.md#jls)。
- shadow-tls-opts 缺省继承整个身份。空对象（包括仅含未知字段的对象）清除身份。启用时须完整提供 version 3 和非空 password。仅 H1/H2，与 REALITY/JLS/ECH 互斥；cover 证书策略和 mTLS 按下载腿重算，模式切换须显式清除冲突身份。
- ech-opts 缺省继承、对象整体替换，`{}` 清除。`enable: true` 使用非空静态 config 或节点 DNS 的 HTTPS key 5，静态优先；query-server-name 只覆盖查询名。按下载腿实际 TLS backend 从完整来源重选配置。仅标准 TLS，可用于 H1/H2/H3；切换到 REALITY/JLS/明文前必须显式清除继承的 ECH。失败不重拨或重放。
- 切换到明文或 REALITY 不会悄悄丢弃继承的证书策略；须显式清除冲突字段。每条腿独立重新校验最终安全配置。
- 独立地址/端口在实际建立物理连接时通过节点 resolver 分别解析；两腿共享原绝对期限和每个上游组的选择快照，下载失败不会另起超时预算或绕过原图。

## HTTP transport 复用

`reuse-settings` 缺省时，H1 和通用 H2 transport 构造保持独立物理连接；H3 只共享活动物理连接，每条最多承载 4 个活动逻辑租约。
VLESS packet-up 存在显式 download-settings、上传和下载均为 H2 与静态普通 TLS、JLS 或 REALITY 时，可按每腿的字面 IP、固定直接上游和固定物理出口证明共享活动连接。上传与显式下载腿各有独立池。

Windows WinRT VPN 的 VLESS XHTTP/H2 使用明文 H2 或固定的 TLS、REALITY、JLS 身份时，如果配置采用隐式复用且实际物理路由可验证，则默认共享节点内的活动 H2 连接。明文 H2 在配置的对端直接发送 H2 连接前言。三种请求模式均按各自的线格式开启新逻辑会话。独立下载使用各自的 H2 池，上下行须属于同一接口代际并核对各自的对端。Session Host 在建链及租用前后检查路由，路由失效时取消驱动。每条逻辑流仍发送独立的 VLESS 目标头。H1/H2 同源业务连接的准入与退役见[业务上游复用](http-processing.md#业务上游复用)。

WinRT TUN 直接选中标准 TLS、隐式复用的 H3 叶节点时，三种 H3 Body 模式都支持同一下游的同源业务连接复用。Stream-one 在一条专属 QUIC 连接的同一条 POST 流上双向传输，按固定路由代际退役。Stream-up 的上传 POST 和下载 GET 共享会话标识。单腿配置在同一条专属 H3 连接上开启两个流，独立下载配置在各自的 H3 连接上开启对应的流。缓存未命中时，Session Host 在已验证的固定 IPv4 源地址、接口和同链路路由上新建专属 QUIC 载体。配置独立下载腿时，上下行都须满足这些条件并属于同一物理接口代际。它们分别校验按方向绑定的对端和路由，并各自建立专属 QUIC 连接。业务连接关闭或接口代际失效时，两条载体均退役。

WinRT 单腿 H3 Packet-up Body 使用文件客户端证书时，同源业务连接还绑定已发布的证书与私钥代际。每次复用校验接口、对端和凭据代际，建链前后核对同一代际。完整的新凭据对发布后，后续请求使用新身份重新认证。轮换前已在传输的业务可以完成。

这些池均按节点和资源代隔离。Windows 的 REALITY/H2 stream-one 每条物理连接最多承载 12 个活动逻辑租约，其他隐式 H2 池上限为 4。两者均受对端 HTTP/2 SETTINGS 的并发上限约束。
REALITY 的公钥、short ID、SNI、指纹与混合密钥交换选项固定于各腿节点；新物理连接仍执行原生 REALITY 认证，不跨两腿或身份复用握手材料。
实际租约同时受对端 HTTP/2 并发 stream 额度约束；收到 GOAWAY 后新逻辑请求另建物理连接，现有流继续排空，不重放已发送正文。
域名、动态组/代理上游、文件客户端证书、动态 ECH、ShadowTLS、opaque protect、显式 DNS/source/interface binding 和请求 TCP-control 的逻辑建链不进入上述隐式 H2 载体池。Packet-up 复用仍要求固定物理出口、dual IP-version，并排除 Windows adapter binding 和非 Apple 平台的 `mptcp: true`。WinRT stream-one 还会校验地址族、端点转换和原拨号约束。
每次逻辑租约保留原路径预检：LazyDirect 使用字面端点 resolver，预解析 Direct 保留其端点而不新增 resolver 依赖，两者均保留 deadline/cancellation/地址族/IP4P 检查；Dialer 停机、节点 Stop、物理连接退役及原建链期限也覆盖等待池创建与命中活动连接的路径。mark、TFO、TLS 参数、HTTP 请求模板及队列预算保持原腿配置，不通过新默认 Dialer 重拨。
最后一个租约释放后立即移出候选池，并进入既有的有界传输收尾流程，不保留空闲候选。
这限制了并行连接的重复开销，不是全节点业务准入额度。
`{}` 启用显式复用池，使用下表默认值与有界空闲缓存。
下载配置缺省继承整个主腿 reuse 对象，显式对象整体替换，未填写项回到零，不逐字段继承。

| 字段 | 语义 |
| --- | --- |
| `max-concurrency` | 候选 transport 的并发挑选阈值，默认 `"0"` |
| `max-connections` | 优先扩到的候选数，默认 `"0"`；全部忙时仍可扩容，不是全节点硬上限 |
| `c-max-reuse-times` | 复用次数预算，默认 `"0"`；耗尽后不再分配新流 |
| `h-max-request-times` | 按领取 transport 扣减，默认 `"0"`；不按每个 packet-up POST 扣减 |
| `h-max-reusable-secs` | 按物理 transport 年龄退役，默认 `"0"`；活动逻辑流继续 |
| `h-keep-alive-period` | 整数秒；0 为 H2 45 秒 / H3 10 秒，负数禁用，正数指定周期；H1 仅接受 0 |

前五项接受 0–i32::MAX 的字符串区间。h-max-request-times 和 h-max-reusable-secs 只有最大值为零才禁用；例如 `"0-1"` 采样到零仍按零预算或立即到期处理。c-max-reuse-times 则与 Mihomo 一样，采样值为零即不启用该项限制。两腿池与计数独立。已建物理连接保持原上游选择；创建新连接时才使用当前选择。H1 仅复用完整结束的上传请求连接，不复用取消的下载 GET。节点空闲缓存有界；它不构成业务流数量额度。

Windows 的 VLESS XHTTP/H3 按腿启用 UDP 发送前缀，要求未配置显式 `reuse-settings`，使用字面单播对端和 DIRECT UDP 出站。首包沿用原有的源地址与接口绑定流程。之后从发送队列取当前已就绪的 FIFO 前缀，每次最多 8 包且合计不超过 16 KiB。连续等长报文（以及紧随其后的单个更短尾包）在原 socket 上经 Dialer 的 Winsock 分段发送（`UDP_SEND_MSG_SIZE`）提交，其他前缀沿用逐包发送。Winsock 明确拒绝分段功能且尚未提交报文时，该载体在原 socket 上按原顺序逐包发送。分段短完成或其他终止错误会关闭载体，避免重复交付。只有完整发送的连续前缀离队，后缀保留原顺序。接收与停止仍由同一个 QUIC 载体所有者负责。

## 通用 sing-mux

所有已启用的普通节点协议都接受 `smux`，字段为 enabled、protocol、max-connections、min-streams、max-streams、padding、only-tcp、statistic、brutal-opts。enabled 默认 false；protocol 缺省/空为 h2mux，也支持 smux v1/yamux。计数为带符号平台整数；负阈值禁用，两个正 max 字段同时配置时采用 max-connections 分支。padding、only-tcp、statistic 默认 false。Vision 与启用的 sing-mux 互斥。精简构建可独立启用 `sing-mux`，不要求 VLESS；未启用此 feature 时拒绝 enabled=true。

`smux.brutal-opts` 接受 `enabled/up/down`。enabled 默认 false；带宽默认为零，
裸数或纯数字字符串以 Mbps 为单位，也接受十进制 K/M/G/T 的 bps/Bps，b 表示位、
B 表示字节。速率转换检查整数溢出；不接受小数、负数或二进制单位。
开启后，每条新物理会话在业务准入前，沿同一个绝对建链期限完成一次 Mihomo
sing-mux 带宽协商；控制目标不进入业务路由、DNS 或连接表。down 告知服务端本端
接收带宽，远端拒绝、截断、无效回复或超时使本次物理会话失败，错误不包含远端消息。
本地是否安装 TCP Brutal 模块不影响远端协商。Linux 上，HTTP/SOCKS5、
VLESS/VMess 的 RAW 或 WS、Trojan 的 RAW 或 WS，以及不启用插件 mux 的 SS2022，
可在确认独占且直连的物理 TCP 上设置本地发送侧 Brutal，速率取 up 与服务端接收
带宽的较小值。保护、绑定与普通拨号路径相同，TFO 使用同一个受控 socket。
其它平台、MPTCP、dialer-proxy 的代理首跳、gRPC/XHTTP、共享池、多腿和 QUIC
路径只协商远端发送侧，不透传本地 socket 控制能力。

Core 不安装或加载内核模块，不修改全局拥塞控制与系统规则。模块缺失、本地
速率不适用或本地参数设置失败不把远端成功变成协商失败；参数设置失败会尝试
恢复原拥塞控制，恢复失败则终止该物理 socket，避免保留意外默认发送速率。
控制能力由物理 IO 所有者管理，关闭后立即失效，不复制 socket 或延长 Stop。

开启 Brutal 时，同一节点池同时只准入一条物理会话，不按 max-connections、
min-streams 或 max-streams 扩容。yamux 仍保留累计 64 流退役边界，协商控制流
也占一个流 ID；退役后等待既有租约全部释放，再为新请求建立会话，不并行复制
完整配置带宽。等待使用调用方原期限，可被 Stop 取消；现有业务与关闭语义保持。

`statistic: true` 在 Running Session 的连接注册表记录每条真实底层认证流，类型 Inner、
目标 sp.mux.sing-box.arpa:444，节点和 provider 名称共享不可变文本。复用流共用一条
Inner 记录。它的字节单独可见，不重复计入业务 uploadTotal/downloadTotal；Controller
关闭此记录会终止底层 I/O 和所有兄弟复用流。退出/Stop 同步回收 driver 与记录。

空闲物理会话优先复用；max-connections>0 分支按连接数量与 min-streams 扩容，否则按 max-streams 阈值复用。两个 max 字段字面值均为零时 min-streams 归一为 8；归一在负阈值禁用之前执行，不把该值解释为所有调度分支的硬额度。每节点和资源代际的池独立，单流关闭不关闭兄弟流，节点 Stop 才取消和等待所有自有驱动。

固定的无 Encryption、无显式下载腿的 VLESS H3 packet-up Body 载体，在启用无 padding、非 only-tcp、无 Brutal 的 smux v1 时，将 UDP 逻辑流放入独立的 Smux 会话候选域。TCP 保留原候选域；两域分别按同一 max-connections／min-streams／max-streams 阈值选择会话，各自串行建链，不让已有 TCP 会话的写入或 flush 占用 UDP 的 Smux writer。阈值仍不是全节点硬上限，取消退役中的旧 owner 可能短暂重叠。两域共用节点取消和任务所有者，Stop 关闭两域准入并等待全部驱动；没有新增公共配置或按目标增加物理会话。每个 source 的字面多目标 UDP 仍共享原逻辑 wire，首帧及显式 flush、FIN、正文与队列预算不变。底层 XHTTP H3 池、QUIC 连接和物理 UDP 可以继续共享，这不是物理网络隔离或进程内存上限保证。

物理建链、mux 请求元数据与 Brutal 控制协商沿用调用方的原绝对期限，复用不重置期限。
业务流在首个正长度 payload 写入被底层接受，或读取到合法成功状态后，结束 setup 计时；
因此纯上传可持续运行，不因对端尚未产生下行 HTTP headers 或 mux 状态而超时。
无业务首写时，首次读取与写入仍检查原期限；空 write、flush、shutdown 和空 read 不解除它。
期限结束前未建立的流关闭 IO 与租约；迟到状态不能复活。解除期限后仍完整校验状态，
拒绝、非法状态或截断照常失败；不改变单流关闭、兄弟流与节点 Stop 的所有权。

Apple 和 Linux 的 TUN 在单连接 Smux v1、TCP 与 UDP 分池时，可在已建立的 VLESS XHTTP/H3 PacketUp Body 载体上复用同源 HTTP 业务流。必须同时匹配实际物理对端、出口接口索引、存活的 H3 路径与 Smux 连接代次，并通过逻辑流准入。首次连接没有取得物理路径证明时，继续按普通方式打开逻辑流。

合格的 VLESS H3 PacketUp body/auto Smux 可将已排队的显式 flush 票据合并到同一次底层 flush。每批受 16 个命令和 64 KiB 双重上限约束，保留 FIN 和控制命令的优先级。各票据在底层完成后确认。

Smux v1 的单流 shutdown 先写入并 flush 已接受帧，再安排 FIN 并结束逻辑流。单批写帧受 16 个命令与 64 KiB 双重上限约束，共享单个有界写缓冲向底层一次提交，释放帧负载不增加第二队列。各物理连接的接收帧共用 4 MiB 分配预算，计入负载和管理费用。释放整帧即归还预算，本地关闭立即释放排队数据，远端 FIN 在已收 DATA 排空后返回 EOF。读写调度分轮处理，队列容量受同一预算约束。Windows TUN 单连接且无 padding、Brutal 的 smux UDP 流同时启用最多 16 KiB 按需读缓冲与不超过默认 TUN MTU（1500 字节）的写帧复用。

无 Encryption 和 sing-mux padding 的 VLESS XHTTP Smux DATA 在完整交给自主驱动的底层 I/O 后返回。显式 flush 等待实际底层 flush，首 UDP 帧在建链期限内完成 setup flush，后续完整帧由 XHTTP 任务推进。

最多仍保留一个待写 UDP 帧；取消后的偏移、首帧期限和 Stop 屏障保持。
VLESS 的 PacketUp XHTTP、无 VLESS Encryption 且无 sing-mux padding 时，h2mux
普通 DATA 先申请既有 h2 容量，实际移交 Connection 驱动后返回；不逐帧等待 POST 确认。
每个逻辑写端以固定确认状态合并进度，每次物理 flush 前至多登记一次；不按 DATA 分配
oneshot，也不增加 payload 队列。显式 flush、元数据与首 UDP 帧仍等待真实底层 flush；
后续 UDP 尾帧无需额外 write 即可推进。其它 h2mux 和普通 gRPC/legacy H2/CONNECT 保持原行为。
Android 及 Linux TUN 上通过实际共享 H3 PacketUp 发送 H2Mux UDP 时，同一逻辑连接中已就绪的数据报可合并写入 H2。Linux 仅在未开启 Brutal 的自主写入路径启用，保留空闲帧复用。一条连接最多保留 16 KiB 待发送字节和一个 16 KiB 正在写入的批次。单个数据报可直接推进，显式 flush 等待相应字节抵达底层确认边界。关闭上传保留对端读取，节点 Stop 等待写入任务退出。
Linux TUN UDP 使用实际建立的 VLESS H3 PacketUp Body h2mux 载体时，可复用容量不超过默认 TUN MTU
（1500 字节）的已发送帧缓冲。此范围要求无独立下载腿、VLESS Encryption、padding、only-tcp 和 Brutal。
较大的帧照常发送并释放缓冲。
每条流仍只有一个待写帧，部分写入偏移、首帧实际 flush 和取消语义保持。
该私有路径在底层实际写出字节、但强 flush 尚待完成时，主动再调度一次已有的 H2 驱动，
使已排队 DATA 继续填充同一有界 PacketUp 批次。没有新写入进度便不重复唤醒，
也不提前完成 flush 确认；显式 flush、FIN 与 Stop 仍遵守原屏障。
私有 h2mux 在 codec 排空且底层 flush 挂起时保留当时的确认水位。旧前缀确认与后续 DATA 分别等待各自的实际 flush。有显式或强确认等待时，额外实际写入达到 128 KiB 后暂停，直到底层通知可推进。
刷新已接纳的前缀时保留正在等待额度的下一次写入。部分写入返回时交还未接纳尾部的额度，关闭上传时撤回尚未满足的额度请求。
h2mux 和 yamux 关闭上传后保留读取与租约，允许对端继续发送尾部；h2mux 的上传
数据须到达上游 IO 的 flush 边界再发送 END_STREAM。节点 Stop 或 Drop 可取消待写，
不承诺异常终止交付。

yamux 的内部资源边界是单物理连接累计分配 64 个流后退役；旧流继续，新请求另建连接，空闲即回收。该边界避免逻辑取消与库内 reset 回收不同步时误关兄弟流，不是全节点额度，详见 [资源策略](runtime-resource-policy.md)。

业务 HTTP 可在完整内层静态身份有效且包装器仍存活时保留已建立的 mux 逻辑 TCP，继续持有原 lease。空闲 HTTP 缓存仍属于活动流，可能延后 Brutal／yamux 退役等待；原期限、单会话限制和 Stop 屏障保持，详见 [HTTP 处理](http-processing.md)。

Apple TUN 的单连接 h2mux 可复用已有载体上的同源业务 HTTP 逻辑 TCP。此路径要求普通
VLESS/TCP/TLS、固定 TLS 身份、直连字面 IPv4、显式物理接口绑定、无 VLESS Encryption
或 Vision、无 padding，并且允许 UDP。只有实际设置并读回物理接口绑定的载体才可复用。
每次尝试均检查当前对端、接口索引与连接代次。复用计划不会新建物理载体，原 Brutal 协商、
流控、队列和 Stop 边界继续适用。

同一 UDP 来源、相同具体节点且目标 IP 无需还原时，多个目标共享一条逐包地址 mux 流；
Controller 仍逐目标记录与关闭业务连接。域名、fake-IP 和 QUIC 目标覆盖继续使用独立流，
避免响应地址歧义。发送至多保留一个受报文预算约束的帧及其写入进度，取消不会丢失
已提交的前缀；下一次发送或接收先完成该帧与所需的 flush，再处理新报文。首帧仍受原建链
期限约束，取消不会延长期限；实际 I/O 错误、超时与节点 Stop 终止该逻辑 UDP 流。
显式关闭丢弃未完成帧并释放 IO，不额外等待发送；接收侧继续增量解析并保留取消进度。

sing-mux 的外层是底层协议的普通 TCP 到 `sp.mux.sing-box.arpa:444`，VLESS 使用 CommandTCP。对端必须提供 sing-mux 解码；普通 HTTP/SOCKS5 服务器不会自动解码，接受包装配置不等于默认服务器互通。only-tcp=false 时 UDP 使用 mux 的逐包地址格式，经受控解析处理域名，并提供有效 UDP 能力，即使底层 `udp: false`；true 时原样委托底层 UDP，保留其能力、编码、会话和预算。组 disable-udp 仍限制业务。padding 覆盖握手及最初 16 个物理写入帧；接收增量解析和丢弃 padding，不按声明长度无限分配。

## 关闭、安全与验收边界

XHTTP 关闭整条逻辑连接：shutdown 先尝试送完已接受的上传，再取消下载，
所有模式的待决上传最多等待一秒；超时或节点 Stop 可以取消，异常终止不承诺交付。
H1/H2 流式 flush 等待已接受的 payload 到达所供应 IO 的 flush 边界；H3 stream-one / stream-up
flush 等待上传任务写入 QUIC。packet-up flush 等每批 POST 的成功响应与有界响应 body 结束。
shutdown 提交上传 FIN 后释放物理连接租约，不提供逐请求的远端 ACK 屏障。
这些等待不依赖下载响应。需要完整回复的应用必须在关闭前读完；不承诺 TCP 半关闭
后继续收到尾包。复用只延长物理 transport 生命周期，不改变单个逻辑连接的关闭范围。

H3 的 QUIC 驱动、数据报适配器和后台任务归节点所有。物理连接退役立即停止新请求准入，
在既有一秒关闭预算内继续发送和接收，再关闭并 join 内部任务与上游 IO；这段传输收尾
不构成远端 ACK 屏障。未完成的上传取消会 reset 当前请求，已提交 FIN 的发送不因此 reset，
兄弟流继续。shutdown 返回不代表物理驱动已退出；Stop 返回以任务回收为准，不把 Drop 或等待时间当作完成证明。

对端、拓扑和平台证据见[测试隔离](testing-isolation.md)及[验收边界](acceptance.md)。

业务 HTTP 保留同一已建逻辑 TCP 流与本章的 XHTTP 物理 transport 池不同。静态业务资格检查真实上传及下载每一腿的版本、security、path 和 owner 取消；H3 不能借用父 connector 的 TCP 证明。业务 HTTP 资格与物理 transport 池分别判断，不能由业务资格替代 packet-up／stream-up／stream-one 的原条件。Apple 平台的 `mptcp: true` 普通 TCP 标记例外也适用于私有 active-H2-pair 的每腿静态路径证明；其余资格、池及额度不变。逻辑流的发送／关闭合同和显式 reuse-settings 保持。

Apple TUN 的 VLESS XHTTP/H1/H2 可在每个配置腿都使用独占载体、固定 IPv4 直连对端和固定物理接口时复用业务 HTTP 逻辑流。支持明文、固定标准 TLS、REALITY 和固定 JLS 身份。标准 TLS 的文件客户端证书和动态 ECH、显式复用设置或活动载体池不符合此路径。新逻辑流所需的每条物理连接均验证自己的接口绑定。配置独立下载腿时，两腿保持并行建链，共用原绝对建链期限。

Apple TUN 和启用接口自动探测的 Linux 自建 TUN 也可复用 VLESS XHTTP/H3 `packet-up` Body 的业务 HTTP 逻辑流，包括归一到该模式的 `auto`。Linux 也支持 `stream-up` 与 `stream-one`。上传与独立下载腿均要求 H3、固定标准 TLS 身份、字面 IPv4 直连对端和当前物理接口索引，且无显式 `reuse-settings`。此路径不启用 sing-mux 或 VLESS Encryption。新建业务流时，两腿在同一绝对期限内并行创建各自独占的 QUIC 连接，Apple 的每个物理 UDP socket 设置并读回 `IP_BOUND_IF`，Linux 保留防环标记并在 `SO_BINDTODEVICE` 绑定前后核对接口索引。普通代理 TCP 和业务 UDP 沿用原有 H3 载体池策略。

WinRT 的同源 HTTP 业务流使用路由已验证的专属 H3 连接时，隐式间隔的 `packet-up` Body 最多可等待两个有序 POST 应答。部分填充的正文默认按 2 ms 间隔提交，填满后可立即提交。两个应答均在等待时，写端可预填已归还的同一个正文缓冲。单个缓冲按需增长至 80 KiB，可以容纳一次 64 KiB 业务写入及其记录头，配置的较小上限优先。专属 Quinn 连接的本地发送窗口至少容纳这个正文和 16 KiB 请求头，最大为 96 KiB。前序应答完成后才可提交下一次 POST。先到达的后续应答必须等待前序确认才能完成 flush。显式配置的 POST 间隔继续按配置执行。
