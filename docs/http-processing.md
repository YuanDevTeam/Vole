# HTTP 处理

独立 HTTP 配置作用于 TUN 和 mixed-port 的业务 TCP。Core 的 DNS、provider、GeoData、节点握手及 Controller 不进入业务重写。主代理配置仍使用 Mihomo YAML。

SOCKS5 CONNECT、普通 HTTP 代理请求、HTTP CONNECT 和 TUN TCP 使用同一处理实现。
明文候选端口从正则规则中可匹配的明文端口得出（默认包含 80 及显式 `:PORT`），解析请求后按原始规范化 URL 匹配。普通 HTTP 代理请求始终按明文处理。SOCKS5/CONNECT 的候选流先确认代理握手，再读取业务数据。未识别或未获 MITM 授权时，已读字节完整回放后继续嗅探/选路。连接沿固定 HTTP 资源代际执行，原始入口类型和认证身份不变。UDP/QUIC 只参与 H3 回退识别，正文处理走 TCP 上的 HTTP。

主配置 sniffer 与独立 HTTP 处理分别准入。关闭 sniffer、协议端口不匹配或命中其排除项，
不会自动关闭已显式授权的 HTTP rewrite/MITM；嗅探得到域名也不能扩大 MITM 授权。
普通 HTTP 每请求重新检查端口、执行规则并选路；离开处理端口时退役该下游此前保留的处理上游。

明文 H1 在改写前对原始 authority 复用主配置的嗅探准入、HTTP 端口、force/skip 与目标覆盖策略；关闭或排除时不隐式补域名，`override-destination: false` 只提供选路提示并保留已选 IP，HTTPS 仍沿固定 SNI 和逐 authority 授权。

## 插件 YAML

CLI 与宿主应用提交同一份插件原文。单份用 `httpConfigYaml`，多份用有序的 `httpConfigYamls`，CLI 可重复传 `-http-config`；宿主本地托管安装使用 `httpPlugins`。宿主只提交本次启用的插件，Core 按插件、规则与脚本声明顺序执行。订阅下载、启停、原文及脚本缓存由宿主管理；Core 不对插件执行任何网络 I/O。本机开关、全局排除项与私密 CA 通过独立 `httpContext` 提供。

```yaml
name: Example API Rewrite
description: Block ad endpoints and annotate API responses
i18n:
  zh-CN:
    name: 示例 API 重写
    description: 拦截广告端点并标注 API 响应
mitm:
  - api.example.com:8443
  - +.cdn.example.com
rewrites:
  - match: '^https://api\.example\.com:8443/ads/'
    action: reject-dict
  - match: '^https://api\.example\.com:8443/old/(.*)$'
    action: '302'
    target: 'https://cdn.example.com/new/$1'
scripts:
  - name: annotate-response
    match: '^https://api\.example\.com:8443/v1/'
    type: response
    require-body: true
    argument: 'env=prod'
    timeout: 200
    source: |
      const headers = Object.assign({}, $response.headers, { "x-vole-rewrite": $argument });
      $done({ headers, body: $response.body });
```

- 顶层字段为可选的 `name`、`description`、`i18n`、`mitm`、`rewrites` 与 `scripts`；每份插件必须至少声明一条 `rewrites` 或 `scripts`。顶层与 `i18n` 语言项内的未知元数据字段忽略，但 `rewrites[]` 和 `scripts[]` 内部拒绝未知字段，避免拼写错误静默放宽匹配或跳过校验。
- 顶层 `name` 与 `description` 约定使用英文作为默认回落。`i18n` 接受最多 32 个语言项；每个标签最多 35 字节，按 [BCP 47 语法](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.1)校验、保留原始大小写并按 ASCII 忽略大小写判重（例如同时出现 `zh-CN` 与 `zh-cn` 会被拒绝）。`name` 限 256 字节（含非空白且无控制字符），`description` 限 2048 字节；显式设为 `null` 会导致校验失败。
- 最多 64 份插件，YAML 原文合计最多 1 MiB。每份插件最多 128 条 `mitm`（全候选合计最多 512 条）、最多 256 条 `rewrites`、最多 64 条 `scripts` 与最多 16 个去重 `script-url`。单份脚本源码上限 256 KiB，单插件脚本合计上限 1 MiB，全部插件脚本合计上限 3 MiB。此能力需要 `inbound-http` 构建功能。

## 声明式 URL 重写（`rewrites`）

`rewrites` 提供零虚拟机开销的快速 URL 动作，按声明顺序匹配原始规范化 URL（U0），首条命中即终止：

| `action` | 行为 | `target` |
| --- | --- | --- |
| `reject` | 本地返回空 403 | 禁止提供 |
| `reject-200` | 本地返回空 200 | 禁止提供 |
| `reject-dict` | 本地返回 200 `application/json` `{}` | 禁止提供 |
| `reject-array` | 本地返回 200 `application/json` `[]` | 禁止提供 |
| `302` | 本地返回 302 Found 重定向 | 必填绝对 HTTP(S) URL 模板 |
| `307` | 本地返回 307 Temporary Redirect 重定向 | 必填绝对 HTTP(S) URL 模板 |

- `match` 为 Rust `regex` 语法（最长 1024 字节，编译大小上限 256 KiB）。
- `302`/`307` 的 `target` 支持 `$0`、`$N`、`${N}`、`${name}` 与 `$$` 捕获展开；未知捕获在加载阶段拒绝。展开结果仅接受合法绝对 HTTP(S) URL（无 userinfo、fragment、端口 0、控制／空白字符或反斜杠），非法生成目标本地返回空 502。
- 本地响应（`reject-200`/`reject-dict`/`reject-array`）和重定向无需连接上游，也不读取请求正文或执行后续脚本。HEAD 只发响应头；客户端拒绝 identity 且需要发送非空实体时返回空 406；正文账本不足时返回空 503。

## HTTP JavaScript 脚本（`scripts`）

`scripts` 使用兼容 Surge/Loon/Stash 风格的同步 JavaScript 模型，各平台（包括 Apple、Android、Linux 与 Windows）统一由进程内 QuickJS-NG 引擎执行完整的 ES2023 语法。

每条脚本声明：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `name` | 否 | 可选脚本名（最长 128 字节，无控制字符），缺省为 `script-<index>` |
| `match` | 是 | 匹配原始规范化 URL（U0）的正则表达式 |
| `type` | 是 | `request`（请求阶段）或 `response`（响应阶段） |
| `require-body` | 否 | 默认 `false`；设为 `true` 时在限额内缓冲并解码消息正文 |
| `binary-mode` | 否 | 默认 `false`；仅当 `require-body: true` 时可设为 `true`，以 `Uint8Array` 交付正文 |
| `argument` | 否 | 可选字符串参数（最长 4 KiB，不含 NUL），注入为全局 `$argument` |
| `timeout` | 否 | 单次执行超时毫秒数，范围 `10..=1000`，默认 `200` |
| `source` | 与 `script-url` 二选一 | 内联 UTF-8 JavaScript 源码（最长 256 KiB） |
| `script-url` | 与 `source` 二选一 | 规范 `https://` 脚本地址（最长 2048 字节，无 userinfo/fragment/端口 0）。Core 不下载脚本，运行与严格校验时由宿主通过 `httpPlugins[].scripts` 传入缓存源码；`validateConfig` 可传 `allowMissingScripts: true` 仅做结构预览并报告 `missingScriptUrls` |

静态解析阶段使用 QuickJS-NG 的 compile-only 模式校验每份已提供的脚本语法，不执行用户代码。

### 运行时全局对象与 `$done` 契约

- `$request`：包含 `url`、`method`、`headers`（对象；同名多值头编码为字符串数组），以及在请求阶段 `require-body: true` 时提供 `body`（文本模式为 UTF-8 字符串，二进制模式为 `Uint8Array`）。
- `$response`（仅响应阶段）：包含 `status`、`statusCode`、`headers`，以及 `require-body: true` 时提供 `body`。
- `$argument`：规则声明的参数字符串（未声明时为空串）。
- 内置工具：`TextEncoder`、`TextDecoder`（UTF-8）、`btoa`、`atob`、`URL`、`URLSearchParams` 与 `console.{log,info,warn,error,debug}`（有界收集最多 32 条 / 8192 字符，在 `testHttp` 轨迹中返回）。不提供文件系统、网络、KV、定时器或 DOM API。
- `$done(value)`：
  - 未调用、`$done()` 或 `$done({})`：保留当前消息继续执行后续脚本。
  - `$done({ abort: true })`：立即中止当前 H1 交换或重置当前 H2 流。
  - 请求阶段 `$done({ response: { status?, headers?, body? } })`：生成本地模拟响应（状态默认 200，允许 200–599 且不含 206；`body` 支持字符串或 `Uint8Array`），跳过上游和响应阶段脚本。
  - 修改消息：请求阶段支持 `url`、`method`、`headers`、`body`；响应阶段支持 `status`（或 `statusCode`）、`headers`、`body`。`headers` 中单值用字符串、多值用字符串数组；协议控制字段（如 `Host`、`Content-Length`、`Transfer-Encoding`、`Content-Encoding`、`Connection` 及其提名字段、代理认证字段及 HTTP/2 伪头）由 Core 保护并管理。

### 执行语义、容错与预算

- 所有 `rewrites` 与 `scripts` 均按原始规范化 URL（U0）筛选。同一阶段内，先按顺序求值 `rewrites`，未终止则串行执行命中的 `scripts`；后续脚本读取前序脚本提交后的消息视图。
- 脚本跨 origin 修改请求 URL 时自动清理继承的 `Authorization`/`Cookie`（且该标记具有粘性，A→B→A 不会恢复原凭据或连接复用资格）。
- 每次脚本调用使用独立的 QuickJS-NG 运行时和上下文（8 MiB 堆上限、256 KiB 栈上限、关闭阻塞等待，并通过 VM 中断回调严格执行单脚本 `timeout`、1 秒阶段总时限与会话取消），调用返回前同步释放。
- 脚本抛出异常、超时或返回非法结果（如响应阶段修改 URL、请求阶段设置 status、非法状态码、204/205/304 附带非空正文、非法 URL 或请求头）时**fail-open**并回退该次调用，保留前序已提交状态，后续脚本继续执行。
- 正文收集与脚本输出共用 256 KiB 单份实体上限和 4 MiB 非等待正文工作区账本。只有命中 `require-body: true` 脚本的消息才会缓冲，其余保持原有流式转发。文本模式要求 UTF-8 且拒绝非 UTF-8 charset；`HEAD`、无正文状态、206/`Content-Range`、`CONNECT`、`Upgrade`、SSE、gRPC、multipart、带 trailer、不支持的编码或超限实体跳过正文收集（`require-body: false` 脚本仍可执行）。正文预算随实际输入、输出与发送切片持有至最后一次释放。

## 编译期诊断

启用非默认构建功能 `http-diagnostics` 后，可通过 [Invoke](invoke-api.md#gethttpdiagnostics仅-http-diagnostics-构建) 读取 HTTP、脚本与 TUN 的进程级计数。活动工作、累计量与峰值分开解释。通过真实 Stop 和 owner 退出后的静止快照核对资源释放。`quickjsEngineEntered` 记录 QuickJS-NG 引擎调用入口。

## 选择性 HTTPS

每个插件通过顶层 `mitm` 列表声明自身的 HTTPS 拦截范围，条目格式为 `<clash-domain>[:<port>]`（省略端口时默认 443），使用与主配置一致的 Clash 显式域名语法（`example.com` 仅匹配精确域名、`.example.com` 匹配一层及多层子域且不含根域、`+.example.com` 匹配根域及所有子域、`*` 作为整段标签匹配单层，如 `*.example.com` 或 `api.*.example.com`，要求至少两个具体 DNS 标签，支持 IDNA 转 Punycode 并幂等去重）；不接受 `geosite:`、`rule-set:`、逗号组合或字面 IP。

**按插件隔离**：每个插件内的 `rewrites` 与 `scripts` 仅对声明在该插件自身 `mitm` 列表中的 HTTPS `host:port` 生效，不会借用其他插件的 `mitm` 范围。

`httpContext.mitmEnabled` 默认 `false`，`httpContext.excludeDomains` 默认空（最多 512 项，同样采用 Clash 显式域名语法，按域名排除所有插件的全部 HTTPS 端口；排除仅作用于 MITM，不影响明文 HTTP）。`httpContext.rewriteEnabled` 默认 `true`，关闭时停用所有重写规则、脚本和 MITM。开启 MITM 且排除后仍有有效 HTTPS 主机时，宿主通过独立私密入口提供有效的 CA 与匹配私钥，客户端需要信任该 CA。明文规则可以独立运行。

MITM 在 TCP 上按 ALPN 优先协商 HTTP/2，再接受 HTTP/1.1。开启本机 `mitmEnabled` 和 `rewriteEnabled` 后，有效 `mitm` 主机自动启用 H3 回退（全局排除优先）。

TUN 和 SOCKS5 UDP 对候选端口使用有界的 QUIC v1/v2 Initial 检查。仅在可见 SNI 和实际目的端口命中有效 `mitm` 主机，且 ClientHello 的 ALPN 均为 HTTP/3 时抑制这次 Initial 握手及其重传。支持 TCP 回退的客户端可重连，再由 TLS 协商共同支持的 HTTP 版本。普通 UDP、其他 QUIC、ECH、无法确认的 Initial，以及尚未识别的已建立连接继续转发。使用缓存中的其他 UDP 端口时，仍按实际目的端口匹配。仅支持 H3 的客户端无法使用 TCP 回退。 [RFC 9114 §3.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.1)

作用域内的 H1/H2 响应在改写结束后移除可识别的 H3 `Alt-Svc` 声明，保留其他替代服务。若删完所有声明，发送 `Alt-Svc: clear` 清除已有缓存。 [RFC 7838 §3](https://www.rfc-editor.org/rfc/rfc7838.html#section-3)

握手时按已授权的 SNI／端口判断，本机排除同时适用于通配的实际主机。无 SNI、ECH（含 GREASE）和未授权名称保持透明。在执行规则前重新检查每个 H1 请求和 H2 流的原始 authority。未获授权的 authority 返回 403。每条规则和脚本还须匹配所属插件的 `mitm` 范围。最终上游按实际目标验证证书，使用受保护出口。不通过关闭验证处理 pinning 或客户端证书要求。

下游 rustls 写侧缓冲使用统一 TLS 默认值 64 KiB；这是 HTTP 上下文的固定默认策略，不接收节点或低层调用者的容量覆盖。它与 TUN 发送缓冲、H2 窗口及 4 MiB 正文账本分别计量；正文许可继续持有至实际发送 owner 释放，TLS 局部容量不代表进程 physical footprint。

H1 上游协商 HTTP/1.1，H2 下游对接实际协商的 H2 或 H1。普通 H2 CONNECT 返回 405；WebSocket 使用 H1 Upgrade。叶证书最多 32 项、材料预算 256 KiB、空闲 10 分钟，有效期不超过 24 小时或 CA；SAN 始终包含完整目标主机名，Subject CN 在不超过 RFC 5280 64 字节上限时写入目标主机名或其最长多标签 DNS 后缀，否则省略。

## 业务上游复用

同一下游连接可保留一个可接收新请求的 H1 上游或 H2 会话。每个请求仍需独立授权、改写并按最终目标选路。复用要求最终 origin、资源代际、入口上下文及完整静态连接器身份一致。HTTPS 还要保持整个改写链的原 origin，并通过最终目标的证书、SNI 和 ALPN 校验。跨 origin 或 scheme 的请求建立独立上游，即使后续再次改回。

- **H1** 要求持久的 HTTP/1.1、空正文或固定长度请求，以及原始响应的完整 Content-Length 消费。HEAD、CONNECT、`OPTIONS *`、Expect、Upgrade、分块与 trailer 使用独立交换。早响应、未完整上传、关闭、截断或传输错误会退役上游；已发送请求的失败按原错误返回。请求处理已读完整个固定长度正文且待发送的非空正文已在内存中时，持久 H1 的请求头和正文由正文传输一起刷新。需要后续客户端输入或握手时，先刷新请求头。对于已收全且已写完的定长正文，若仅末次刷新仍待确认，而原站已返回可复用格式的定长 2xx 响应，下游可以继续接收下一请求。同一下游的下一请求通过 origin、路由和代际检查后，即时复核上次刷新。确认成功且读端仍空闲时可继续使用该上游。刷新仍待确认、写入错误、EOF 或多余响应字节都会使其退役，再按当前请求建连。
- **H2** 要求实际协商 HTTP/2。空正文可随 HEADERS 发送 END_STREAM，其余上传在实际正文、trailer 和 END_STREAM 完成后才算完整。早响应、上传失败及停止可使上游退役。复用时如果在提交请求前观察到远端 GOAWAY，旧连接停止准入，当前请求沿已选路由和原连接期限拨号一次。已在途请求继续持有原 driver 至结束。已提交请求按原错误路径处理。单次路径有独立的上游所有权。
- **H2 局部上限**为每个下游连接 8 个活动请求，流及连接接收信用各 64 KiB，头 32 KiB／100 字段，帧 16 KiB，动态 HPACK 表关闭。下游每流响应发送容量为 64 KiB，每次最多提交 16 KiB；Windows 复用上游发送容量为 64 KiB、流接收信用 128 KiB／连接接收信用 256 KiB，其余上游发送容量为 16 KiB，Android 复用上游流接收信用 64 KiB／连接接收信用 128 KiB，其余上游流与连接接收信用均为 64 KiB。上传以 30 秒无进展为限，完成后另等待响应头至多 30 秒。共享正文预算延续至最后发送引用释放。

固定连接器资格由实际出站图提供。动态策略组、未知上游路径、会改变安全身份的外部资源以及已停止的节点走单次路径。VLESS 的上传、下载腿分别校验其真实 TCP 或 UDP 载体；在 Apple 平台上，`mptcp: true` 沿用普通 TCP 路径。各协议的静态端点、安全身份和封装限制见 [出站契约](outbounds.md)、[VLESS](vless.md) 和 [XHTTP](xhttp.md)。保留的业务连接继续拥有其协议逻辑流和租约，直到退役、下游结束或 Stop。

Windows UWP TUN 在每次业务选路后向实际出站请求复用证明。DIRECT 要求已选定单一 IP，代理要求固定的物理对端与安全身份。Session Host 核对 Provider 指定的源 IPv4、接口和到该对端的同链路路由。符合条件的 HTTP CONNECT、SOCKS5、VLESS、Trojan、VMess 和 Shadowsocks TCP 路径默认参与同源复用，各自的封装和身份条件仍由实际出站校验。新建独占流前后核验路由，接口代际撤销会唤醒该流的读写两侧。缺少证明的请求仍按已选路由正常建链。

共用物理载体时，还需有该载体自己的证明。REALITY/H2 stream-one 使用原节点的活动路由代际。sing-mux 使用实际选中的连接代际、协议流准入以及已核验的 H3 或绑定内层路由证明。直连字面 IPv4 且无动态安全身份的 Hysteria2（含 hopping、Realm 与 Salamander/Gecko）与 TUIC（含 Native/QUIC/UoT）使用已建立 QUIC 会话代际与活动 WinRT 路由租约，路由撤销或会话关闭时收回资格。固定单端口 LOW/STANDARD 的 Mieru（UDP 载体及带延时控制分片的 TCP traffic-pattern 载体）使用节点工厂代际与活动 WinRT 路由租约，载体按同一租约隔离，路由撤销或节点停止时收回资格。直连字面 IPv4 的 MASQUE（H3 L4Proxy 按活动 WinRT 路由租约隔离独立 H3 连接池，H3/H2 CONNECT-IP 在预热并核验载体的内层引擎代际与活动 WinRT 路由租约上复用）在路由撤销、引擎关闭或节点停止时收回资格。直连单对端、固定 IPv4 且未配置私有 `dns` 或 `refresh-server-ip-interval` 的 WireGuard 在内层引擎代际与活动 WinRT 路由租约上复用，路由撤销、引擎关闭或节点停止时收回资格。单腿标准 TLS H3 Packet-up Body 支持已发布的文件客户端证书代际。独立下载配置要求上下行分别证明各自的对端和安全身份，且属于同一物理接口代际。H2 上传缓冲和 h2mux 的流控、批次参数独立选择。[XHTTP 载体条件](xhttp.md#http-transport-复用)

Linux 自建 TUN 启用自动检测接口时，DIRECT、符合条件的独占 TCP 出站和独占 XHTTP/H3 连接可按默认物理接口索引复用同一下游的同源连接。仅接受固定非回环 IPv4 对端，不覆盖显式接口、源地址、路由标记或 MPTCP 策略。每个请求读取仍有效的接口快照并核对索引，缺失或过期时走原拨号路径。其他连接同时绑卡不使快照失效。新建连接保留防环标记，按当前接口绑定并复核索引。默认路由缓存有效期为 1 秒，检测到接口变化后不沿用旧连接。共享物理载体和普通 UDP 会话继续使用各自的复用条件。

Apple TUN 对显式绑接口的 DIRECT IPv4 和满足资格的固定出站，将当前物理接口索引纳入复用身份。每个请求重新选路并解析接口索引，新建上游复核索引，设置并读回 `IP_BOUND_IF` 后才连接。接口消失或索引变化时，原连接停止接收新请求。独立下载腿的对端及接口索引按上传、下载顺序纳入身份。

各协议的固定身份、可复用载体和 Stop 所有权见 [VLESS](vless.md)、[XHTTP](xhttp.md#http-transport-复用)、[Trojan](outbounds.md#trojan)、[SS2022](outbounds.md#shadowsocks-2022)、[Mieru](outbounds.md#mieru) 和 [MASQUE](outbounds.md#masque)。VLESS HTTP 首包伪装须使用单一路径和固定请求头。

Android TUN 使用[固定物理 Network 注册](invoke-api.md#android-protect)时，DIRECT 和符合条件的代理出站默认允许同一下游的同源 HTTP/H1、HTTPS/H1 和 HTTPS/H2 复用。每个请求按实际选中的节点、规则、入口、目标和资源代际判定。固定代理首跳的 TCP 和承载协议的 UDP 在同一 fd 上先保护再绑定，已有认证连接也来自同一节点和网络注册。地址须是字面 IP 或由该节点实际使用的单地址固定解析结果。上传和独立下载腿分别判定。静态代理链逐层核对，动态上游组和缺少路径或安全身份凭据的连接使用单次业务交换。物理网络撤销会中断在途建连和已保留的业务 I/O。普通 protect 回调沿用原拨号策略。各协议显式的连接池、会话关闭和多路复用设置继续生效。

Android 已注册物理 Network 时，`mptcp: true` 使用受保护、绑定到该 Network 的普通 TCP，上游连接沿用相同的复用和撤销条件。

Linux 上直接连接字面 IP 的明文 VLESS TCP 叶节点可以保留通过 `mptcp: true` 建立的业务上游。该资格要求固定物理出口、无 TFO、无 Vision 或 Encryption，且仅用于该节点自身的业务 HTTP 连接。新连接仍按现有物理拨号策略尝试 MPTCP。

## 会话边界

运行会话固定主设置、由插件原文及缓存脚本编译的规则与脚本、本机设置及 CA。插件保存、订阅更新与脚本预取由宿主管理，节点选择和分流更新沿用运行中的 HTTP 输入。显式重连先准备候选再切换，失败恢复原会话的实际内容。普通 Stop 释放私密材料。[Invoke API](invoke-api.md#http-插件与本机设置) · [CLI](cli.md) · [离线回归](../tests/README.md#http-处理与-invoke)
