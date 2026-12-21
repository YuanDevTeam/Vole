# HTTP 处理

独立 HTTP 配置作用于 TUN 和 mixed-port 的业务 TCP。Core 的 DNS、provider、GeoData、节点握手及 Controller 不进入业务重写。主代理配置仍使用 Mihomo YAML。

SOCKS5 CONNECT、普通 HTTP 代理请求、HTTP CONNECT 和 TUN TCP 使用同一处理实现。
明文候选端口从 HTTP origins 得出，解析请求后按原始 origin 匹配。普通 HTTP 代理请求始终按明文处理。SOCKS5/CONNECT 的候选流先确认代理握手，再读取业务数据。未识别或未获 MITM
授权时，已读字节完整回放后继续嗅探/选路。连接沿固定 HTTP 资源代际执行，原始入口类型和
认证身份不变。UDP/QUIC 只参与 H3 回退识别，正文处理走 TCP 上的 HTTP。

主配置 sniffer 与独立 HTTP 处理分别准入。关闭 sniffer、协议端口不匹配或命中其排除项，
不会自动关闭已显式授权的 HTTP rewrite/MITM；嗅探得到域名也不能扩大 MITM 授权。
普通 HTTP 每请求重新检查端口、执行规则并选路；离开处理端口时退役该下游此前保留的处理上游。

明文 H1 在改写前对原始 authority 复用主配置的嗅探准入、HTTP 端口、force/skip 与目标覆盖策略；关闭或排除时不隐式补域名，`override-destination: false` 只提供选路提示并保留已选 IP，HTTPS 仍沿固定 SNI 和逐 authority 授权。

## 插件 YAML

CLI 与 App 提交同一份插件原文。单份用 `httpConfigYaml`，多份用有序的 `httpConfigYamls`，CLI 可重复传 `-http-config`。宿主只提交本次启用的插件，Core 按文档、目标组、规则顺序执行。订阅下载、授权、启停、原文缓存和导出由宿主管理。插件 YAML 定义自身的目标和操作，本机设置与私密 CA 通过独立上下文提供。

```yaml
name: Example API Rewrite
targets:
  - origins:
      - http://api.example.com:8080
      - https://api.example.com:8443
    rules:
      - match:
          method: GET
          path-prefix: /v1/
        request:
          headers:
            - set: {x-vole-client: example-api}
        response:
          headers:
            - set: {cache-control: no-store}
          js:
            body: none
            source: |
              function rewrite(input) {
                if (input.response.status !== 200) {
                  return {type: "pass"};
                }
                return {
                  type: "modify",
                  headers: [{op: "set", name: "x-vole-rewrite", values: ["example-api"]}]
                };
              }
```

- `name` 是可选显示名。`targets` 中每组必须声明 `origins`。每个 origin 绑定协议、主机和端口。省略端口时 HTTP 为 80、HTTPS 为 443。HTTPS 使用 DNS 名，HTTP 可使用字面 IP。origin 使用 `scheme://host[:port]`。`https://*.cdn.example.com:8443` 匹配该端口的一层及多层子域。根域须单列。通配只接受完整左侧 `*.` 标签和带可注册域的 DNS 后缀。按 IDNA、大小写和尾点规范化后检查同组重复。
- `rules` 按声明顺序执行。省略 `match` 时匹配组内全部请求。`path-exact` 和 `path-prefix` 匹配原始 URL 路径，`url-regex` 匹配原始规范化完整 URL。三种选择器互斥，可与单个 `method` 合用。规则可指定可选 `name`。
- `request` 支持 `url`、`headers`、`body`、`js` 或独立的 `respond`，`response` 支持 `when`、`headers`、`body`、`js`。编译后的规则只匹配所属组的 origins。
- 重复键、类型错误、缺失必填字段、无效操作组合与以显式 `null` 代替省略值均拒绝；顶层文档、目标组（`targets[]`）与 `i18n` 语言项的未知元数据字段忽略，规则体（`rules[]`）、匹配条件（`match`/`when`）、参数声明与改写动作内部仍拒绝未知字段，避免拼写错误静默放宽匹配或跳过校验。最多 64 份插件，原文合计最多 1 MiB。目标组、origin 和规则各最多 64 项，展开后的操作和脚本另受编译预算约束。此能力需要 `inbound-http` 构建功能。

## 参数、国际化与分阶段条件

插件可以省略 `name`、`description`、`i18n` 和 `parameters`。顶层 `name` 与 `description` 约定使用英文作为默认回落。插件和参数的 `i18n` 分别接受最多 32 个语言项。每个标签最多 35 字节，按 [BCP 47 语法](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.1)校验、保留原始大小写并按 ASCII 忽略大小写判重（例如同时出现 `zh-CN` 与 `zh-cn` 会被拒绝），例如 `zh-Hant-TW` 与私用标签 `x-product`。Core 不查询语言注册表，超长或不完整的标签会导致校验失败。

插件语言项可提供 `name`，参数语言项可提供 `label`。两者均限 256 字节，须包含非空白字符且不能含控制字符。各语言项可选的 `description` 最多 2048 字节。这些字段都可省略，显式将 `i18n`、语言项或已知显示字段设为 `null` 会导致校验失败。

每个参数指定 `type`（boolean、integer 或 string）和同类型的 `default`，可选 `label`、`description`、`i18n` 和同类型的 `choices`（字符串或整数）。整数须在安全整数范围内。每文件最多 32 项，字符串最多 2 KiB。本机参数覆盖合计最多 64 KiB，Core 校验后冻结有效值。参数键和可选规则 `id` 为小写 ASCII 字母起始，后续允许小写字母、数字及连字符，长度最多 64。规则 ID 在单文件内唯一。

`match.request-headers` 按原始请求头筛选，`match.parameters` 按已解析参数精确匹配。响应的 `when.status` 和 `when.headers` 按上游最终响应的改写前状态及头判断。所有条件合取。头条件由 `name` 和 `exists`、`equals` 或 `regex` 中之一组成。头名按 ASCII 忽略大小写，值逐项比较，重复值不合并。无法解码为 UTF-8 的字段值可匹配存在条件。H1 入口仍使用其现有头解析约束。请求和响应各自在改写前冻结匹配条件结果，脚本继续看到前序动作的当前提交值。

```yaml
parameters:
  profile: {type: string, default: stable, choices: [stable, beta]}
targets:
  - origins: ['https://*.cdn.example.com:8443']
    rules:
      - id: annotate
        match:
          method: GET
          request-headers: [{name: x-mode, exists: true}]
        response:
          when:
            status: 200
            headers: [{name: content-type, regex: '^application/json'}]
          headers:
            - set: {x-profile: {param: profile}}
```

`{param: key}` 适用于普通 header set/add 及文本正文的字面字符串位置。源和目标 URL、正则、Location、私密或控制字段、JS 源码及正文模式保留固定声明。JS 使用只读的 `input.parameters` 读取有效值。发布原文可携带非私密默认值，本机覆盖独立输入。

## 本地回包

```yaml
targets:
  - origins: ['http://api.example.com']
    rules:
      - match: {method: POST, path-exact: /telemetry}
        request:
          respond:
            status: 200
            headers: [{name: content-type, value: application/json}]
            body: {text: '{}'}
```

`request.respond` 是整条规则的唯一动作。Core 按规则顺序统一选择首条 URL 动作或本地回包。回包无需上游、请求正文和后续规则。响应状态支持 200–599（206 除外），204/205/304 只允许空正文。省略正文表示空。可选 `body.text` 或标准 `body.base64`，单份最多 256 KiB，全候选解码正文最多 1 MiB。响应头保留顺序和重复项，协议控制字段由 Core 生成。HEAD 只发响应头，H1 完成后关闭，H2 只结束当前流。客户端拒绝 identity 且需要发送实体时返回空 406。本地发送准备因工作区不足时返回空 503。

## 内联 HTTP 脚本

`request.js` 或 `response.js` 使用内联 `source` 和可选的 `body`（默认 `none`，可选 `text`、`bytes`）。作用阶段由所在字段决定，命中条件与原生动作相同。静态校验始终检查选择器与脚本 AST。已启用插件的有效目标包含脚本时，Core 为会话准备脚本后端。业务请求或响应命中相应规则时执行脚本。

源码必须定义唯一同步入口 `function rewrite(input) { ... }`。当前语法支持 let/const、if/else、return、普通 for/while/do-while、无标签 break/continue、普通对象和稠密数组、成员读取/简单赋值、局部变量自增减及赋值运算、条件/逻辑表达式与原始值的有限算术比较。对象不会被隐式转换成字符串或数字。静态 AST 检查遍历最多 16,384 项、递归深度 128；未知语法明确拒绝，不用字符串过滤代替语法解析。

AST 解析前限制词法扫描工作、局部运算链与嵌套深度。平铺语句各自计算运算链。局部变量使用未转义的 ASCII 标识符。

工具调用只开放 `String/Number/Boolean` 的单参数原始值转换，`JSON.parse/stringify`，`Object.keys/values/entries`，`Array.isArray`，`Number.isFinite/isInteger`，`Math.abs/floor/ceil/round/trunc/min/max` 和 `Uint8Array.from`。字符串可用 slice/substring/charAt/at/includes/startsWith/endsWith/indexOf/lastIndexOf/trim/toLowerCase/toUpperCase/split/replace/replaceAll；replace 的搜索参数只接受字符串，保留 JavaScript 字符串替换模板语义。数组可用 push/pop/slice/concat/join/indexOf/includes/reverse/at，Uint8Array 另支持 subarray。工具拒绝用户回调和隐式对象转换，输出在分配或导出前受大小、结构和工作预算检查。

| `Vole` 工具 | 输入与结果 |
| --- | --- |
| `query([plusAsSpace])` | 读取 Core 校验过的原始 URL。返回有序的 `{name,value}` 记录，保留重复键。键无等号时值为 `null`，等号后无内容时值为空字符串。忽略空的 `&` 分段。无查询时返回空数组 |
| `percentDecode(text[, plusAsSpace])` | 严格解码百分号序列及 UTF-8。两个查询工具均默认保留字面 `+`，显式传 `true` 时将其解释为空格 |
| `utf8Encode(text)`、`utf8Decode(bytes)` | 在字符串与 `Uint8Array` 间严格转换，拒绝无效 UTF-8 和孤立 surrogate |
| `base64Encode(bytes)`、`base64Decode(text)` | 转换标准 Base64。解码要求规范的填充与尾位 |
| `copyBytes(bytes[, start[, end]])`、`concatBytes(parts)` | 复制合法的半开区间，或按顺序拼接 `Uint8Array` 数组。省略区间时复制整份字节 |

工具运行在现有同步脚本事务内。扫描和分配计入调用预算，工具错误回退当前脚本。

不支持 import/export、额外函数或闭包、递归、async/await/Promise、class/new、try/catch/throw、正则字面量、模板字面量、解构、spread、可选链、动态函数调用和属性自增/复合赋值。不能访问 eval、constructor、prototype、原型链修改入口或内部执行工具；不提供文件、网络、KV、通知、timer、DOM 或平台对象。普通 JS JSON Number 与重复键行为不等于原生无损 JSON Patch。

输入含 `phase`、只读原始 URL/方法、当前 request、response 阶段的当前 response，以及本次声明选择的 body。headers 是保留同名多值顺序的 `{name,value}` 序列，不承诺 H2 的原始完整线序。none 的 body 为 not-requested；text 是严格 UTF-8 字符串，bytes 是完整解码实体的 Uint8Array，空正文与未提供正文不同。输入修改不直接提交；不能无损构造字符串 header 快照时跳过调用，不丢字段或有损替换。

返回值必须是普通有限数据记录：`{type:"pass"}` 保留输入，modify 可包含 url/method/status/headers/body，respond 以 status、初始 headers 和正文生成完整本地响应，`{type:"abort"}` 关闭当前 H1 交换或 reset 当前 H2 流。modify 的 headers 只能是有序 set/add/remove 操作，set/add 的 values 是非空字符串数组；respond 的 headers 是初始 `{name,value}` 序列。响应阶段不能改 URL/方法，请求阶段不能改 status。未知字段、undefined/null/Promise、accessor、自定义 toJSON、非有限数、孤立 surrogate、共享/循环结果和非法字节载荷均使整次调用失败。

普通请求 method 可改合法 token，但不允许涉及 HEAD/CONNECT 的方法转换；OPTIONS `*` 的请求脚本只提供 none，modify 只改普通 headers。普通完整响应 status 可在 200..599 之间变更；204/205/304/206 或带 Content-Range 的响应不变更 status，普通响应也不能改成这些特殊状态。respond 不生成 1xx/101/206 或 Content-Range；HEAD、204/205/304 不允许非空实体。framing、Host、Content-Encoding 等协议字段仍由 Core 管理；JS 另不能写代理认证字段。每次结果最多 100 个 header 操作/初始字段、100 个 set/add 值，控制字段按现有开销算法累计最多 32 KiB。

混用顺序固定为原生 URL → 原生 request header/body → request JS → 最终目标规划与上游转发 → 原生 response header/body → response JS → Core 校验发送；全部选择器继续使用原始 URL。JS 按声明顺序串行累计，失败只回到该次输入，保留原生和前序脚本结果；跨 origin 先清继承的 Authorization/Cookie，回退不恢复前序已清理凭据。respond/abort 终止后续链，本地响应不再递归执行 response 脚本。

原生与 JS 共用 256 KiB 单份实体和 4 MiB 非等待正文账本，桥接实际副本与输出也计费。没有正文需求时保留流式传输。原生文本动作和 JS text 要求 UTF-8。原生 protobuf 和 JS bytes 沿用 HEAD、无体、部分响应、流式、trailer 和原始协商排除。文本变化输出 UTF-8 identity，二进制变化输出 binary identity。无变化保留该次输入表示。正文不可用时跳过要求正文的脚本，none 仍可执行。

各平台使用同一份插件 YAML、脚本语义和事务校验。调用内对输入对象的修改需经结果校验才能应用。

- Apple，以及启用 `http-js-quickjs` 的 Android、Linux 和 Windows（CLI、Wintun、UWP）构建，对可证明等价的文本脚本使用静态执行计划。计划在同一正文账本内计费，取得执行许可后分配输出。Apple 多 worker 运行时在等待许可前让出一次调度机会，耗时计入本次调用期限。非 Apple 多线程运行时配置两个或更多 worker 时，直接在当前 worker 执行已选中的静态计划，沿用本次调用的执行许可、正文预算和截止时间。
- Apple 的其他受支持脚本使用独立 JavaScriptCore 上下文。Android、Linux 以及 Windows（CLI、Wintun、UWP）的其他受支持脚本通过 `http-js-quickjs` 在 Core 进程内使用 QuickJS-NG。每次调用创建独立运行时和上下文，返回前同步回收。Android 宿主继续通过 JNI 提供 TUN socket protect。Windows UWP 构建使用动态 CRT。 [编译与发布](../scripts/README.md) · [JNI](invoke-api.md#android-protect)

单次调用的期限为 100 ms（包含排队），最多 100,000 次受控 tick。请求和响应 JS 阶段各有 1 秒总期限，正文收集与传输使用各自的期限。取消及超时后的回收等待同步操作和实际执行 owner 结束；2 MiB 的累计分配工作预算约束执行工作量。正文许可随实际输入、输出、桥接副本和发送引用持有至最后一次释放。

可证明保持长度上界的 `Vole.copyBytes(input.body.data)` 返回值按输入长度预留。Android 和 Linux 的业务二进制调用在排队期间持有已收集的输入，取得执行许可后再预留输出与桥接缓冲。Android 动态文本调用在获得执行许可后预留桥接空间，校验实际输出字节数后再分配输出。账本不足时回退当前脚本。

## 编译期诊断

启用非默认构建功能 `http-diagnostics` 后，可通过 [Invoke](invoke-api.md#gethttpdiagnostics仅-http-diagnostics-构建) 读取 HTTP、脚本与 TUN 的进程级计数。活动工作、累计量与峰值分开解释。通过真实 Stop 和 owner 退出后的静止快照核对资源释放。脚本计量区分静态执行计划与平台引擎；设备或性能验收使用实际测试窗口。

## URL 阶段

`request.url` 选择 `replace`、`redirect` 或 `reject` 之一。`{replace: 'https://example.com/v2'}` 替换完整 URL，`{redirect: {status: 302, to: 'https://example.com/'}}` 重定向，也可使用 307。`{reject: true}` 返回 403。默认 `mode: url` 使用完整目标。对 `url-regex` 使用 `{replace: {value: '/v2/', mode: match}}` 时替换首个匹配片段。对 `path-prefix` 使用 `mode: match` 时在目标 URL 后保留未匹配的路径后缀，目标没有查询参数时保留原查询。

正则模板支持 `$0`、`$N`、`${N}`、`${name}`、`$$`，不支持 `$name`；未知捕获加载失败，可选未参与捕获为空。字面模式不展开捕获。仅接受合法绝对 HTTP(S) URL，拒绝 userinfo、fragment、端口 0、控制／空白字符和反斜杠。离线输入 trim 并去掉 fragment；配置目标不允许 fragment。

所有阶段按原始规范化 URL（U0）筛选。URL 动作首条命中产生 U1，不递归。非法生成目标本地返回空 502；redirect 与 reject 本地结束，不访问原站，reject 为空 403。相同 origin 的路径／查询改写保留已选 IP；跨 origin 重选路、重建 authority，先清理收到的 Authorization／Cookie。原始目标与入口身份保留。

## Header 与正文

每个方向的 `headers` 和 `body` 各为有序操作列表。Header 支持 `set`、`add`、`remove`、`replace`。`set` 和 `add` 各接收一个名称／字面值映射，`remove` 接收字段名，`replace` 接收 `name`、`search`、`replacement` 和可选搜索参数。set 覆盖原值，add 追加独立值。协议控制字段、Connection 提名字段不能修改。阶段失败时整个 header 阶段回退。

正文支持 `set`、`replace`、`json-patch`、`json-filter` 和 `protobuf-remove`。搜索参数 `search-mode` 默认为 literal，可用 regex，`occurrences` 默认为 all，可用 first。正则搜索替换只展开自身捕获。正文操作失败时整个原生正文阶段原文旁路，已完成的 header 阶段保留。

```yaml
targets:
  - origins: [https://api.example.com]
    rules:
      - match: {path-exact: /v1/settings}
        response:
          body:
            - json-patch:
                - {op: add, path: /enabled, value: true}
                - {op: replace, path: /message, value: ready}
```

JSON Patch 支持 RFC 6902 的 add/remove/replace/move/copy/test 和 RFC 6901 Pointer；`value` 可为真正的 null、布尔、数值、字符串、数组、对象。配置数值必须能无损转换，不能静默舍入；业务 JSON 保留数值原文并拒绝重复键。空 patch 不触发解析或重新编码。非法 JSON、Pointer 或失败的 test 导致整个正文阶段原样旁路。

```yaml
body:
  - json-filter:
      path: /data/bottomBarControl/tabs
      remove-where:
        path: /tabType
        in: [home, entry, mall]
```

`json-filter` 用 JSON Pointer 定位数组，再对每个元素按相对 Pointer 比较 `equals` 或 `in` 中的标量。比较区分类型，数值使用精确比较。`in` 最多 32 个选项。数组路径缺失时保留原样，容器存在但类型错误时回退正文阶段。元素谓词路径缺失或类型不同则保留该元素。剩余元素、字段顺序和数字原文照录。零删项保留原始字节及编码。

```yaml
body:
  - protobuf-remove:
      paths: [[7], [68], [9, 18]]
```

`protobuf-remove` 处理单个 raw protobuf 实体。每项最多 32 个路径，深度最多 8，声明中拒绝空、重复或重叠的路径。删除所有终点匹配项，只沿指定路径解释嵌套消息。保留未知字段和原始顺序，仅修正发生变化的祖先长度前缀。默认接受原始 `Content-Type` 为 `application/protobuf` 或 `application/x-protobuf`。可通过 `media-types` 指定非空子集，也可明确允许 `application/octet-stream`。非法 wire、截断或嵌套字段类型不符导致原生正文阶段回退。零删项保留原始字节及编码。

只有被正文规则选中的消息才缓冲。原始、解码、中间和最终正文各限 256 KiB；进程共享 4 MiB 正文工作区，包含 JSON 与 codec 临时空间。先预留再分配，无额度直接旁路；发送期间保留额度。未知长度最多探测上限加一字节，超限按原实体字节回放已读前缀和余下数据，不截断。传输中断、超时和取消仍是错误，不能假装完成。

Android 的共享收集器在读取未知长度正文时按需扩容。复制已收集的前缀期间，新旧缓冲一起计入同一账本。扩容额度不足时，回放已收集前缀并继续原样转发。

符合正文条件的消息在限额内收集一次，原生规则和脚本共用工作区。收集或解码失败时回放原始消息，传输失败按真实错误处理。发送切片保留实际缓冲区的预算占用。

HEAD、无正文状态、206/Content-Range、CONNECT、Upgrade、SSE、gRPC、multipart 及带 trailer 的消息不做正文改写，普通 header 规则仍可执行。选中正文的 H1 Expect: 100-continue 在读取前完成握手；未匹配消息保持原有流式背压、早响应和半关闭语义。H1/H2 与成功解密的 HTTPS 共用规则与预算。

## 选择性 HTTPS

HTTPS origins 同时声明目标组的 MITM 范围。Core 只考虑启用且含有效操作的目标。诊断用的 `intercept-only: true` 需要本机明确允许。`httpContext.mitmEnabled` 默认 false，`httpContext.excludeDomains` 默认空，采用与主配置一致的 Clash 显式域名语法（`example.com` 仅匹配精确域名、`.example.com` 匹配一层及多层子域且不含根域、`+.example.com` 匹配根域及所有子域、`*` 作为整段标签匹配单层，如 `*.example.com` 或 `api.*.example.com`，要求至少两个具体 DNS 标签，支持 IDNA 转 Punycode 并幂等去重）排除所有插件及端口；不接受 `geosite:`、`rule-set:`、逗号组合或字面 IP。排除只作用于 MITM。启用后若仍有可拦截的 HTTPS origin，宿主通过独立私密入口提供有效的 CA 与匹配私钥，客户端需要信任该 CA。明文规则可以独立运行。

MITM 在 TCP 上按 ALPN 优先协商 HTTP/2，再接受 HTTP/1.1。开启本机 `mitmEnabled` 和 `rewriteEnabled` 后，有生效原生规则或内联脚本的 HTTPS origins 自动启用 H3 回退。全局排除和每个插件的授权范围优先，仅解密目标继续透传 QUIC。

TUN 和 SOCKS5 UDP 对候选端口使用有界的 QUIC v1/v2 Initial 检查。仅在可见 SNI 和实际目的端口命中该 HTTPS origin，且 ClientHello 的 ALPN 均为 HTTP/3 时抑制这次 Initial 握手及其重传。支持 TCP 回退的客户端可重连，再由 TLS 协商共同支持的 HTTP 版本。普通 UDP、其他 QUIC、ECH、无法确认的 Initial，以及尚未识别的已建立连接继续转发。使用缓存中的其他 UDP 端口时，仍按实际目的端口匹配。仅支持 H3 的客户端无法使用 TCP 回退。 [RFC 9114 §3.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.1)

作用域内的 H1/H2 响应在改写结束后移除可识别的 H3 `Alt-Svc` 声明，保留其他替代服务。若删完所有声明，发送 `Alt-Svc: clear` 清除已有缓存。 [RFC 7838 §3](https://www.rfc-editor.org/rfc/rfc7838.html#section-3)

握手时按已授权的 SNI／端口判断，本机排除同时适用于通配的实际主机。无 SNI、ECH（含 GREASE）和未授权名称保持透明。在执行规则前重新检查每个 H1 请求和 H2 流的原始 authority。未获授权的 authority 返回 403。每条规则还须匹配所属实例获准的 origin。最终上游按实际目标验证证书，使用受保护出口。不通过关闭验证处理 pinning 或客户端证书要求。

下游 rustls 写侧缓冲使用统一 TLS 默认值 64 KiB；这是 HTTP 上下文的固定默认策略，不接收节点或低层调用者的容量覆盖。它与 TUN 发送缓冲、H2 窗口及 4 MiB 正文账本分别计量；正文许可继续持有至实际发送 owner 释放，TLS 局部容量不代表进程 physical footprint。

H1 上游协商 HTTP/1.1，H2 下游对接实际协商的 H2 或 H1。普通 H2 CONNECT 返回 405；WebSocket 使用 H1 Upgrade。叶证书最多 32 项、材料预算 256 KiB、空闲 10 分钟，有效期不超过 24 小时或 CA。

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

运行会话固定主设置、由插件原文编译的规则和脚本、本机设置及 CA。插件保存及订阅更新由宿主管理，节点选择和分流更新沿用运行中的 HTTP 输入。显式重连先准备候选再切换，失败恢复原会话的实际内容。普通 Stop 释放私密材料。[Invoke API](invoke-api.md#http-插件与本机设置) · [CLI](cli.md) · [离线回归](../tests/README.md#http-处理与-invoke)
