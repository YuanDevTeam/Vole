# CLI

`vole` 是前台入口。CLI 解析参数并调用 Invoke；配置读取、初始化、信号与清理由
Invoke 的 `foreground` 操作处理，运行时复用同一个内核。

GNU/Linux 的 TUN 会话在 Core 工作线程启动前，将 glibc 的 arena 默认设为 1，
mmap 阈值设为 32 KiB，降低包处理时的堆保留。显式 `MALLOC_ARENA_MAX`、
`MALLOC_MMAP_THRESHOLD_` 或 `GLIBC_TUNABLES` 环境设置优先。
前台入口和普通业务 `start` 共用该策略，会影响同一进程内的宿主分配器；无 TUN 会话保留宿主策略。
帮助和配置校验保持纯查询行为。

```sh
vole -f /path/to/config.yaml
vole -d /path/to/data -f ./config.yaml
vole -t -f ./config.yaml
cat config.yaml | vole -f -
vole -t -config "$(base64 < config.yaml)"
```

| 参数 | 作用 |
| --- | --- |
| `-d <dir>` | 配置及数据目录，默认用户目录下的 `.config/vole` |
| `-f <file>` | 配置路径；默认 `<data-dir>/config.yaml`，`-f -` 从标准输入读取 |
| `-config <base64>` | 标准 Base64 编码的主配置，非空时优先于 `-f` |
| `-age-secret-key <key>` | 解密 AGE armor 主配置及 proxy-providers 的全局身份，可含多行身份 |
| `-ext-ctl <address>` | 非空时覆盖 HTTP Controller 地址 |
| `-ext-ctl-tls <address>` | 非空时覆盖 TLS Controller 地址 |
| `-ext-ctl-unix <path>` | 非空时覆盖 Linux 本地 Controller 路径 |
| `-ext-ctl-routing-mark <mark>` | 非零时覆盖 Linux 管理 TCP socket mark |
| `-secret <token>` | 非空时覆盖 Controller 认证密钥 |
| `-dns-network <file>` | 读取 Linux 启动时的物理 DNS 快照 |
| `-http-plugins-file <file>` | 从私密 JSON 文件读取有序的托管 HTTP 插件（含预取脚本）和本机设置 |
| `-http-config <file>` | HTTP 插件原文文件，可重复传入，按参数顺序执行 |
| `-http-mitm` | 开启本机 MITM，默认关闭 |
| `-http-mitm-exclude <domain>` | 全局 MITM 排除，采用 Clash 显式域名语法（`example.com`、`.example.com`、`+.example.com` 及 `*` 单层通配），可重复传入 |
| `-http-rewrite=false` | 关闭 HTTP 重写与脚本，默认开启 |
| `-http-ca <file>` | 独立私密 CA JSON 路径，交给 Invoke 读取；`-t` 不读取它 |
| `-log-format <text\|json>` | 前台 stderr 日志输出格式，默认 `text`；设为 `json` 时每行输出一条结构化 JSONL |
| `-t` | 校验配置后退出（失败时输出脱敏后的具体配置错误），不初始化数据、联网或启动 TUN |
| `-v` | 输出内核版本及构建身份 |
| `-h` | 输出帮助 |

语法与 Mihomo 的 Go flag 一致：支持 `-f file`、`-f=file`、`--f=file` 和 `-t=true`；
遇到位置参数或 `--` 停止解析。`-h`/`--help` 立即输出帮助，`-v` 优先于 `-t`。
参数错误返回 2，配置、启动或运行失败返回 1。

`-d` 与 `-f` 独立。与 Mihomo 一致，相对路径从启动工作目录解析并折叠 `.`/`..`；
绝对路径原样交给文件系统，保留符号链接后的 `..` 语义。路径支持空格及平台原生字符。
`VOLE_HOME_DIR`、`VOLE_CONFIG_FILE`、`VOLE_CONFIG_STRING` 和 `VOLE_AGE_SECRET_KEY`
提供环境默认值，分别对应 `-d/-f/-config/-age-secret-key`；显式参数优先，显式空值清除相应环境默认。
非空 Base64 主配置优先，其次是配置路径 `-` 明确选择的标准输入，最后为配置文件；不会探测标准输入。
`VOLE_CONFIG_FILE=-` 同样明确选择标准输入。Base64 使用带 padding 的标准字母表，允许 CR/LF，
不接受 URL-safe 字母表；编码文本最多 11,184,812 字节，解码后最多 8 MiB。
解码后的输入和文件／标准输入均可为标准 AGE armor，复用 provider 的 X25519／hybrid 身份与认证解密；该全局身份同样会作为 `proxy-providers` 的回退身份（在单 provider `age-secret-key` 之后尝试），并在 `SIGHUP` 与 `PUT /configs` 热更新时保留；
身份文本最多 16 KiB，解密后的 YAML 最多 8 MiB。编码、密文、明文按阶段释放，不在运行会话中保留编码副本；
临时身份与请求缓冲清零，错误不包含正文或密钥。帮助和版本不读取这些环境值或配置来源。
Unix 用户目录取 `HOME`，Windows 取 `USERPROFILE`，缺失时使用工作目录。
默认 `.config/vole` 不存在或不可访问时，若设置 `XDG_CONFIG_HOME`，使用其中的 `vole` 目录。
配置文件必须是普通文件，文件和标准输入上限均为 8 MiB，CLI 不写回配置。
正常运行时，`VOLE_OVERRIDE_EXTERNAL_CONTROLLER`、`VOLE_OVERRIDE_EXTERNAL_CONTROLLER_TLS`、
`VOLE_OVERRIDE_EXTERNAL_CONTROLLER_UNIX`、`VOLE_OVERRIDE_SECRET` 提供 Controller 覆盖的环境默认。显式参数优先，显式空值清除该环境默认，
且不覆盖 YAML 原值；只更改具体的 Controller 配置，不提供通用字段覆盖。这些启动期 Controller 覆盖同样在运行中通过 `PUT /configs` 热更新主配置时自动重放。
地址沿用 YAML 的 IP／localhost／空 host 与数字端口规则，不查询域名；密钥不会输出到日志或错误。
`-ext-ctl-routing-mark` 在 CLI 按 Go flag 的平台 int/base-0 语法解析，支持符号、进制前缀和合法下划线；
非法显式数字参数返回 2，`-t` 也执行参数语法检查。Invoke 接收数值元数据；32 位 socket mark 范围由运行期统一校验。
`VOLE_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK` 是十进制环境默认，沿用 Mihomo 的 Atoi 返回值；缺失或语法错误使用 0，溢出返回平台饱和值后仍受 socket 范围校验；
显式 0 屏蔽环境默认但保留 YAML mark。此项只用于管理 TCP，不改变业务 routing-mark 或 Unix socket。
`-t` 与 Mihomo 一致，只校验输入配置，不读取环境／应用运行期覆盖；`-h/-v` 不读取其环境值。

Linux 可用 `-dns-network` 提交物理 DNS 快照。文件使用
[`updateDnsNetwork` 的 JSON payload](invoke-api.md#updatednsnetwork)，包含
`generation`、`system` 和 `dhcp`。相对路径从启动工作目录解析。文件上限为 64 KiB，
须是当前有效用户拥有的私有普通文件（如 `0600`），文件本身不能是符号链接。
`-t` 校验显式提供的快照，运行模式在准备 Core 会话前应用快照。运行期间可通过
[Unix Controller](controller-api.md) 更新快照。SIGHUP 仍只重载主配置。

插件文件按 `-http-config <file>` 或 `--http-config=<file>` 的顺序读取，原文合计最多 1 MiB。省略参数时不探测文件。空路径和 `-` 拒绝。`-t` 校验主配置、插件 YAML 和脚本语法，不读取私密 CA、不初始化脚本后端。`-v/-h` 不读取插件文件。详细输入见 [HTTP 处理](http-processing.md)。

启动参数只列出本次启用的插件文件。规则命中时，Core 执行该规则的内联脚本。

```sh
vole -f ./config.yaml -http-config ./api.yaml -http-config ./other.yaml \
  -http-mitm -http-mitm-exclude '+.private.example' -http-ca /private/ca.json
```

`-http-plugins-file` 读取 `httpPlugins`（含原文、摘要和可选预取脚本缓存 `scripts`）及可选 `httpContext`。它与 `-http-config` 以及单独的 HTTP 设置开关互斥，可配合 `-http-ca`。`-t` 读取和校验此文件，`-h` 和 `-v` 不读取。 [格式和权限要求](invoke-api.md#foreground-私密文件)

MITM 开启且仍有可拦截的 HTTPS origin 时需要 `-http-ca`，其文件格式为 `{"certificate":"...PEM...","privateKey":"...PEM..."}`。Unix 文件须属于当前用户、关闭 group／other 权限（如 0600），且不能是符号链接。宿主管理客户端证书信任。

客户端 certificate/private-key 可引用 PEM 文件，相对路径从 -d 的数据目录解析；-t 同样读取并校验身份，仍不初始化目录。

`VOLE_SAFE_PATHS` 可为主配置的 file provider 读取和远程 provider 缓存增加授权目录。
使用系统路径列表分隔符（Unix 为 `:`、Windows 为 `;`），保留原生路径编码；相对目录从启动工作目录解析，
空项不授权当前目录。授权目录必须已经存在，初始化后固定，并由 provider 候选与恢复快照继承。
文件读取不创建目录。缓存写入遵循 provider 的授权范围。
路径中的 `..`、祖先或目标符号链接逃逸被拒绝。默认仍限 dataDir；file provider 在额外目录内不会回写 bundle 回退。
本次主配置／独立 HTTP 文件保留为不可被缓存覆盖的输入，显式私密 CA 路径不授予 provider 读写。
该环境只进入 provider 资源上下文，不改变主配置、客户端身份／私密 CA、独立 HTTP 设置或 Controller socket 的文件合同；
不修改全进程环境，也不提供任意目录写入授权。`-t/-h/-v` 不读取此环境值。

正常运行执行 `initialize → createInstance → start(configYaml)`，等待退出后
`stop → destroyInstance`。Unix 支持 SIGINT/SIGTERM，Windows 支持 Ctrl+C/Ctrl+Break；
退出等待内核清理完成。日志写入 stderr，遵循配置的 `log-level`，完整保留已生成事件的 target、message 和所有字段；不按敏感字段脱敏、不截断内容，也不另设每秒条数限制。默认 `-log-format text` 输出纯文本；传入 `-log-format json`（或 `--log-format=json`）时，每条事件输出单行 JSONL（`{"ts":"YYYY-MM-DDTHH:MM:SS.mmmZ","seq":N,"level":"...","target":"...","message":"...","fields":{...}}`），复用运行时结构化字段提取语义。
Unix 的 SIGHUP 通过同一候选工作器重载主配置：文件源重读该文件，Base64／标准输入源复用首次
解密后的有效 YAML，不重读标准输入、环境默认、独立 HTTP 文件或私密 CA。文件 AGE 保留已解析身份，
不保留原始密钥文本。Controller 覆盖继续应用于候选；规则、节点与普通 provider 候选沿原热更新流程。
坏候选、繁忙或超时保留当前会话；启动资源变化报告 reconnect required，SIGHUP 不自动停止或重连，
需宿主协调或重启前台进程。活动插件原文、本机 HTTP 设置和 CA 继续固定。
退出或引擎停止会取消并等待已开始的重载工作；宿主原 TUN fd 不被替换或关闭。
具体请求格式见 [Invoke API](invoke-api.md)。

## 子命令

除前台运行与 `-t` 校验外，CLI 还提供一组子命令（除 `measure-delay` 需访问网络与 `-d <dir>` 以及 `doctor` 查询本地运行中的 Controller 外均离线执行）。所有子命令均支持 `-h` / `--help` 向标准输出打印用法并退出 0；参数错误向标准错误输出诊断并退出 2，执行失败返回 1。

`validate-config`、`compose`、`explain-route`、`test-http` 与 `doctor` 均支持可选 `--error-format <text|json>`（默认 `text`）。默认文本模式保持 `vole: <message>` 输出到标准错误；指定 `--error-format json` 时，标准输出在失败时保持为空，标准错误输出单行结构化 JSON `{"ok":false,"code":"...","error":"..."}`（退出码仍保持 1 或 2）。

无参数调用时，`compose`、`explain-route`、`validate-config`、`test-http`、`generate-ca`、`derive-age` 与 `decrypt-age` 继续保持兼容，从标准输入读取对应的 Invoke JSON payload；传入选项参数时则直接从本地文件或标准输入（`-`，单次命令最多使用一次）构造请求。`version` 与 `generate-age` 无需参数且不读取标准输入。

### `vole version`

```sh
vole version
```

调用 `version`，不读取标准输入，输出包含 `version`、`buildIdentity`、`engine` 与 `defaultUserAgent` 的 JSON 对象。

### `vole validate-config`

```sh
vole validate-config < payload.json
vole validate-config -f ./config.yaml
vole validate-config --http-config ./plugin.yaml --allow-missing-scripts
vole validate-config --plugin ./plugin.yaml --script https://scripts.example/hook.js=./hook.js --http-mitm
```

调用 `validateConfig`，校验主配置及可选独立 HTTP 插件 YAML，返回结构化 `httpPlugins` 与配置摘要。

- `-f <file>` / `--config <file>`：主配置 YAML 文件（`-` 读取标准输入）。仅提供 `--http-config` / `--plugin` 而省略 `-f` 时，自动注入最小合法主配置以便独立校验 HTTP 插件。
- `--http-config <file>` / `--plugin <file>`：HTTP 重写插件 YAML 文件，可重复传入（`-` 读取标准输入）。
- `--script <url>=<file.js>`：插件 `script-url` 对应的本地预取 JS 文件，可重复传入（按首个 `=` 切分）；传入时自动打包为带 SHA-256 摘要的 `httpPlugins`。
- `--allow-missing-scripts`：允许离线校验声明了远端 `script-url` 但尚未预取的插件。
- `--http-mitm`、`--http-mitm-exclude <pattern>`（可重复）、`--http-rewrite`：设置 HTTP 评估上下文。
- `--error-format <text|json>`：错误输出格式（默认 `text`）。

### `vole compose`

```sh
vole compose < payload.json > candidate.yaml
vole compose -f ./sub.yaml --global-override ./global.js --override ./local.js > candidate.yaml
vole compose --override ./local.js --check
```

调用 `composeConfig`，按顺序执行全局与当前配置的纯 JavaScript 覆写脚本，默认向标准输出写入完整 YAML。宿主写入 TUN、Controller 等本机设置后可用 `vole -t -f final.yaml` 校验最终启动配置。 [请求示例与执行顺序](invoke-api.md#composeconfig)

- `-f <file>` / `--config <file>`：源 YAML、代理 URI 列表或 Base64 订阅文件（`-` 读取标准输入）。仅提供覆写脚本而省略 `-f` 时，自动注入最小示例配置以便独立验证和演练 `.js` 覆写脚本。
- `--profile-name <name>`：传给覆写脚本的 `profileName`，默认取 `-f` 的 UTF-8 文件主干名，否则为 `"default"`。
- `--global-override <file.js>`：全局 JS 覆写脚本，可重复传入（`-` 读取标准输入），按命令行从左到右的顺序执行。
- `--override <file.js>`：当前配置 JS 覆写脚本，可重复传入（`-` 读取标准输入），在全局覆写之后按命令行从左到右的顺序执行。
- `--check`：不输出完整 YAML，成功时输出紧凑 JSON `{"ok":true,"bytes":<字节数>}` 并退出 0。
- `--error-format <text|json>`：错误输出格式（默认 `text`）。

### `vole explain-route`

```sh
vole explain-route < payload.json
vole explain-route -f ./config.yaml --host api.example.com --mode rule
vole explain-route -f ./config.yaml -d ./data --host sub.cn.example --disabled 0,2
```

调用 `explainRoute`，离线试算指定目标在配置中的命中规则与转发链（严格零网络）。

- `-f <file>` / `--config <file>`：主配置 YAML 文件（必填，`-` 读取标准输入）。
- `-d <dir>` / `--data-dir <dir>`：可选数据目录，只读加载已缓存的本地 GeoData（`geosite.dat`、`geoip.dat`、`Country.mmdb`/`geoip.db`/`geoip.metadb` 与 `ASN.mmdb`），不创建目录、锁文件或发起下载；存在缓存时可在本地直接求值 `GEOSITE`、`GEOIP`（IP 目标）与 `IP-ASN`（IP 目标），缺失时仍保守回退为 `reason: "external"`。
- `--host <domain|ip|url>`：待解析的目标域名、IP 或 HTTP(S) URL（必填）。
- `--mode <rule|global|direct>`：可选路由模式覆写。
- `--disabled <idx1,idx2,...>`：要跳过的逗号分隔主规则索引（非负整数，可重复传入）。
- `--error-format <text|json>`：错误输出格式（默认 `text`）。

### `vole test-http`

```sh
vole test-http < payload.json
vole test-http --plugin ./plugin.yaml --url https://api.example.com/v1/items --http-mitm --execute-scripts
vole test-http --plugin ./plugin.yaml --script https://scripts.example/hook.js=./hook.js \
  --url https://api.example.com/v1/items --method POST --header 'Content-Type: application/json' \
  --request-body ./req.json --response-status 200 --response-header 'Content-Type: application/json' \
  --response-body ./resp.json --http-mitm --execute-scripts
```

调用 `testHttp`，使用显式请求／响应样本离线演算已启用的 HTTP 插件（可选执行内联或预取脚本）。

- `--http-config <file>` / `--plugin <file>`：HTTP 插件 YAML 文件（必填，可重复，`-` 读取标准输入）。
- `--script <url>=<file.js>`：插件 `script-url` 的本地预取 JS 文件（可重复）。
- `--url <http(s)://...>`：待评估的 HTTP(S) 目标 URL（必填）。
- `--method <METHOD>`：请求方法（默认 `GET`）。
- `--header <Name: Value>`：请求头（可重复，按首个 `:` 切分并去除首尾空白）。
- `--request-body <file>`：请求体原始字节文件（最多 256 KiB）。
- `--response-status <code>`：响应状态码（`100`–`599`）。
- `--response-header <Name: Value>`：响应头（可重复，需配合 `--response-status`）。
- `--response-body <file>`：响应体原始字节文件（最多 256 KiB，需配合 `--response-status`）。
- `--execute-scripts`：执行匹配的脚本；未提供任何请求样本参数时自动补齐空请求 `GET` 以便执行请求阶段脚本。
- `--http-mitm`、`--http-mitm-exclude <pattern>`（可重复）、`--http-rewrite`：设置 HTTP 评估上下文。
- `--error-format <text|json>`：错误输出格式（默认 `text`）。

### `vole doctor`

```sh
vole doctor --controller http://127.0.0.1:9090 --secret my-token
vole doctor --controller 127.0.0.1:9090 --log-level warning --log-limit 100
vole doctor --controller unix:///run/vole/controller.sock
```

通过 HTTP/1.1（TCP 或 Unix 域套接字，单次请求 5 秒超时）采集运行中 Vole Controller 的只读诊断快照，向标准输出写入一份 `schema: "vole-doctor-v1"` 的 JSON 文档（包含 `collectedAt`、`controller`、`version`、`configs`、`memory`、`connections`、`rules`、`proxyGroups`、`providers`、`geo` 与 `logs`）：

- `--controller <target>`：Controller 地址（必填），支持 `http://host:port`、`host:port`，Unix 平台另支持 `unix:///path/to/sock` 或 `/path/to/sock`。
- `--secret <token>`：可选 Controller Bearer 认证密钥（不会写入输出 JSON）。
- `--log-level <debug|info|warning|error>`：查询 `/logs` 的日志级别（默认 `info`）。
- `--log-limit <n>`：最多拉取的日志条数（`0`–`512`，默认 `256`）。
- `--error-format <text|json>`：错误输出格式（默认 `text`）。

`connections` 保留 `uploadTotal`、`downloadTotal`、`memory`、`activeCount`、`errors` 及最多 32 条活动连接抽样；`rules` 汇总 `totalCount` 与按 `hitCount` 降序排列的前 20 条 `topHits`；`proxyGroups` 汇总代理组的 `name`、`type`、`now`、`fixed` 与 `memberCount`。可选端点（如 `/connections`、`/providers/proxies`、`/providers/rules`、`/configs/geo`、`/logs`）返回 404 或 5xx 时记录为 `null`，响应体超过 4 MiB 上限时降级为 `{"omitted":true,"reason":"response_body_limit_exceeded"}` 并继续采集其余分段，正常退出 0；Controller 不可达、认证失败（401）或核心 `/version`／`/configs` 失败返回 1；参数错误返回 2。

### `vole generate-ca`

```sh
vole generate-ca < payload.json
vole generate-ca --common-name "Local Test CA" --validity-days 365
```

调用 `generateCertificateAuthority`，生成本地自签名根 CA（PEM、DER Base64 与明文私钥 `privateKeyPem`）。传入参数时不读取标准输入。标准输出包含私钥，重定向落盘前应设置 `umask 077` 或通过受保护的管道/IPC 直接接收，并保存在受保护目录。

- `--common-name <name>`：可选 CA Common Name。
- `--validity-days <days>`：可选有效天数（`1`–`3650`）。

### `vole generate-age`、`vole derive-age` 与 `vole decrypt-age`

与原生 Invoke 的无状态 [AGE](invoke-api.md#age) 方法一一对应，私钥不通过命令行参数直接传入，临时缓冲按阶段清零：

```sh
vole generate-age
vole derive-age < payload.json
vole derive-age --key-file ./identity.key
vole decrypt-age < payload.json
vole decrypt-age --key-file ./identity.key -f ./config.age > config.yaml
```

- `vole generate-age`：不读取标准输入，调用 `generateAgeIdentity` 输出 `{"privateKey":"...","recipient":"..."}` JSON。
- `vole derive-age`：无参数时从标准输入读取 JSON payload；参数模式通过 `--key-file <file>`（`-` 读取标准输入中的私钥原文）调用 `deriveAgeRecipient`，输出 `{"recipient":"..."}` JSON。
- `vole decrypt-age`：无参数时从标准输入读取 JSON payload 并输出 `{"plaintextBase64":"..."}` JSON；参数模式接受 `--key-file <file>`（必填）、`-f <file>` / `--input <file>`（必填密文文件，`-` 从标准输入读取原始密文字节，最多 16 MiB；不可与 `--key-file -` 同时使用 `-`）与可选 `--max-bytes <n>`（默认 `8388608`，范围 `1`–`8388608`），解密后直接向标准输出写入原始明文字节。

### `vole measure-delay`

```sh
vole measure-delay -d /path/to/data < payload.json
```

调用 `measureDelay`，连接候选节点并发送 HTTP HEAD 测量延迟。使用 `warm: true` 时要求同一连接上的第二次请求成功。支持 `-h` / `--help` 查看用法。

## TUN 与发布

TUN 完全由 YAML 配置。Unix 的 `tun.file-descriptor > 0` 借用宿主 fd，内核只关闭自己的副本；
省略或为 0 时 Linux/macOS 可根据 `tun.device` 创建或打开原生 TUN。
Windows CLI 固定使用 Wintun，DLL 由宿主提供；Windows FFI 编译时可选择 Wintun 或 UWP。
Linux 自建 TUN 的自动路由与 DNS 接管由 Core 执行，CLI 直接把配置交给内核。
其他平台和借用 fd 的接口地址、DNS、系统路由及物理出口隔离仍由宿主管理。
平台接入见 [TUN](tun-platform.md) 和 [Windows VPN](windows-vpn.md)。

构建命令、tag 发布矩阵和归档内容统一见 [编译与发布](../scripts/README.md)。
