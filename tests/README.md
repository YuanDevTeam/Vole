# 测试

Core 在宿主机运行明确选定的配置、编解码、内存 I/O 和所有权回归。协议互通与压力由独立的 benchmark 工程运行，执行环境和证据范围见[验收边界](../docs/acceptance.md)。

## 本地检查

按[编译文档](../scripts/README.md)准备原生依赖。Linux 与 macOS 的全目标检查以编译为限：

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-features --lib --bins -- -D warnings
cargo test --locked --all-features --all-targets --no-run
cargo test --locked --manifest-path crates/vole-netstack/Cargo.toml --all-targets
uv run --project scripts --locked python -m unittest discover -s scripts/tests
uv run --project scripts --locked ruff check scripts
uv run --project scripts --locked ruff format --check scripts
```

Windows 编译和测试显式选择 UWP 或 Wintun。CI 的测试范围及构建 profile 由 [Tests workflow](../.github/workflows/test.yml)维护。含真实监听器的整组测试在隔离环境执行。

## 定向回归

按改动选择以下命令。Cargo 过滤器匹配测试名称，核对结果中实际执行的用例数。各组使用合成输入、内存传输或本机临时文件。

### 出口切换和连接复用

以下用例用合成路由和内存连接覆盖换卡、同卡换址、断网、停止与旧池排空。Linux 另执行 Netlink 消息解析用例。

```sh
cargo test --locked --no-default-features --lib egress::tests::
cargo test --locked --features tun --lib -- egress::tests:: resources::carrier::tests:: native_tun_plan_ dns_egress_change mieru_old_route_drains wireguard_same_endpoint_rebinds masque_ip_route_change_rejects
cargo test --locked --features cli --lib platform::linux_network::
```

Windows 两种构建分别运行离线用例。UWP 的模拟切换覆盖双卡在线、主传输失效、过期批准、用户停止与连续恢复。离线测试不证明 Windows 实际转发或重新激活。

```sh
cargo test --locked --no-default-features --features ffi,windows-uwp --lib -- egress::tests:: windows::vpn:: windows::packet_channel:: windows::host::recovery:: windows::session:: platform::capture_routes::
cargo test --locked --no-default-features --features cli,windows-wintun --lib -- egress::tests:: windows_network:: platform::windows_wintun_plan:: platform::capture_routes::
```

单独验证 UWP Provider 的 WinRT 生命周期时，只选择下面的用例，避免同一进程中的其他测试提前保留 MTA。该用例依次启动并退出两个线程，两次使用同一个 WinRT 工厂，不启动 VPN。

```sh
cargo test --locked --no-default-features --features ffi,windows-uwp --lib -- --exact windows::vpn::tests::winrt_factories_survive_separate_provider_threads
```

Windows 另提供默认跳过的 `dialer::windows_binding_tests`。通过 `VOLE_WINDOWS_IF_A`、`VOLE_WINDOWS_IF_B` 指定两个真实的 IPv4 接口索引。`dual_interface_no_send` 只在私有快照里改变优先级。`real_interface_no_send` 监听实际系统变化，按 `VOLE_WINDOWS_STEPS=ABABABA` 等待切换。`wintun_interface_no_send` 还需要管理员权限及测试程序旁的官方 Wintun DLL，创建独立设备并管理测试目标 `10.253.0.5/32` 的路由。各用例只核对绑定，不发送业务流量。

真实切网只在隔离的 benchmark 环境运行。OpenWrt 使用 `matrix --platform openwrt-25 --check-egress`，核对新连接的物理接口、来源、mark、旧流排空、恢复与退出。Windows 分别验证桌面 Wintun 和签名 UWP 包，边界见 [Windows VPN](../docs/windows-vpn.md)。

### 配置、规则和生命周期

```sh
cargo test --locked --features cli,interop-test --lib config::tests::
cargo test --locked --lib geodata::tests::
cargo test --locked --features cli --lib routing::proxy_group::tests::
cargo test --locked --features cli --lib dns::runtime::tests::stale_refresh_
cargo test --locked --features invoke --lib dns::runtime::tests::dns_source_replacement_
cargo test --locked --features invoke --lib dns::source::tests::replacement
cargo test --locked --features invoke --lib controller::secure_tests::
cargo test --locked --features cli --lib invoke::foreground::tests::
cargo test --locked --no-default-features --features cli --lib invoke::compose::tests::
cargo test --locked --features cli --lib invoke::tests::envelope_and_payload_are_strict -- --exact
cargo test --locked --features invoke --lib invoke::tests::update_dns_network
cargo test --locked --features cli --bin vole cli::tests::
```

覆盖配置准入、GeoData、选择与缓存、资源回收、Controller 内存传输和 Invoke 边界。全量 `invoke::tests::` 含监听用例，宿主执行应使用明确的过滤器。集成范围见[HTTP 会话边界](../docs/http-processing.md#会话边界)及 [Invoke API](../docs/invoke-api.md)。

`invoke::compose::tests::` 验证完整覆写文件、全局与当前配置的列表顺序、同文件先声明后脚本、失败回滚和执行预算。Linux 隔离环境可另运行 `invoke::tests::start_accepts_final_yaml_after_host_replaces_composed_tun`，将宿主写入 TUN 设置后的最终 YAML 交给实例。

CLI 启动 DNS 快照参数和 Linux 文件校验使用以下定向检查：

```sh
cargo test --locked --features cli --bin vole cli::tests::dns_network_flag_transports_the_file_path_only_for_run_and_validate -- --exact
cargo test --locked --features cli --lib invoke::foreground::tests::dns_network_snapshot_
```

### 协议与传输

```sh
cargo test --locked --features cli,interop-test --test tuic_memory
cargo test --locked --features cli,interop-test --test grpc_pool --test grpc_protocol_pool
cargo test --locked --features cli,interop-test --test sing_mux
cargo test --locked --features cli,interop-test --test shadowsocks_backpressure --test shadowsocks_uot
cargo test --locked --features cli,interop-test --lib outbound::vless::encryption::records::tests::
cargo test --locked --features cli,interop-test --lib transport::quiche_h3::tests::
cargo test --locked --features cli,interop-test --lib transport::h2_write::tests::
cargo test --locked --features cli,interop-test --lib transport::smux::tests::
cargo test --locked -p vole-blake3-raw --test derive
```

内存对端可验证实际编解码、信用和背压、取消、半关闭与 owner 退出。各协议在真实 TUN 的数据路径、配置组合和容量由 benchmark 分别验证。平台及协议功能见 [出站契约](../docs/outbounds.md)。

### TUN 与内存

```sh
cargo test --locked --features cli --lib tun_runtime::tests::
cargo test --locked --features cli --lib platform::tun_rs_io::tests::
cargo test --locked --manifest-path crates/vole-netstack/Cargo.toml mapped_rx_
```

前两项在 Unix 验证内存 Dispatcher 或 socketpair 的包边界、描述符所有权与取消。接收映射回归检查容量、缓存和 Stop。真实 TUN fd、设备路径和 `phys_footprint` 使用对应平台的实际证据。[TUN 平台层](../docs/tun-platform.md)

## HTTP 处理与 Invoke

```sh
cargo test --locked --features invoke --lib http_processing::config::document::selector_sharing_tests::
cargo test --locked --features invoke --lib http_processing::config::tests::
cargo test --locked --features invoke --lib http_processing::script_config::tests::
cargo test --locked --features invoke --lib http_processing::script_message::tests::
cargo test --locked --features invoke --lib http_processing::tests::ingress_memory_tests::
cargo test --locked --features invoke --lib http_processing::h1_boundary_tests::
cargo test --locked --features invoke --lib http_processing::h2_tests:: -- --test-threads=1
cargo test --locked --features invoke --lib http_processing::h2_frame_validation::
cargo test --locked --features invoke --lib shared_collector
cargo test --locked --features invoke --lib outbound::connector::http_reuse_memory_tests::
cargo test --locked --features invoke --lib invoke::http::tests::
cargo test --locked --features invoke --lib invoke::http::evaluation::tests::
cargo test --locked --features invoke --lib invoke::tests::managed_plugin_validation
cargo test --locked --features invoke,http-diagnostics --lib invoke::tests::http_diagnostics_
```

该组覆盖规则与脚本静态校验、共享入口与原始 URL、内存 H1/H2 回包和分阶段匹配、正文的收集和回放、静态复用资格、私密输入与只读诊断。macOS 的真实脚本后端测试串行运行，避免独立用例争用进程内的单个执行许可：

```sh
cargo test --locked --features invoke --lib http_processing::tests::script_h1_tests:: -- --test-threads=1
cargo test --locked --features invoke --lib http_processing::scripts::tests:: -- --test-threads=1
cargo test --locked --features invoke --lib platform::apple_runtime_qos::tests::
```

这些 Apple 用例验证本进程的事务、JSC 和线程请求等级。HTTPS 客户端信任、物理设备包 I/O 与性能单独运行。[HTTP 处理](../docs/http-processing.md) · [诊断 Invoke](../docs/invoke-api.md#方法)

跨平台用例共用 [HTTP JS 插件](fixtures/http-js-platform.yaml)。离线验收检查请求 bytes、响应 UTF-8、非法结果回退和本地响应。在 Linux 上运行同一份 fixture 和 QuickJS-NG 适配器回归：

```sh
cargo test --locked --profile ci-release --features invoke,http-js-quickjs --lib quickjs_engine::tests:: -- --test-threads=1
cargo test --locked --profile ci-release --features invoke,http-js-quickjs --lib platform_fixture_rewrites_each_origin_through_test_http
```

独立 benchmark 的 Android HTTP JS 功能探针从指定的 Core 源码目录加载同一份插件。它通过 JNI 和真实 TUN 验证明文 HTTP、HTTPS/H1、HTTPS/H2、重连与 Stop。独立原站校验请求改写，探针校验响应及实际 HTTP 版本。

## Windows原生检查

在 x64 MSVC 开发者 shell 中按[编译文档](../scripts/README.md)准备
`vole-scripts deps --backend uwp --target x86_64-pc-windows-msvc` 输出的环境变量，
然后运行共用 `testHttp` fixture 和三个 QuickJS-NG 适配器回归：

```powershell
cargo test --locked --target x86_64-pc-windows-msvc --profile ci-release --no-default-features --features ffi,windows-uwp --lib invoke::http::evaluation::tests::platform_fixture_rewrites_each_origin_through_test_http -- --exact --test-threads=1
cargo test --locked --target x86_64-pc-windows-msvc --profile ci-release --no-default-features --features ffi,windows-uwp --lib quickjs_engine::tests:: -- --test-threads=1
```

适配器回归覆盖字节视图偏移和 Unicode 输出、文本转换分配前的预算准入，以及
未插桩脚本的超时、取消和后续调用恢复。

WinRT 同源复用的回归使用内存路由表、双工流和内存 H3 对端，覆盖无调参提示的叶节点、失效凭据、取消唤醒及 h2mux 的独立调参。可在相同的 MSVC 环境下运行以下筛选。

```powershell
cargo test --locked --profile ci-release --no-default-features --features ffi,windows-uwp,interop-test --lib windows_bound_origin
cargo test --locked --profile ci-release --no-default-features --features ffi,windows-uwp,interop-test --lib bound_connect_reuse_preserves_leaf_and_ingress
cargo test --locked --profile ci-release --no-default-features --features ffi,windows-uwp,interop-test --lib windows::route_epoch::tests::
cargo test --locked --profile ci-release --no-default-features --features ffi,windows-uwp,interop-test --lib winrt_bound_carrier_origin
```

内存 profile 的名称选择测试使用 Windows UWP feature：

```sh
cargo test --locked --no-default-features --features ffi,windows-uwp --lib windows::host::tests::
```

构建 UWP DLL 后，在同架构 Windows/Python 上检查 C ABI 与 COM 所有权：

```sh
python scripts/check_windows_com.py --dll dist/windows/arm64/uwp/vole.dll
```

x64 产物使用 `dist/windows/x64/uwp/vole.dll`。设备 VPN、包内调用和 Wintun 的验证范围见 [Windows VPN](../docs/windows-vpn.md)。

## 网络与压力

```sh
container-benchmark interop --source vole=/path/to/Vole
container-benchmark stress --source vole=/path/to/Vole
container-benchmark compare --source vole=/path/to/Vole
```

`interop --list` 离线列出组合。网络验收使用真实 TUN，Mac socketpair 模拟另记路径和结果。Controller 仅用作管理入口。外部 benchmark 负责对端、负载和过程记录。[测试隔离](../docs/testing-isolation.md) · [验收边界](../docs/acceptance.md)
