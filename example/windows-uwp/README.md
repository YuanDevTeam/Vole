# Vole Windows UWP VPN 最小集成

本示例演示如何把 Vole 的 `Windows.Networking.Vpn` Provider、每会话完全信任运行时和一个最小命令行前台打进同一个 MSIX，并通过 `VoleWindowsVpnInvoke` 创建、连接、查询和停止系统 VPN。

> 这里的 “UWP” 指 Windows 的 UWP VPN Provider 模型。Vole **不支持纯 AppContainer 前台直接承载完整集成**：profile/snapshot 管理必须由同包的完全信任进程执行，Session Host 则由 Provider 激活。已有纯 UWP UI 时，应增加一个完全信任 broker；不要从 UWP UI 直接调用桥接接口。

## 最小架构

```text
VoleUwpDemo.exe（完全信任前台）
  └─ VoleWindowsVpnInvoke
       ├─ 发布不可变配置快照
       ├─ 创建/更新同包 VPN profile
       └─ ConnectProfileAsync

vole-windows-vpn-host.exe + vole.dll（AppContainer Provider）
  ├─ VpnChannel / routes / DNS assignment / packet buffers / physical network
  └─ FullTrustProcessLauncher
       └─ vole-windows-session-host.exe（每次连接一个完全信任进程）
            └─ 完整 Vole：netstack / DNS / rules / outbounds
```

前台退出不会停止 VPN。Provider 或 Session Host 退出、管道损坏、非法 frame 或物理网络变化会失败关闭当前 VPN。

## 文件

| 文件 | 用途 |
| --- | --- |
| `demo.cpp` | 最小完全信任宿主；读取 YAML，调用 revision-3 Windows bridge |
| `demo.yaml` | 无真实凭据的生命周期示例；把流量交给 `127.0.0.1:1080` SOCKS5 |
| `AppxManifest.xml.in` | 完整最小 MSIX manifest，包括 Provider、Session Host 和受限能力 |
| `build.ps1` | 构建三项 Vole 产物、编译 demo、打包、签名并可选安装 |

示例没有实现第二套 Provider、netstack、管道协议或 profile 管理代码；这些都由 Vole 现有产物提供。

## 前置条件

- Windows 10 20H2 build 19042 或更新版本；
- `uv`、Visual Studio C++ 工具和 Windows 10/11 SDK；
- 与当前处理器对应的 Rust Windows MSVC target：`aarch64-pc-windows-msvc` 或 `x86_64-pc-windows-msvc`；
- 可用于目标 `Publisher` 的代码签名证书，并已由测试设备信任；
- 与安装包架构一致的 `Microsoft.VCLibs.140.00` Visual C++ Runtime 框架包；
- 旁加载需要开发者模式或组织允许的安装策略；
- Store 发布需要正式 package identity、publisher、`networkingVpnProvider` 与 `runFullTrust` 审批。

`-Publisher` 必须与签名证书的 Subject 一致。指定 `-Thumbprint` 可使用当前用户 `My` 存储中已有的代码签名证书，包括私钥不可导出的证书。使用 PFX 文件时改为传入 `-PfxPath` 和 `-PfxPassword`。两种签名参数互斥，证书准备由调用方负责。

## 构建与安装

在仓库根目录执行：

```powershell
powershell -ExecutionPolicy Bypass -File example/windows-uwp/build.ps1 `
  -Version 1.0.0.0 `
  -PfxPath C:\path\to\development.pfx `
  -PfxPassword '<password>' `
  -Publisher 'CN=Development Publisher' `
  -Install
```

脚本从 Windows 系统注册表自动选择原生 ARM64 或 x64 架构，不接受架构参数。默认通过 `uv run --project scripts --locked vole-scripts build windows --backend uwp` 构建 Vole，读取 `dist/windows/<arch>/uwp` 中的产物；已经生成当前架构产物时可以加 `-SkipVoleBuild`。输出位于：

```text
dist/windows-uwp-demo/Vole.UwpDemo.Dev_<version>_<arch>.msix
```

可以通过 `-SkipVoleBuild -VoleDist <目录>` 读取其他位置的同架构 UWP 产物。`-BuildDirectory <目录>` 和 `-OutputDirectory <目录>` 分别指定打包中间产物和签名 MSIX 的目录。省略 `-Install` 时只生成安装包。

更新已安装包前必须先停止 VPN，并把四段式 MSIX 版本提高。架构必须在 demo、`vole.dll`、Provider Host、Session Host 和 manifest 中保持一致。

## 运行最小 demo

安装后重新打开终端，让 App Execution Alias 生效：

```powershell
vole-uwp-demo.exe environment
vole-uwp-demo.exe status

$config = (Resolve-Path example/windows-uwp/demo.yaml).Path
vole-uwp-demo.exe start $config
vole-uwp-demo.exe status
vole-uwp-demo.exe stop
```

典型响应：

```json
{"success":true,"data":{"status":"disconnected","snapshotToken":null},"error":""}
```

`start` 成功时返回 `connected` 和内容寻址的 `snapshotToken`。不要解析错误文本判断状态；使用 `success` 和 `data.status`。

需要自定义桥接 payload 时，运行 `vole-uwp-demo.exe invoke <request.json>`。请求文件使用 UTF-8，可带 BOM，JSON 内容最多 1 MiB。命令沿用同一个串行锁和桥接入口，将 JSON 响应写到标准输出。

`demo.yaml` 只用于 lifecycle smoke：

- 它不包含真实凭据；
- 它假设外部 SOCKS5 服务监听 `127.0.0.1:1080` 并支持 UDP；
- 未启动 SOCKS5 时 VPN 仍可进入 Connected，但业务流量会按流失败；
- `dns.enable: false` 表示 TCP/UDP 53 保留原目标并作为普通流量走 SOCKS5；
- 外部 SOCKS5 服务自行负责其外层 socket 的 VPN 绕过和进程生命周期。

要验证真实流量，请把命令中的 YAML 换成自己的合法 Vole TUN 配置，或先启动符合上述约束的外部 SOCKS5 服务。不要把真实配置、secret 或响应前的完整请求写入日志。

## 前台调用契约

`demo.cpp` 直接链接构建产物的 `vole.dll.lib`，运行时从同目录加载 `vole.dll`：

```cpp
#include "vole_windows_uwp.h"

char* response = VoleWindowsVpnInvoke(request_json);
if (response != nullptr) {
    // 读取 UTF-8 JSON；不要使用 host allocator 释放。
    VoleFree(response);
}
```

约束：

- 请求是 NUL 结尾 UTF-8 JSON，最大 1 MiB；
- revision 固定为 `bridgeVersion: 3`；
- DTO 严格拒绝未知字段；
- 返回内存必须由同一份 `vole.dll` 的 `VoleFree` 释放；
- 调用线程可尚未显式初始化 COM 或已经是 MTA，不能是 STA/ASTA。库为静态 WinRT factory 缓存保留一份进程寿命的 MTA 引用，并配对每次调用的初始化；宿主无需自行持有 MTA，可从不同的短生命周期工作线程串行调用，见 [COM 生命周期](../../docs/windows-vpn.md#com--winrt-生命周期)；
- 桥接命令不能重叠；真实前台应在单进程内串行调用，本命令行 demo 额外用 session-local named mutex 串行化多个 alias 进程；
- 调用进程必须具有当前 MSIX package identity；unpackaged EXE 会失败关闭；
- 不要从 Provider 回调、Session Host 或 AppContainer UI 重入该接口。

最小宿主只使用四个方法：

| 方法 | payload | 用途 |
| --- | --- | --- |
| `getEnvironment` | `{}` | 验证 package identity，返回 PFN 和 LocalState 路径 |
| `getVpnStatus` | 可选 `profileName` | 查询同包指定名称的 profile |
| `startVpn` | `configYaml` + `networkSettings` + `policy` + 可选 `sessionBackend` / `profileName` | 发布 Session Snapshot、配置全局 VPN policy 并连接 |
| `stopVpn` | 可选 `profileName` | 断开同包指定名称的 profile |

本 demo 省略 `profileName`，三个方法都操作默认名称 `Vole`。接入其它宿主时，可以在
这三个请求的 payload 中统一增加 `"profileName":"Example VPN"`；重启后的状态查询
也必须使用相同名称。此设置不是用户节点选择，也不会迁移或删除旧名称的 profile。
完整校验、包隔离和更换名称约束见 [Invoke API](../../docs/invoke-api.md#vpn-profile-名称)。

桥接还提供 `getStartupTaskStatus` 和 `setStartupTaskEnabled`。本 demo 故意不声明 StartupTask，避免登录时启动一个无 UI 的命令行工具；产品需要该能力时，再声明 `xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10"`、把 `desktop` 加入 `IgnorableNamespaces`，并在前台 `<Application>` 下增加：

```xml
<desktop:Extension Category="windows.startupTask"
                   Executable="YourHost.exe"
                   EntryPoint="Windows.FullTrustApplication">
  <desktop:StartupTask TaskId="VoleStartup"
                       Enabled="false"
                       DisplayName="Your App" />
</desktop:Extension>
```

## `startVpn` 请求

最小请求形状：

```json
{
  "bridgeVersion": 3,
  "method": "startVpn",
  "payload": {
    "configYaml": "tun:\n  enable: true\n  mtu: 1400\n...",
    "networkSettings": {
      "ipv4Address": "192.168.3.1",
      "ipv6Address": "fd00::2",
      "dnsIpv4Address": "223.5.5.5",
      "dnsIpv6Address": "2400:3200::1"
    },
    "policy": {
      "alwaysOn": false,
      "allowLocalNetwork": true,
      "excludedCidrs": []
    }
  }
}
```

`networkSettings` 和 `policy` 是 session settings，不属于用户 RAW YAML。Windows VPN 固定覆盖所有应用；policy 只控制 Always On capability、本地子网旁路和目标 CIDR 旁路。

`networkSettings` 约束：

- 四项都必填并且必须是对应地址族的合法单播地址；
- TUN 地址不能与同地址族 DNS 地址相同；
- 不能使用 unspecified、loopback、link-local、multicast，IPv4 也不能使用 broadcast；
- 配置内容或任一地址变化时，活动会话不会 hot-swap，必须先 `stopVpn`；
- 完全相同的配置、地址和 policy 重复 `startVpn` 是幂等查询，不创建第二个 Session Host。

`policy.excludedCidrs` 最多 64 项，必须是规范 network/prefix；拒绝重复、host bits、`/0`、禁用 IPv6 时的 IPv6 项和 VPN DNS overlap。`alwaysOn` 只声明 profile capability，实际自动连接仍由 Windows 用户设置和 active profile 决定。

Vole 会校验 YAML、发布 `vole-session-v2:` 内容寻址 Session Snapshot，并把 token、解析后的顶层 IPv6 开关、四个地址和 policy 写入最大 4 KiB 的 profile custom configuration。调用方不要自行创建另一个 `VpnPlugInProfile` 或维护第二份 Snapshot。

需要让 Session Host 同会话监督 package-local 进程时，可以额外提交 `sessionBackend.processes`；每项只有 `executableRelativePath` 和 `arguments`。第一版不管理端口、UDP、readiness 或进程业务配置，完整契约见 [Windows 会话运行时](../../docs/windows-vpn.md)。本 demo 不携带 backend。

## Manifest 契约

`AppxManifest.xml.in` 中以下值是当前 Vole 代码契约：

| Manifest 项 | 必须值/规则 |
| --- | --- |
| Application 数量 | `1` |
| Session Host extension | `windows.fullTrustProcess` / `vole-windows-session-host.exe` |
| Provider executable | `vole-windows-vpn-host.exe` |
| Provider background EntryPoint | `Vole.VpnBackgroundTask` |
| Provider runtime / trust | `windowsApp` / `appContainer` |
| in-process server path | `vole.dll` |
| activatable class | `Vole.VpnBackgroundTask`，`ThreadingModel="both"` |
| capabilities | `internetClientServer`、`privateNetworkClientServer`、`runFullTrust`、`networkingVpnProvider` |
| minimum desktop OS | `10.0.19042.0` |

可以修改 identity、publisher、版本、主 Application Id/EXE、显示名称、图标和 app execution alias。不要删除 Session Host/Provider extensions 或修改 `Vole.VpnBackgroundTask`。VPN profile 名称由桥接 payload 的 `profileName` 选择，缺省为 `Vole`；可选 StartupTask 仍固定使用 `VoleStartup`，不随 profile 名称变化。两者都按 package family 隔离。

三项 Vole 文件必须位于 package 根目录：

```text
vole.dll
vole-windows-vpn-host.exe
vole-windows-session-host.exe
```

不要加入 Wintun、`LoopbackAccessRules` 或 `CheckNetIsolation` exemption。Provider 的 loopback 唤醒、同包命名管道、`/1 + /1` 路由、DNS assignment 和物理 socket 绑定都由 Vole 管理。

## 已有纯 UWP UI 的接入方式

纯 UWP UI 保持 AppContainer；在同一个 MSIX 中增加独立完全信任 broker：

```text
UWP UI
  -> AppService 或受认证的同包 IPC
  -> full-trust broker
  -> VoleWindowsVpnInvoke
```

broker 负责 JSON bridge、命令串行化和结果回传。UWP UI 不接触 YAML 快照路径、VPN profile、Provider 管道或 Session Host PID。broker 也不能复用 `vole-windows-session-host.exe`；Session Host 是 Vole 私有的每会话数据面进程。

本示例用 `VoleUwpDemo.exe` 直接充当完全信任 broker/前台，因此没有加入产品特定的 AppService 协议、UI 和状态持久化。只有确实存在纯 UWP UI 时才增加这层 IPC。

## 生命周期与失败关闭

推荐宿主流程：

1. 启动时调用 `getEnvironment`，确认运行在预期 package family；
2. 调用 `getVpnStatus` 恢复系统真实状态；
3. 用户连接时构造当前 YAML、四个地址和完整 policy，调用 `startVpn`；
4. UI 可以退出，VPN 与 Session Host 继续；
5. UI 重启后再次以 `getVpnStatus` 为权威；
6. 用户断开时调用 `stopVpn` 并等待结果；
7. 只有 Disconnected 时才安装或更新包。

不要在普通代理流失败时自动停止整个 VPN。Provider/Session Host 退出、控制或数据管道 EOF、非法协议、启动超时和物理网络变化由 Vole 自己失败关闭。

## 发布前检查

- 为 ARM64 和 x64 分别构建、签名并验证同架构四产物；
- 从无旁路开发文件的干净检出执行 locked build；
- 在 Windows 10 20H2 与支持的 Windows 11 上执行真实 TUN 测试；
- 验证物理 IPv4/IPv6、DNS enabled/disabled、TCP、UDP、ICMP 和 Stop 清理；
- 执行 WACK，使用 Partner Center 正式 identity/publisher；
- 获得受限能力审批后再提交 Store；
- 发布记录保存 revision、lockfile、产物 hash 和签名结果，不把这些一次性值写回本示例。

详细内部契约见：

- [`../../docs/windows-vpn.md`](../../docs/windows-vpn.md)
- [`../../docs/windows-vpn.md`](../../docs/windows-vpn.md)
- [`../../docs/invoke-api.md`](../../docs/invoke-api.md)
- [`../../docs/acceptance.md`](../../docs/acceptance.md)
