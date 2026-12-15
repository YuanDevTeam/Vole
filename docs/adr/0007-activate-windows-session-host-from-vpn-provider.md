---
status: accepted
---

# Activate the Windows Session Host from the VPN Provider

A package has one Application but keeps separate full-trust foreground, AppContainer Provider, and full-trust Session Host processes. The Provider launches the Session Host through parameterless `FullTrustProcessLauncher`; the rendezvous token remains untrusted until the Provider binds it to the profile token during the existing handshake, preserving Windows 10 support without another protocol or compatibility path.

## Egress and recovery

The Provider owns the Windows VPN channel, system routes, DNS assignments and paired wake transport. The Session Host selects business paths. With automatic detection disabled, the Host retains the initial physical binding. With explicit automatic detection, the Host proposes local endpoints over the authenticated control pipe. A fresh channel ID and increasing revision identify each proposal. The Provider checks system constraints before the Host can grant the corresponding sources to new flows. The anchor remains the wake transport. Other adapters require a challenge and echo on that transport, matching physical sources and compatible channel routes. With automatic routing enabled the Provider applies the declared capture ranges while preserving mandatory DNS and local-network policy.

An automatic session can outlive a confirmed loss of its wake adapter or required route assignment. The former Host releases the runtime, managed processes and pipes, verifies an orderly Provider exit and waits for a usable physical default. It may request one activation of the same disconnected profile. User Stop revokes that permission. Each new Provider launches a fresh Host with separate queues and a new generation. Always On belongs to Windows. Uncertain shutdown and process failure never permit a restart.

[Signed package checks](../windows-vpn.md#签名测试包的切网验证) distinguish business handover, automatic reactivation and same-address transport replacement. Only the last operation requires a replacement probe.
