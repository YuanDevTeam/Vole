---
status: accepted
---

# Activate the Windows Session Host from the VPN Provider

A package has one Application but keeps separate full-trust foreground, AppContainer Provider, and full-trust Session Host processes. The Provider launches the Session Host through parameterless `FullTrustProcessLauncher`; the rendezvous token remains untrusted until the Provider binds it to the profile token during the existing handshake, preserving Windows 10 support without another protocol or compatibility path.

## Egress and recovery

The Provider owns the Windows VPN channel, system routes, DNS assignments and paired wake transport. The Session Host selects business paths. With automatic detection disabled, the Host retains the initial physical binding. With explicit automatic detection, the Host proposes local endpoints over the authenticated control pipe. A fresh channel ID and increasing revision identify each proposal. The Provider checks system constraints before the Host can grant the corresponding sources to new flows. Production admits only sources on the anchor adapter.

The [signed test package](../windows-vpn.md#签名测试包的切网验证) can separately exercise a second adapter, same-address transport replacement and a bounded reconnect. Only the reconnect probe allows the former Session Host to outlive a clean Provider exit long enough to request one activation of the original profile. It must first shut down the old runtime and its managed processes. User Stop revokes that permission. The next Provider launches a fresh Host with new pipes and queues. Uncertain shutdown, process failure and timeout end recovery. Production retains the session-scoped process lifetime.
