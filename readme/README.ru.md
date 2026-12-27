# Vole

<p align="center">
  <a href="../README.md">English</a> · <a href="./README.zh_CN.md">简体中文</a> · Русский
</p>

Vole — прокси-ядро на Rust для VPN-клиентов и локальных прокси, доступное как нативная библиотека и CLI переднего плана. Оно маршрутизирует TCP/UDP-трафик через прямые соединения, прокси-узлы, группы и цепочки, объединяя DNS, GeoData и кроссплатформенную плоскость данных TUN.

Конфигурация использует **YAML в стиле Mihomo в пределах поддерживаемых возможностей**. Приоритет Vole — оптимизация памяти и достижение целевой пропускной способности. Совместимость означает взаимодействие с listener Mihomo и официальными серверами протоколов без требования одинакового поведения каждого поля; см. [принципы совместимости](../docs/mihomo-compatibility.md#兼容原则).

## Что умеет Vole

- **Принимать трафик приложений и VPN:** пересылка HTTP, CONNECT и Upgrade; SOCKS5 CONNECT и UDP ASSOCIATE; IPv4/IPv6-пакеты TUN, предоставленные хостом.
- **Маршрутизировать трафик:** режимы rule/global/direct; домены, IP и порты источника и назначения, TCP/UDP, GeoSite/GeoIP, наборы правил и логические условия; правила процессов/UID на поддерживаемых платформах, именованные direct/dns/reject и встроенные действия маршрутизации.
- **Выбирать прокси и строить цепочки:** вложенные группы select/url-test/fallback/load-balance, проверки доступности и сохранение выбора; `dialer-proxy` ссылается на узлы или группы. Существующие соединения сохраняют свой маршрут.
- **Обрабатывать DNS:** hosts, отдельные bootstrap/узловые/прямые резолверы, UDP/TCP/DoH/DoT/DoQ, политики по доменам/GeoSite/rule-set, fallback, ограниченный кеш, redir-host и постоянные fake-IP; перехват DNS в TUN по конфигурации.
- **Определять трафик для маршрутизации:** HTTP/1, HTTP/2 и TLS для TUN и mixed TCP; QUIC v1/v2 для TUN и ассоциаций SOCKS5 UDP, условия принудительного анализа и исключения, настраиваемая замена назначения. Ответы на ICMPv4/ICMPv6 Echo формируются локально.
- **Управлять ресурсами:** HTTP/file/inline providers узлов и правил, подписки URI/Base64/AGE, динамические группы, фильтры и переопределения; YAML/Text и domain/ipcidr MRS. GeoData полностью загружает выбранные категории, поддерживает маршрутизируемые загрузки и периодические обновления; ошибки обновления сохраняют рабочее состояние. См. [границы GeoData](../docs/geodata.md#内存与安全边界).
- **Предоставлять управление:** состояние групп и ресурсов, список и закрытие соединений, счётчики правил, действующая конфигурация, ограниченные потоки WebSocket и DNS-диагностика; поддерживаемые обновления конфигурации, метрики TUN и изолированное измерение задержки. Границы обновлений описаны в [контракте Controller](../docs/controller-api.md).
- **Обрабатывать выбранный HTTP-трафик:** переписывание URL и перенаправления; выборочный MITM для явно разрешённых HTTPS-доменов с CA от хоста и ограниченная потоковая передача H1/H2. Используется [отдельная HTTP-конфигурация](../docs/http-processing.md).

## Прокси-протоколы

В сборке по умолчанию включены перечисленные ниже протоколы. Поддержка UDP зависит от режима протокола и конфигурации узла.

| Протокол | Возможности |
| --- | --- |
| [VLESS](../docs/vless.md) | TCP, WebSocket / HTTPUpgrade, gRPC, HTTP-маскировка первого пакета, [XHTTP H1/H2/H3](../docs/xhttp.md); Vision, Encryption, REALITY, JLS, ECH и sing-mux в поддерживаемых сочетаниях |
| [VMess AEAD](../docs/outbounds.md#vmess-aead) | TCP, WebSocket / HTTPUpgrade, gRPC, HTTP-маскировка первого пакета и legacy H2; TCP/UDP, транспорт без TLS или с поддерживаемыми режимами TLS |
| [Trojan](../docs/outbounds.md#trojan) | TCP/UDP через TLS TCP, WebSocket / HTTPUpgrade или gRPC |
| [Shadowsocks 2022](../docs/outbounds.md#shadowsocks-2022) | TCP/UDP; три алгоритма 2022 и цепочки идентификации AES; плагины obfs, WebSocket, JLS или strict ShadowTLS v3; UoT v2 |
| [AnyTLS](../docs/outbounds.md#anytls) | TLS-сессии и UDP over TCP v2 |
| [HTTP / HTTPS CONNECT](../docs/outbounds.md#http--https-connect) | TCP CONNECT, опциональная аутентификация прокси и TLS |
| [SOCKS5](../docs/outbounds.md#socks5) | CONNECT и UDP ASSOCIATE, с опциональной аутентификацией по имени пользователя и паролю |
| [Hysteria2](../docs/outbounds.md#hysteria2) | TCP/UDP через QUIC, управление пропускной способностью, Salamander/Gecko, смена портов или Realm/STUN и mTLS |
| [TUIC v5](../docs/outbounds.md#tuic-v5) | TCP/UDP через QUIC, native/quic UDP, UoT v2, выбор алгоритма управления перегрузкой; `disable-sni` сохраняет проверку сертификата |
| [WireGuard](../docs/outbounds.md#wireguard) | TCP/UDP через стандартный WireGuard, несколько пиров и DNS узла, с пользовательским IP-стеком |
| [TrustTunnel](../docs/outbounds.md#trusttunnel) | TCP/UDP через H2/H3 CONNECT; аутентификация, проверки состояния, mTLS и ECH |
| [Mieru](../docs/outbounds.md#mieru) | TCP/UDP через транспорт TCP или UDP; мультиплексирование, STANDARD/NO-WAIT и traffic-pattern |
| [MASQUE](../docs/outbounds.md#masque) | TCP/UDP через H2/H3 CONNECT-IP; режим H3 L4 поддерживает только TCP |

VMess, VLESS, Trojan и AnyTLS поддерживают ShadowTLS v3 или JLS на своих поддерживаемых TCP-транспортах; VMess и Trojan также поддерживают REALITY. Ограничения транспортов и взаимоисключение режимов описаны в [общем контракте потоковой безопасности](../docs/outbounds.md#流式安全身份).

Стандартные TLS-соединения поддерживают проверку сертификатов и закрепление сертификата по SHA-256. Поддерживаемые TCP-пути с TLS могут использовать шаблоны ClientHello Chrome, Firefox, Safari или iOS; `client-fingerprint` не зависит от `fingerprint` сертификата. Точные имена и сочетания описаны в [профилях TLS и политике сертификатов](../docs/tls-client-fingerprint.md). Эти функции не гарантируют неотличимость от браузера или произвольные сочетания протоколов.

SS2022 использует официальные Rust-криптографию и кодеки без изменений; Vole инициализирует padding и обрабатывает server-first. См. [контракт Shadowsocks](../docs/outbounds.md#shadowsocks-2022).

## Конфигурация в стиле Mihomo

Используйте привычные структуры `proxies`, `proxy-groups`, `rules`, `dns`, `mixed-port` и `tun`. Например:

```yaml
mixed-port: 1080
allow-lan: false

proxies:
  - name: edge
    type: anytls
    server: proxy.example.com
    port: 443
    password: replace-with-your-password
    client-fingerprint: chrome
    udp: true

proxy-groups:
  - name: Proxy
    type: select
    proxies: [edge, DIRECT]

dns:
  enable: true
  nameserver:
    - "udp://223.5.5.5:53#DIRECT"

rules:
  - GEOSITE,cn,DIRECT
  - GEOIP,cn,DIRECT,no-resolve
  - MATCH,Proxy
```

Замените адрес сервера и учётные данные. GeoSite/GeoIP используют файлы в `<dataDir>/geodata`; отсутствующие необходимые ресурсы загружаются через заданный маршрут. До успешной загрузки соответствующие правила недоступны. См. [конфигурацию](../docs/config.yaml) и [поведение GeoData](../docs/geodata.md).

`mixed-port` принимает HTTP и SOCKS5 на одном TCP-порту и включает SOCKS5 UDP на том же порту. `allow-lan` управляет адресом привязки независимо от `authentication`: если `authentication` отсутствует или равен `[]`, аутентификация не требуется ни на loopback, ни на всех интерфейсах; заданные учётные данные проверяются HTTP и SOCKS5. Поля верхнего уровня `default-proxy`, `port`, `socks-port`, `udp` и `listeners` игнорируются для совместимости с Mihomo; `port` и `udp` прокси-узла сохраняют смысл параметров исходящего соединения.

Поддерживается документированное подмножество конфигурации Mihomo: неизвестные и устаревшие поля игнорируются, неподдерживаемые протоколы и отдельные некорректные узлы в многоузловых конфигурациях пропускаются (при отказе всех поддерживаемых узлов конфигурация отклоняется), при этом сохраняется строгая проверка поддерживаемых полей и оставшегося графа. См. [границы совместимости](../docs/mihomo-compatibility.md) и соответствующие контракты.

Хост запускает экземпляр библиотеки с inline `configYaml`; устройство TUN, дескриптор, MTU, перехват DNS и тайм-аут UDP задаются в `tun`. Платформенные callbacks регистрируются локально в runtime. CLI передаёт параметры через тот же Invoke API, чья операция foreground читает файл `-f`. Для собственного TUN в Linux ядро поддерживает автоматические маршруты и DNS через systemd-resolved; заимствованные fd и сеть платформ приложений остаются под управлением хоста.

## CLI

Сборка исполняемого файла: `uv run --project scripts --locked vole-scripts build cli`. Windows CLI всегда использует Wintun; для выбора backend FFI используйте `build windows --backend wintun|uwp` (по умолчанию UWP). Релизы по тегам публикуют CLI и FFI вместе: Windows CLI использует Wintun, а FFI предлагает оба backend. Цели и состав архивов описаны в [скриптах сборки](../scripts/README.md).

```sh
vole -f /path/to/config.yaml
vole -d /path/to/data -f ./config.yaml
vole -t -f ./config.yaml
```

`-d` задаёт каталог конфигурации и данных, а `-f` независимо выбирает файл конфигурации. Относительные пути отсчитываются от рабочего каталога при запуске. Без `-f` используется `<data-dir>/config.yaml`; каталог по умолчанию — `.config/vole` пользователя с переходом к `XDG_CONFIG_HOME` по правилам Mihomo. `-f -` читает стандартный ввод. `VOLE_HOME_DIR` / `VOLE_CONFIG_FILE` задают значения из окружения; явные параметры имеют приоритет. `-t` только проверяет конфигурацию, `-v` выводит версию и идентификатор сборки, `-h` — справку. Также доступны подкоманды офлайн-валидации, композиции, объяснения маршрута, тестирования HTTP-скриптов, работы с CA/AGE, измерения задержки и диагностики контроллера (`vole doctor`). См. [CLI и релизы по тегам](../docs/cli.md).

## Платформы и интеграция

| Платформа | Интеграция TUN |
| --- | --- |
| iOS / macOS | Дескриптор utun от хоста; macOS также может открыть или создать нативный utun |
| tvOS 17+ | Дескриптор файла utun, предоставленный хостом; ARM64-устройства и симулятор |
| Android | Дескриптор `VpnService` с защитой исходящих сокетов |
| Linux | Настоящий raw-IP TUN с одной очередью через заимствованный fd или устройство, открытое ядром; собственный TUN в Linux поддерживает автоматические маршруты и системный DNS |
| Windows | Взаимоисключающие сборки `windows-wintun` для настольного процесса и `windows-uwp` для пакетного Provider/Session Host; общее ядро |

Vole предоставляет нативные библиотеки и CLI. На Apple, Android и Windows системной сетью и жизненным циклом приложения управляет хост; собственный TUN в Linux дополнительно поддерживает автоматические маршруты и системный DNS. На Unix исходный дескриптор TUN принадлежит хосту; Vole использует и закрывает собственную копию. Публичный API packetFlow от Apple не гарантирует доступ к raw fd, поэтому интеграция с Network Extension и проверка на устройствах остаются ответственностью хоста. См. [интеграцию TUN](../docs/tun-platform.md) и [границы приёмки платформ](../docs/acceptance.md).

Настольный Wintun загружает предоставленный хостом `wintun.dll` из каталога исполняемого файла процесса. Адреса интерфейса, DNS, маршруты и физический выход настраивает хост; Wintun и пакетный UWP требуют отдельных проверок на устройстве. Использование CLI и поставка описаны в [документации CLI и релизов по тегам](../docs/cli.md).

Кроссплатформенный C ABI принимает JSON-запросы через Invoke API:

```c
char *VoleInvoke(const char *request_json);
void VoleFree(char *response);
```

Один публичный экземпляр проходит жизненный цикл `initialize → createInstance → start(configYaml) → stop → destroyInstance`; подготовка выполняется внутри `start`. `validateConfig` не требует инициализации. CLI использует явную операцию foreground Invoke для файлов, окружения, сигналов и очистки. API также предоставляет запросы состояния, статус GeoData и измерение задержки. См. [Invoke API](../docs/invoke-api.md), [Controller API](../docs/controller-api.md) и [пример интеграции Windows](../example/windows-uwp/README.md).

## Документация

- [Указатель документации](../docs/README.md)
- [Справочник конфигурации](../docs/config.yaml)
- [Границы совместимости с Mihomo](../docs/mihomo-compatibility.md)
- [Сборка ядра и платформенных артефактов](../scripts/README.md)
- [CLI и релизы по тегам](../docs/cli.md)
- [Регрессионные тесты ядра](../tests/README.md)
- [Политика ресурсов](../docs/runtime-resource-policy.md)
- [Приёмка и известные ограничения](../docs/acceptance.md)

## Благодарности

Vole использует публичные зависимости и опирается на реализации протоколов и примеры платформенной интеграции:

- Зависимости TUN: локальный [`vole-netstack`](../crates/vole-netstack/README.md) использует [smoltcp](https://github.com/smoltcp-rs/smoltcp), а пакетный I/O на Unix и Windows Wintun — [tun-rs](https://github.com/tun-rs/tun-rs) (Apache-2.0).
- Для проверки языковых тегов в локализованных метаданных HTTP-плагинов используется [oxilangtag](https://crates.io/crates/oxilangtag) (MIT).
- Переопределения на JavaScript и HTTP-скрипты на всех платформах используют [QuickJS-NG](https://github.com/quickjs-ng/quickjs) через [libquickjs-ng-sys](https://crates.io/crates/libquickjs-ng-sys) (оба под лицензией MIT).
- WireGuard: [boringtun](https://github.com/cloudflare/boringtun) (BSD-3-Clause), без host-device, FFI и JNI.
- [Wintun](https://www.wintun.net/): DLL предоставляет хост; Vole её не включает. Исходный [заголовок API](https://github.com/tun-rs/tun-rs/blob/2.8.11/src/platform/windows/tun/wintun.h) в tun-rs имеет copyright 2018–2021 WireGuard LLC и лицензию `GPL-2.0 OR MIT`; при распространении связанных API bindings необходимо сохранить copyright и уведомление об альтернативной лицензии MIT.
- Архитектурные ориентиры для сети и маршрутизации: [clash-rs](https://github.com/Watfaq/clash-rs), [netstack-smoltcp](https://github.com/cavivie/netstack-smoltcp), [Mihomo](https://github.com/MetaCubeX/mihomo), [Xray-core](https://github.com/XTLS/Xray-core) и [Leaf](https://github.com/eycorsican/leaf). Эти проекты не являются зависимостями netstack.
- TLS и Shadowsocks: [rustls](https://github.com/rustls/rustls), [boring](https://github.com/cloudflare/boring), [BoringSSL](https://boringssl.googlesource.com/boringssl/) и [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust). Заимствованный код replay-window сохраняет [уведомления MIT](../src/outbound/shadowsocks/packet_window.rs).
- Интеграция Windows: [windows-rs](https://github.com/microsoft/windows-rs), [UWP VPN Plugin Sample](https://github.com/microsoft/UwpVpnPluginSample), [wireguard-uwp-rs](https://github.com/luqmana/wireguard-uwp-rs), [Maple](https://github.com/YtFlow/Maple) и [YtFlowCore](https://github.com/YtFlow/YtFlowCore).

## Лицензия

[MIT](../LICENSE).
