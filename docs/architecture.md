# Vela: архитектура и план

## 1. Слои приложения

### Android

```
UI-процесс: Tauri WebView (HTML/CSS/JS) + Rust shell (src-tauri)
        │  invoke / events
        │  JNI: старт/стоп, чтение статуса
Kotlin VpnBridge ── filesDir/vpn-status.json ── ProxyVpnService (процесс :vpn)
                                                     │  TUN fd
Rust core (vpn-core): netstack-smoltcp → TCP-потоки → DNS/маршрутизация → outbound
        │
HTTP / SOCKS5 / VLESS / Trojan / Shadowsocks → интернет
```

### Windows

```
UI → Rust shell → Wintun TUN → netstack-smoltcp → routing → outbound
                 └→ sys.rs: системный прокси Windows, автозапуск
```

TUN на Windows реализован через Wintun и требует запуска от имени
администратора. Сокеты ядра (соединение к прокси, direct-правила, прямой DNS)
принудительно привязываются к физическому интерфейсу через
`IP_UNICAST_IF`/`IPV6_UNICAST_IF`, поэтому нет петли «прокси → собственный TUN».
Адрес прокси резолвится до установки маршрутов и закрепляется на время сессии.
LAN-подсети остаются прямыми за счёт более специфичных маршрутов — это
маршрутный split tunneling. Per-app split tunneling на Windows потребует
отдельного слоя WFP (см. P2).

## 2. Из чего состоит код

| Компонент | Где | Ответственность |
|---|---|---|
| Ядро | `core/` (`vpn-core`) | Всё сетевое: протоколы, TLS, DNS, routing, TUN, статистика |
| TUN | `core/src/engine/tun.rs` | `VpnService` fd → netstack-smoltcp, TCP-потоки, перехват DNS |
| DNS | `core/src/engine/dns.rs` | Разбор ответов, TTL-кэш `IP → домен` |
| Routing | `core/src/engine/routing.rs` | `proxy_domains` > direct > LAN/RU > режим по умолчанию |
| Outbound | `core/src/engine/outbound.rs` | Выбор сервера, TLS/WS, HTTP CONNECT, SOCKS5, direct |
| Протоколы | `vless.rs`, `trojan.rs`, `ss.rs`, `tls.rs`, `ws.rs` | VLESS, Trojan, Shadowsocks AEAD, TLS, WebSocket |
| Inbound | `socks5.rs`, `http.rs` | Локальный mixed-прокси для Windows и режима «Только порт» |
| Relay | `relay.rs` | Двунаправленная перекачка байт |
| Замер | `probe.rs` | Задержка серверов |
| Tauri shell | `src-tauri/src/lib.rs`, `state.rs`, `runner.rs` | Команды UI, состояние, подключение/отключение, хранение |
| Windows | `src-tauri/src/sys.rs` | Системный прокси WinINet, восстановление, автозапуск |
| Android JNI | `src-tauri/src/android.rs` | Мост Rust ↔ Kotlin: запуск сервиса, поллер статуса, TUN handle, установка APK |
| Kotlin | `gen/android/.../ProxyVpnService.kt`, `VpnBridge.kt`, `VpnNative.kt`, `VpnStatus.kt` | Разрешение VPN, foreground-сервис в `:vpn`, TUN fd, общий файл статуса |
| Обновления | `src-tauri/src/update.rs` | `update.json`, SHA256, загрузка APK/exe, установка |
| UI | `ui/` | Чистые HTML/CSS/JS, тёмная тема, без сборщика |

### Почему Kotlin всё-таки есть

`android.net.VpnService`, `ParcelFileDescriptor`, foreground-уведомление и
разрешение VPN — это Java/Kotlin API. Полностью убрать Kotlin нельзя, но его
слой минимальный: только платформенные вызовы. Вся логика, трафик, TLS,
протоколы и маршрутизация — в Rust. Аналогично UI: Tauri использует системный
WebView (WebView2 на Windows, Android WebView). Переписать UI на egui/Slint
можно, но это ухудшит ввод текста, доступность и мобильный UX; выигрыша по
сети/безопасности нет.

## 3. Поток пакета на Android

1. Приложение просит `VpnService.prepare()`, пользователь подтверждает.
2. `ProxyVpnService` создаёт TUN: `10.111.0.2/32`, IPv6 `fd00:111::2/128`,
   маршруты по умолчанию, DNS `1.1.1.1`. Своё приложение исключается через
   `addDisallowedApplication`, чтобы не было петли.
3. fd передаётся в Rust `VpnNative.startTun`.
4. `netstack-smoltcp` принимает IP-пакеты и отдаёт TCP-потоки.
5. DNS (UDP/53) перехватывается: для проксируемых доменов запрос идёт TCP
   через upstream, для direct — напрямую. Ответ кэшируется по TTL.
6. По `IP → домен` выбирается правило. `proxy_domains` имеет приоритет,
   частные/LAN-адреса идут напрямую.
7. TCP-поток уходит в `outbound`: HTTP CONNECT, SOCKS5, VLESS, Trojan,
   Shadowsocks или direct.
8. Сервис пишет статус и трафик в общий файл; UI-процесс опрашивает его и
   рассылает Tauri events.

### Фон и два процесса

- VPN-сервис объявлен с `android:process=":vpn"`: TUN и Rust-netstack живут
  отдельно от UI.
- UI-процесс (Tauri) может завершиться при закрытии Activity — при следующем
  запуске он поднимается чисто, без серого экрана.
- Сервис — foreground с постоянным уведомлением и кнопкой «Остановить».
- `android:stopWithTask="false"` — свайп из недавних не убивает сервис.
- `START_NOT_STICKY` и явный `ACTION_STOP`: сервис не перезапускается со
  старым интентом после ручной остановки.
- Состояние сервис пишет в `filesDir/vpn-status.json` атомарно, UI опрашивает
  его через `VpnBridge.status()` раз в секунду.
- `VpnBridge.syncStatus()` дополнительно подтягивает статус при возврате в
  Activity.

## 4. Производительность и размер

- Всё горячее — Rust: TLS (rustls + ring), AEAD, relay, DNS, TCP-стек.
- Нет Go, нет sing-box/Xray/libbox, нет лишнего процесса.
- `Cargo.toml`: `lto = true`, `codegen-units = 1`, `strip = true`,
  `opt-level = "s"`, `panic = "abort"` — маленький бинарь.
- UI без React/Vue: один HTML, один CSS, один JS.
- Debug APK большой из-за отладочных символов и debug-сборки Rust; release
  APK будет значительно меньше. Следующий шаг — подписанный release APK.

### Автообновление

- `dist/update.json`: `built_at`, `notes`, ссылки и SHA256 для APK/exe.
- Android: `built_at` > `PackageManager.lastUpdateTime` → скачать APK →
  проверить SHA256 → отдать через `FileProvider` → открыть системный
  установщик.
- Windows: `windows_built_at` > mtime exe → скачать exe → проверить SHA256 →
  PowerShell-скрипт ждёт выхода Vela, заменяет файл и запускает новую версию.
- Тихая установка на Android без root невозможна: пользователь подтверждает
  установку и разрешает «Установка неизвестных приложений».

## 5. Безопасность

- Логин/пароль/адрес прокси не вшиваются в APK: хранятся в `data.json`
  внутри каталога приложения.
- TLS-сертификаты проверяются через `webpki-roots`.
- Нет телеметрии и внешних аналитических SDK.
- Debug APK не аудирован. App-level kill switch (`setBlocking`) и инструкция
  для always-on есть; системный always-on включается в настройках Android.
- Windows TUN при аварийном завершении оставляет маршруты в мёртвый адаптер —
  это fail-closed, но требует повторного запуска от администратора.
- Для чувствительных данных нужен release-билд и включённый kill switch.

## 6. План

### P0 — стабильность (сейчас)

- [x] Фоновый VPN: foreground-сервис, `stopWithTask=false`, `START_NOT_STICKY`, явный `ACTION_STOP`.
- [x] VPN в отдельном процессе `:vpn`; UI перезапускается без серого экрана.
- [x] Статус и трафик через общий файл; синхронизация после пересоздания Activity.
- [x] Логотип: adaptive icon, monochrome, Windows `.ico`, UI.
- [x] Автообновление Android/Windows через `update.json`.
- [ ] Проверить на живом Pixel: свернуть, открыть, свайпнуть из недавних.
- [ ] Подписанный release APK.

### P1 — управление и защита

- [x] Kill switch / always-on VPN: приложение не откатывается в direct при падении VPN/DNS,
      `VpnService.Builder.setBlocking`, плюс инструкция ниже; полный system kill switch включается в Android VPN-настройках.
- [x] Раздельное туннелирование по приложениям Android: `addAllowedApplication` /
      `addDisallowedApplication` + выбор пакетов в UI.
- [x] SNI-сниффинг TLS ClientHello для роутинга по домену без нашего DNS (устойчивость к DoH).
- [x] Автопереподключение при смене Wi-Fi/LTE, `setUnderlyingNetworks`, `NetworkCallback`, перезапуск TUN.
- [x] Уведомление: имя сервера, скорость, кнопка «Стоп».
- [x] Импорт QR-кодом (`rqrr` + `image`, PNG/JPEG/GIF/WEBP), вставка из буфера, быстрый connect.

### P2 — сеть

- [x] UDP через SOCKS5 UDP ASSOCIATE: локальный listener + upstream relay.
- [x] Windows TUN (Wintun): адрес, маршруты, DNS, удаление адаптера при остановке,
      физ. интерфейс для сокетов ядра и маршрутный split tunneling (LAN/direct).
      Per-app split на Windows (WFP) — отдельная задача, не входит в текущий P2.
- [x] IPv6 DNS и корректная работа в IPv6-only сетях (адрес/маршрут/DNS v6).
- [x] Health-check и автоматический выбор лучшего сервера.
- [ ] Runtime-проверка: Windows TUN под администратором, Pixel, IPv6-only сеть.

### P3 — протоколы

- [ ] VMess.
- [ ] Reality, Vision/XTLS.
- [ ] Hysteria2, TUIC (QUIC).
- [ ] gRPC, HTTP/2, HTTPUpgrade.
- [ ] SS-плагины, подписки в разных форматах, rule-sets/GeoIP.

### P4 — продукт

- [ ] Подпись release, CI.
- [x] Автообновление Android/Windows через `update.json`.
- [ ] Краш-логи и диагностика без секретов.
- [ ] Fuzz-тесты парсеров, аудит протоколов.
- [ ] Локализация RU/EN.

## 7. Критерии готовности

- VPN не отключается при сворачивании, закрытии и свайпе из недавних.
- После перезапуска приложения статус и трафик совпадают с реальностью.
- Ни один пакет не уходит в обход VPN, кроме direct-правил.
- APK не содержит логина, пароля и адреса прокси.
- Release APK устанавливается на чистом Pixel без отладочных разрешений.
