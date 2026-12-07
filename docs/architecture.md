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
                 ├→ sys.rs: системный прокси Windows, автозапуск
                 └→ wfp.rs: kill switch (ALE_AUTH_CONNECT V4/V6)
```

TUN на Windows реализован через Wintun и требует запуска от имени
администратора. Сокеты ядра (соединение к прокси, direct-правила, прямой DNS)
принудительно привязываются к физическому интерфейсу через
`IP_UNICAST_IF`/`IPV6_UNICAST_IF`, поэтому нет петли «прокси → собственный TUN».
Адрес прокси резолвится до установки маршрутов и закрепляется на время сессии.
LAN-подсети остаются прямыми за счёт более специфичных маршрутов — это
маршрутный split tunneling. Per-app split tunneling на Windows потребует
отдельного kernel WFP callout-драйвера: user-mode фильтры не умеют
перенаправлять выбранные приложения в TUN.

### Windows kill switch (WFP)

- `wfp.rs` открывает динамическую WFP-сессию и создаёт приватный sublayer с
  весом `0xFFFF`, чтобы вердикт был выше MPSSVC.
- На `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` ставится block-all с весом 1 и
  permit-фильтры с большим весом: текущий exe Vela, loopback
  (`FWP_CONDITION_FLAG_IS_LOOPBACK`), интерфейс Wintun по LUID, DHCP и
  ICMPv6 NDP (router/neighbor solicitation/advertisement).
- TUN-адаптер пересоздаётся при каждом подключении, поэтому permit по
  `IP_LOCAL_INTERFACE` обновляется после `start_tun_windows`.
- Динамическая сессия — сознательный fail-open: при штатном выходе фильтры
  снимаются явно, при `Stop-Process`/падении Windows удаляет их вместе с
  сессией, и интернет возвращается. Это защищает от «кирпича» без сети.
- Ограничение: фильтры проверяют новые ALE-потоки. Соединения, установленные
  до включения kill switch, не разрываются. Слой `ALE_FLOW_ESTABLISHED` для
  block/permit не предназначен — документация Microsoft предписывает
  использовать его только callout-драйверам для трекинга состояния.
- ICMP echo и raw-сокеты не входят в ALE-модель и могут обходить блокировку;
  для per-app split нужен kernel callout.

## 2. Из чего состоит код

| Компонент | Где | Ответственность |
|---|---|---|
| Ядро | `core/` (`vpn-core`) | Всё сетевое: протоколы, TLS, DNS, routing, TUN, статистика |
| TUN | `core/src/engine/tun.rs` | `VpnService` fd → netstack-smoltcp, TCP-потоки, перехват DNS |
| DNS | `core/src/engine/dns.rs`, `doh.rs` | Разбор ответов, TTL-кэш `IP → домен`, DoT и минимальный DoH-клиент |
| Routing | `core/src/engine/routing.rs` | `proxy_domains` > direct > LAN/RU > режим по умолчанию |
| Outbound | `core/src/engine/outbound.rs` | Выбор сервера, TLS/WS, HTTP CONNECT, SOCKS5, direct |
| Протоколы | `vless.rs`, `trojan.rs`, `ss.rs`, `tls.rs`, `ws.rs` | VLESS, Trojan, Shadowsocks AEAD, TLS, WebSocket |
| Inbound | `socks5.rs`, `http.rs` | Локальный mixed-прокси для Windows и режима «Только порт» |
| Relay | `relay.rs` | Двунаправленная перекачка байт |
| Замер | `probe.rs` | Задержка серверов |
| Tauri shell | `src-tauri/src/lib.rs`, `state.rs`, `runner.rs` | Команды UI, состояние, подключение/отключение, хранение |
| Windows | `src-tauri/src/sys.rs` | Системный прокси WinINet, восстановление, автозапуск |
| WFP kill switch | `src-tauri/src/wfp.rs` | Динамическая WFP-сессия, block-all на ALE_AUTH_CONNECT, permit для Vela/loopback/TUN/DHCP/NDP |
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
   В настройках можно включить DoT (`dns_mode: dot`, по умолчанию
   `1.1.1.1:853`) или DoH (`dns_mode: doh`, по умолчанию
   `https://cloudflare-dns.com/dns-query`; bootstrap IP подбирается для
   Cloudflare, Google и Quad9, для остальных задаётся вручную). Для DoT
   известные IP получают правильный SNI сертификата (`8.8.8.8` → `dns.google`).
   Шифрованный режим не откатывается в открытый UDP/TCP DNS при ошибке,
   поэтому сбой канала виден как ошибка, а не как утечка. Ответ принимается
   только при совпадении transaction ID, QR-бита, имени вопроса и qtype/qclass;
   чужие датаграммы в direct UDP игнорируются, а не попадают в кэш.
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

- `dist/update.json`: `built_at`, `notes`, `mandatory`, `min_version`,
  `changelog`, ссылки и SHA256 для APK/exe.
- Android: `built_at` > `PackageManager.lastUpdateTime` → скачать APK →
  проверить SHA256 → отдать через `FileProvider` → открыть системный
  установщик.
- Windows: `windows_built_at` > mtime exe → скачать exe → проверить SHA256 →
  PowerShell-скрипт ждёт выхода Vela, заменяет файл и запускает новую версию.
- Тихая установка на Android без root невозможна: пользователь подтверждает
  установку и разрешает «Установка неизвестных приложений».

#### Обязательные обновления и changelog

- Обновление обязательно, если в `update.json` стоит `mandatory: true` или
  установленная версия ниже `min_version`. В этом случае баннер нельзя
  закрыть, а кнопка «Позже» скрыта.
- `changelog` — массив строк. Старый `update.json` без него продолжает
  работать: пункты берутся из `notes` построчно.
- Перед установкой UI вызывает `remember_update`: файл
  `update-changelog.json` сохраняется в каталоге данных.
- После перезапуска `take_update_changelog` один раз отдаёт changelog и
  удаляет файл. Если установка была отменена и время сборки не изменилось,
  окно не показывается (защита по `built_at` с запасом 5 минут).
- `tools/make-update-json.py` формирует новые поля и читает необязательный
  `dist/update-meta.json` (`mandatory`, `min_version`, `changelog`).
- Если `showModal()` не сработал на старте, диалог открывается немодально
  через атрибут `open`, а ошибка попадает в журнал и toast. Молчаливого
  проглатывания ошибок больше нет.

### Один экземпляр и каталог данных

- На Windows/macOS/Linux второй процесс не запускает второе окно: он видит
  занятый `proxy-client.lock`, пишет флаг `show-window` и выходит. Первый
  процесс раз в 700 мс проверяет флаг и показывает окно из трея. Это важно
  после обновления и при повторном клике по ярлыку.
- `VELA_DATA_DIR` переопределяет каталог `data.json`, lock-файла и
  `update-changelog.json`. Переменная нужна для изолированных e2e-тестов:
  на Windows Tauri берёт AppData из системы, а не из `%APPDATA%`.

### Режимы и TUN

- **Весь ПК / VPN (TUN)** — виртуальный адаптер забирает трафик приложений.
  На Android система один раз спрашивает разрешение VPN; на Windows нужен
  запуск от администратора.
- **Системный** — Windows прописывает прокси в WinINet. Приложения, которые
  не учитывают системный прокси, идут напрямую.
- **Только порт** — локальный mixed-прокси `127.0.0.1:2080`, трафик не
  перехватывается. Прокси нужно указать в приложении вручную.
- При смене режима во время активного подключения UI автоматически
  переподключается; кнопка «Применить настройки» нужна только для остальных
  параметров.
- На Android файл `vpn-status.json` от процесса `:vpn` игнорируется, когда
  выбран не TUN-режим: старый `disconnected` не должен перебивать живой
  локальный прокси. Во время старта VPN устаревший `disconnected` также
  игнорируется по времени запуска.
- Если движок уже работает, `runner::connect` синхронизирует статус вместо
  повторного запуска второго listener. При реальной смене режима старое
  ядро останавливается до старта нового.

### Мобильный интерфейс

- Одна вертикальная прокрутка страницы; верхняя панель закреплена, вкладки
  расположены над содержимым. Горизонтальная прокрутка отсутствует на
  ширинах 320–412 px; вложенных горизонтальных скроллов нет.
- QR-код добавляется из изображения (скриншот или фото), камера не
  используется. На компьютере файл можно перетащить в окно. Сценарий
  объяснён в диалоге, ошибки распознавания показываются по-человечески.
- Выбор приложений для Android: поиск по названию/пакету, фильтр
  «Все/Выбранные», счётчики, «Выбрать найденные» и «Снять все».
- Диалоги прокручиваются с начала, даже если `showModal()` попытался
  сфокусировать нижнюю кнопку.

## 5. Безопасность

- Логин/пароль/адрес прокси не вшиваются в APK: хранятся в `data.json`
  внутри каталога приложения.
- TLS-сертификаты проверяются через `webpki-roots`.
- Нет телеметрии и внешних аналитических SDK.
- Debug APK не аудирован. App-level kill switch (`setBlocking`) и инструкция
  для always-on есть; системный always-on включается в настройках Android.
- Windows TUN при аварийном завершении оставляет маршруты в мёртвый адаптер —
  это fail-closed, но требует повторного запуска от администратора.
- Windows WFP kill switch требует прав администратора. Без них настройка
  сохраняется, но UI предупреждает, что фильтры не активны; `snapshot` отдаёт
  `kill_switch_active`, чтобы это было видно.
- WFP-фильтры динамические: при падении Vela они исчезают, поэтому kill switch
  не оставляет пользователя без сети. Обратная сторона — защита не переживает
  аварийное завершение процесса.
- Уже установленные до включения kill switch соединения не разрываются;
  ICMP echo и raw-сокеты не покрываются ALE-блокировкой. Per-app split на
  Windows не реализован и требует kernel callout-драйвера.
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
      В TUN-пути решение direct/proxy принимается один раз с учётом kill switch, а соединение
      открывается через `open_force`, поэтому повторная проверка direct-правил не может увести
      трафик напрямую. DNS/DoT/DoH также идут только через прокси.
- [x] Windows kill switch через WFP: block-all на `ALE_AUTH_CONNECT`, permit для Vela/loopback/TUN/DHCP/NDP, динамическая сессия, очистка при выходе и аварии; e2e на админ-стенде пройден.
- [ ] Windows per-app split tunneling: нужен kernel WFP callout-драйвер.
- [x] Раздельное туннелирование по приложениям Android: `addAllowedApplication` /
      `addDisallowedApplication` + выбор пакетов в UI.
- [x] SNI-сниффинг TLS ClientHello для роутинга по домену без нашего DNS (устойчивость к DoH).
- [x] Автопереподключение при смене Wi-Fi/LTE, `setUnderlyingNetworks`, `NetworkCallback`, перезапуск TUN.
- [x] Уведомление: имя сервера, скорость, кнопка «Стоп».
- [x] Импорт QR-кодом (`rqrr` + `image`, PNG/JPEG/GIF/WEBP), вставка из буфера, быстрый connect.

### P2 — сеть

- [x] UDP через SOCKS5 UDP ASSOCIATE: локальный listener + upstream relay.
- [x] TUN UDP-сессии с переиспользованием сокета: direct, SOCKS5, Shadowsocks
      (AEAD, отдельный salt на пакет), Trojan (UDP ASSOCIATE поверх TCP/TLS)
      и VLESS (команда UDP, length-prefixed пакеты). Таблица ограничена
      512 сессиями и таймаутом 120 с; HTTP-прокси и неизвестные upstream
      отвечают явной ошибкой в журнале.
- [x] Windows TUN (Wintun): адрес, маршруты, DNS, удаление адаптера при остановке,
      физ. интерфейс для сокетов ядра и маршрутный split tunneling (LAN/direct).
      Per-app split на Windows (WFP) — отдельная задача, не входит в текущий P2.
- [x] IPv6 DNS и корректная работа в IPv6-only сетях (адрес/маршрут/DNS v6).
- [x] Health-check и автоматический выбор лучшего сервера.
- [ ] Runtime-проверка: Windows TUN под администратором, Pixel, IPv6-only сеть.

### P3 — протоколы

- [x] VMess AEAD: заголовок запроса/ответа, данные AES-128-GCM, TCP и UDP.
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
