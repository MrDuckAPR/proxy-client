<p align="center">
  <img src="assets/brand/logo-card.png" width="300" alt="Vela">
</p>

# Vela

Клиент для Windows и Android на собственном сетевом ядре на Rust. Без sing-box, Xray, Go и libbox.

## Что уже работает

- **Windows:** локальный mixed-прокси (SOCKS5 + HTTP CONNECT), системный прокси Windows для текущего пользователя и kill switch на Windows Filtering Platform. WFP блокирует новые исходящие подключения, кроме самого Vela, loopback, интерфейса Wintun, DHCP и ICMPv6 NDP; фильтры живут в динамической сессии и исчезают при аварийном завершении процесса. Нужны права администратора. Окно сворачивается в трей, повторный запуск показывает уже открытую копию.
- **Android:** настоящий `VpnService` + TUN. Трафик приложений заворачивается в VPN, TCP идёт через выбранный сервер или напрямую по правилам, DNS — через прокси (для direct-доменов — напрямую; есть DoT/DoH без отката в открытый DNS), ответы кэшируются для маршрутизации по домену. IPv4 и IPv6. VPN живёт в отдельном процессе `:vpn` и не отключается при свайпе приложения из недавних; UI после закрытия открывается заново без серого экрана.
- **Протоколы:** VLESS (TCP/TLS/WebSocket + UDP), VMess (AEAD, TCP/WebSocket/TLS, AES-128-GCM и ChaCha20-Poly1305, UDP), Trojan (TLS/WebSocket + UDP), Shadowsocks (AEAD + UDP), SOCKS5 (TCP/UDP), HTTP/HTTPS.
- **Импорт:** ссылки `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http(s)://`, подписки, JSON с outbound-ами, ручной ввод адреса/порта/логина.
- **UI:** тёмная тема, логотип, серверы, задержка, журнал, настройки, режимы подключения. Новогоднее оформление (снег, гирлянда, мягкие акценты) включено по умолчанию и отключается в настройках.
- **Автообновление:** Android и Windows проверяют `update.json`, скачивают новую сборку, сверяют SHA256 и устанавливают её из приложения. В настройках есть кнопка «Проверить обновления».

## Скачать

- **Android APK (arm64, debug):** [app-universal-debug.apk](https://github.com/MrDuckAPR/proxy-client/releases/download/v0.1.0-test/app-universal-debug.apk)
- **Windows x64 (unsigned test):** [vela-windows-x64.exe](https://github.com/MrDuckAPR/proxy-client/releases/download/v0.1.0-test/vela-windows-x64.exe)
- **Страница релиза:** [v0.1.0-test](https://github.com/MrDuckAPR/proxy-client/releases/tag/v0.1.0-test)

## Чего пока нет

- Reality, Vision/XTLS, Hysteria2, TUIC, gRPC, HTTP/2, HTTPUpgrade.
- UDP через HTTP-прокси. QUIC/UDP-приложения могут отваливаться при нестабильном netstack.
- Windows per-app split tunneling: нужен kernel WFP callout-драйвер, user-mode фильтров недостаточно.
- Windows kill switch не разрывает уже установленные до его включения соединения: фильтры стоят на `ALE_AUTH_CONNECT` и проверяют новые потоки. ICMP echo и raw-сокеты им не покрываются.
- Маршрутизация по доменам на Android опирается на DNS-кэш: приложения с собственным DoH/DoT могут обойти правила.

## Сборка Windows

Нужны Rust, Visual Studio Build Tools (C++), WebView2.

```bat
cargo build --release --features custom-protocol
```

Результат: `target\release\proxy-client.exe`. Можно запускать `run.bat`.

Для TUN и Windows kill switch запускайте exe от имени администратора. Если
`Kill switch` включён в настройках, WFP-фильтры ставятся при старте; без прав
администратора настройка останется включённой, но UI покажет предупреждение,
что защита не активна.

## Сборка Android APK

Нужны JDK 17, Android SDK и NDK. Пути по умолчанию заданы в `mobile-android\build-apk.bat`.

```bat
mobile-android\build-apk.bat
```

Готовый APK: `dist\app-universal-debug.apk` (debug, arm64, без лишних ABI). Для установки на Pixel:

```bat
adb install -r dist\app-universal-debug.apk
```

При первом подключении Android покажет системный запрос разрешения VPN. После согласия появится постоянное уведомление с кнопкой «Остановить».

**Kill switch / always-on VPN.** В Vela включите `Kill switch`. Для полной гарантии включите в Android: **Настройки → Сеть и интернет → VPN → Vela → «Постоянное VPN»/Always-on VPN и «Блокировать соединения без VPN»/Block connections without VPN**. Приложение не может включить system always-on программно на Pixel.

Иконки пересобираются из `assets/brand/logo-source.png` (нужны Pillow, numpy и scipy):

```bat
python tools\make-icons.py
```

## Как подключиться

1. **Добавьте сервер** — вкладка «Серверы»: вставьте ссылку/подписку или QR-код, или введите данные вручную.
2. **Выберите режим** — «Весь ПК» (TUN) — обычный VPN; «Системный» — без прав администратора; «Только порт» — для браузера или программы с ручным прокси. Не знаете, что выбрать? Откройте «Что выбрать?».
3. **Включите защиту** — большая кнопка питания. Windows: запустите exe от имени администратора — без прав он не сможет включить защиту.

Если что-то пошло не так, открывается вкладка «Журнал» с подсказкой и кнопкой «Скопировать ошибку».

Не знаете, с чего начать? На главном экране есть кнопка **«Как подключиться?»** — там пошаговая инструкция.

## Автообновление

`dist/update.json` содержит время сборки, ссылки на APK/exe, размеры и SHA256.
Android сравнивает `built_at` с `PackageManager.lastUpdateTime`, скачивает APK
и открывает системный установщик. Windows скачивает exe, проверяет хеш и
заменяет файл после выхода процесса.

```bat
python tools\make-update-json.py
```

Файл `dist/update.json` загружается в тот же релиз рядом с APK и exe.

## Тесты

```bat
cargo test --workspace
```

Живой smoke-тест ядра через реальный HTTP-прокси:

```bat
cargo run -p vpn-core --example smoke -- http ХОСТ ПОРТ ЛОГИН ПАРОЛЬ
```

## Как устроено

- `core/` — `vpn-core`: парсинг ссылок, outbound-протоколы, TLS/WS, локальный прокси, Android TUN/netstack.
- `src-tauri/` — Tauri-приложение: команды, состояние, системный прокси Windows, Android-мост `VpnBridge`/`VpnNative`.
- `ui/` — интерфейс без сборщика: HTML/CSS/JS.
- `src-tauri/gen/android/` — сгенерированный Android-проект; `ProxyVpnService.kt` и `VpnBridge.kt` — VPN-часть.

Подробный разбор слоёв и план развития: `docs/architecture.md`.

## Безопасность

Это тестовый клиент, не аудированный продукт. Debug APK. В режиме DNS «Авто» при недоступности TCP-пути запрос может уйти напрямую — для защиты включите DoT/DoH и kill switch. Не используйте как единственную защиту для чувствительных данных.
