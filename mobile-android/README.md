# mobile-android (Android Pixel)

Этот каталог — заметки по Android-слою. Рабочее приложение и ядро находятся в `core/`, `src-tauri/`, `ui/`.

## Состояние

- Android-проект Tauri создан в `src-tauri/gen/android` (gitignored).
- APK собирается: `cargo tauri android build --debug --target aarch64 --apk`.
- Собственный Rust-движок компилируется под `aarch64-linux-android`.
- Локальный SOCKS5/HTTP-прокси на Android должен работать; **VPN/TUN ещё нет**.
- `libbox`, `libsing-box.so`, `sing-box.exe` не используются и не нужны.

## Что осталось для настоящего Android VPN

1. `VpnService` (Kotlin/Java stub) + `BIND_VPN_SERVICE`, foreground notification.
2. Передать TUN fd в Rust через JNI.
3. TUN → TCP/UDP → `vpn_core::engine` (tun2socks).
4. `ConnectivityManager`/`NetworkCallback`, `setUnderlyingNetworks`.
5. Per-app routing, kill switch/always-on.
6. Подпись APK/AAB, проверка на Pixel.

## Режимы на Android

- `Mode::Proxy` — локальный прокси, работает уже сейчас.
- `Mode::System` — только Windows; на Android принудительно заменяется на `Mode::Proxy`.
- `Mode::Tun` — пока не реализован; после `VpnService` будет основным режимом.

## Стиль

Тот же тёмный интерфейс, что и на ПК: safe-area, `100dvh`, touch-targets, один столбец, `prefers-reduced-motion`.
