# Vela: roadmap до уровня Happ

Дата: 2026-12-05  
Горизонт: 6 рабочих недель (30 dev-дней), календарно 7 декабря 2026 — 24 января 2027 с учётом новогодних праздников.  
Цель цикла: не «полный Happ», а daily-driver фундамент, после которого Vela закрывает большинство реальных подписок и не проигрывает Happ по надёжности на Windows и Android.

## 1. Что уже есть

| Слой | Состояние |
|---|---|
| Ядро | Rust, без sing-box/Xray/Go/libbox |
| Протоколы | VLESS (TCP/TLS/WS), VMess AEAD (TCP/WS/TLS + UDP), Trojan (TLS/WS), Shadowsocks AEAD, SOCKS5, HTTP/HTTPS |
| TUN | Android `VpnService` + отдельный процесс `:vpn`; Windows Wintun |
| UDP | DNS, SOCKS5 UDP ASSOCIATE, Shadowsocks, Trojan, VLESS и VMess; HTTP-прокси не поддерживает UDP |
| Маршруты | Домены: suffix/full/keyword/regexp, bypass LAN/RU, `proxy_domains` |
| DNS | Встроенный кэш, DoT/DoH без отката в открытый DNS; split DNS не реализован |
| Split tunneling | Android per-app; Windows per-app отсутствует |
| Kill switch | TUN не откатывается в direct; Windows WFP kill switch (admin, динамическая сессия) блокирует новые ALE-подключения, разрешая Vela, loopback, TUN, DHCP и ICMPv6 NDP; уже установленные потоки не разрываются |
| Подписки | Ссылки, base64, простой JSON; нет Clash YAML, групп и цепочек |
| Обновления | `mandatory`/`min_version`/`changelog`; Windows auto-update проверен end-to-end |
| UI | Мобильная вёрстка 320–412 px, QR, app picker, анимации |
| Релиз | Debug APK arm64 67 МБ, exe без подписи |

## Статус

- [x] UDP-фундамент: таблица сессий, direct/SOCKS5/Shadowsocks.
- [x] Trojan UDP и VLESS UDP (код и мок-тесты; на реальных серверах и устройствах ещё не проверено).
- [x] VMess AEAD: заголовок, AES-128-GCM и ChaCha20-Poly1305 по полю `security`, TCP/WS/TLS и UDP (код и тесты KDF/заголовка/чанков); `none/zero` дают явную ошибку.
- [x] DNS DoT/DoH с запретом fallback в открытый DNS; выбор режима в настройках.
- [x] Kill switch в TUN: решение direct/proxy фиксируется до открытия соединения, `open_force` исключает повторный direct для TCP и DNS.
- [x] Windows kill switch через WFP: sublayer с высоким приоритетом, block-all на `ALE_AUTH_CONNECT_V4/V6`, разрешения для Vela/loopback/TUN/DHCP/ICMPv6 NDP, обновление TUN-фильтра после переподключения, снятие при выходе. E2E проверяет блокировку без VPN, работу через TUN, обход по физическому маршруту, включение/выключение на ходу и очистку при `Stop-Process`.
- [x] DNS-hardening: проверка ID/вопроса ответа, отбрасывание чужих UDP-датаграмм, защита кэша от поздних ответов.
- [x] Надёжность обновления: changelog-диалог с fallback и логированием ошибок, второй запуск показывает уже открытое окно из трея, e2e изолирован через `VELA_DATA_DIR`.
- [ ] Остальные пункты плана.

## 2. Границы цикла

### Входит
- Реальная проверка на Pixel и Windows с правами администратора.
- Подписанный release APK и версионированный exe.
- UDP для Shadowsocks, Trojan и VLESS.
- VMess (TCP/WS/TLS).
- Windows kill switch через WFP (сделано); Windows per-app split через WFP — отдельный этап, нужен kernel callout-драйвер.
- DNS DoH/DoT и защита от утечек.
- Soak-тест, метрики, обновляемый changelog.

### Не входит (следующий цикл)
- Reality, Vision/XTLS, Hysteria2, TUIC.
- gRPC, HTTP/2, HTTPUpgrade.
- WireGuard, AnyTLS, ShadowTLS.
- Группы, цепочки и балансировка подписок.
- macOS, iOS, Linux, Android TV.
- Публикация в Play Store production (только internal testing).
- Windows code signing certificate, если его нет к началу цикла.

### Стратегическая оговорка
Happ — это оболочка над Xray/sing-box. Полный протокольный паритет с собственным ядром — это не 6 недель, а 4–6 месяцев. Этот цикл закрывает ежедневные сценарии и самые частые форматы подписок. Reality и Hysteria2 остаются отдельным крупным этапом.

## 3. Definition of Done

Цикл считается завершённым, если одновременно выполнено:

1. **Протоколы:** 30 реальных конфигов (VLESS/Trojan/SS/VMess) импортируются, подключаются и проходят TCP-тест; минимум 90% успешных подключений.
2. **UDP:** HTTP/3/QUIC и DNS работают через Shadowsocks, Trojan и VLESS; 100 параллельных UDP-сессий без утечек и падений.
3. **Windows:** TUN под администратором работает; per-app split включает/исключает выбранные приложения; kill switch блокирует трафик при остановленном ядре; фильтры WFP корректно удаляются.
4. **Android:** VPN переживает свайп и повторное открытие; always-on и per-app split проверены на живом Pixel; смена Wi-Fi/LTE не рвёт сессию дольше 5 секунд.
5. **DNS:** DoH/DoT, split DNS и отсутствие утечек по `dnsleaktest`/`ipleak`.
6. **Производительность:** не ниже 70% пропускной способности Happ на том же сервере; память < 200 МБ Windows и < 150 МБ Android; idle CPU < 1%.
7. **Стабильность:** 8-часовой soak без падений и утечек памяти; 50 циклов connect/disconnect.
8. **Релиз:** подписанный release APK, версионированный exe, обновление с предыдущей сборки, changelog один раз, секретов в артефактах нет.
9. **Документация:** обновлены `docs/architecture.md`, ограничения и эта дорожная карта.

## 4. Оценки работ

Оценка в фокусных dev-днях. Предположения: один разработчик + AI-ассистент, есть Pixel, админский Windows-стенд и тестовые серверы. Буфер включён в недельные планы, но не в таблицу.

| # | Работа | Приоритет | Оценка | Неделя |
|---|---|---|---|---|
| 1 | Тест-стенд, матрица устройств, baseline против Happ | P0 | 2 д | 1 |
| 2 | Подписанный release APK, версии, размер | P0 | 1.5 д | 1 |
| 3 | P0-баги, найденные на реальных устройствах | P0 | 1.5 д | 1 |
| 4 | UDP-сессии и NAT в netstack | P0 | 3 д | 2 |
| 5 | Shadowsocks UDP | P0 | 2 д | 2 |
| 6 | Trojan UDP | P0 | 2 д | 3 |
| 7 | VLESS UDP over TCP | P0 | 3 д | 3 |
| 8 | VMess AEAD + WS/TLS + парсер | P1 | 3 д | 4 |
| 9 | Регрессия протоколов и подписок | P0 | 1 д | 4 |
| 10 | Windows WFP per-app split | P1 | 5 д | 5 |
| 11 | Kill switch Windows + Android always-on | P0 | 1.5 д | 6 |
| 12 | DNS DoH/DoT + защита от утечек | P0 | 2 д | 6 |
| 13 | Soak, release candidate, update.json | P0 | 1.5 д | 6 |

Итого: 29 dev-дней + 1 день резерва = 30. Критический путь — UDP и WFP; они чаще всего выходят за оценку.

## 5. План по неделям

### Неделя 1 (7–13 декабря): правда о runtime и релизный фундамент

Задачи:
- Собрать матрицу: Pixel (Android 13+), Windows 11 с админом, Wi-Fi/LTE, sleep/resume, смена сети.
- Прогнать TUN, системный прокси, «Только порт», смену режимов, свайп, повторное открытие.
- Замерить baseline против Happ: TCP throughput, latency, CPU, memory, battery idle.
- Проверить утечки DNS и IP на обоих устройствах.
- Настроить подписанный release APK (keystore вне репозитория, `apksigner verify`), убрать debug-символы, добавить версию в exe.
- Завести `docs/test-matrix.md` и список P0-багов.

Артефакты:
- `dist/vela-release.apk` (подписан, arm64, ожидаемо 15–25 МБ).
- Отчёт baseline с числами.
- Список P0-багов с приоритетами.

Критерий приёмки:
- TUN работает на Pixel и Windows под админом.
- VPN переживает свайп и повторное открытие.
- DNS/IP leak-тест чистый.
- Release APK устанавливается поверх debug и сохраняет данные.

Gate: без Pixel и админского Windows стенда неделя не закрывается. UI-эмулятор не заменяет проверку VPN.

### Неделя 2 (14–20 декабря): UDP-фундамент и Shadowsocks UDP

Задачи:
- Ввести таблицу UDP-сессий: ключ (src, dst), таймауты, лимиты, очистка.
- Подключить UDP к routing: direct/proxy, DNS, LAN.
- Реализовать Shadowsocks UDP (AEAD-пакеты, nonce, replay-защита).
- Тесты: DNS, HTTP/3, 100 параллельных сессий, потеря пакетов.

Критерий приёмки:
- `cloudflare-quic.com` и HTTP/3 работают через SS.
- DNS не ломается, TCP-регрессии нет.
- 100 UDP-сессий, память не растёт после закрытия.

### Неделя 3 (21–27 декабря): Trojan UDP и VLESS UDP

Задачи:
- Trojan UDP ASSOCIATE: framing, адреса, таймауты.
- VLESS UDP over TCP: length-prefixed пакеты, fragmentation, совместимость с серверами.
- Обработка неподдерживаемого UDP: понятная ошибка и fallback, без «тихого» direct.
- Реальные тесты на 2 серверах каждого протокола.

Критерий приёмки:
- QUIC/DNS работают через Trojan и VLESS.
- Нет утечек UDP в direct при выключенном bypass.
- Ошибки сервера видны в логе, а не приводят к зависанию.

Cut-line: если VLESS UDP несовместим с тестовыми серверами, фиксируем ограничение в docs и оставляем SS/Trojan UDP. Не подменяем UDP на TCP молча.

### Неделя 4 (28 декабря — 3 января): VMess и регрессия

Задачи:
- VMess AEAD: заголовок, KDF, аутентификация, TCP/WS/TLS.
- Парсер `vmess://` и sing-box JSON для VMess.
- Регрессия всех протоколов, импорт 30 конфигов, ping/health-check.
- Исправление найденных багов.

Критерий приёмки:
- 20 реальных VMess-конфигов подключаются.
- Старые VLESS/Trojan/SS не сломаны.
- `cargo test --workspace` зелёный, добавлены тесты VMess.

Cut-line: VMess — P1. Если UDP съел буфер, VMess переносится на следующий цикл, а неделя уходит на стабильность UDP.

### Неделя 5 (4–10 января): Windows per-app split

Задачи:
- WFP: фильтры по App ID для allow/deny списков, интеграция с TUN.
- Список установленных приложений Windows, переиспользование UI app picker.
- Корректное удаление фильтров при stop, выходе и падении.
- Тесты: выбранные приложения идут через VPN/мимо VPN, остальные не затронуты.

Критерий приёмки:
- Allow и Disallow режимы работают на 5 приложениях.
- После остановки VPN фильтры удалены, сеть восстанавливается.
- Нет BSOD/зависаний, WFP-ошибки логируются.

Cut-line: WFP — P1 и самая рискованная работа. Если не укладываемся, оставляем kill switch и глобальный TUN, per-app переносим. Не выпускаем полурабочий split.

### Неделя 6 (11–17 января): kill switch, DNS и релиз

Задачи:
- Kill switch: WFP-блок при остановленном ядре; Android — always-on VPN + инструкция и проверка.
- DNS: DoH/DoT, split DNS, защита от утечек, кэш и таймауты.
- 8-часовой soak, 50 connect/disconnect, смена сети, sleep/resume.
- Release candidate: подпись, версии, `update.json`, changelog, проверка обновления с прошлой сборки.
- Обновить docs и ограничения.

Критерий приёмки:
- При остановленном ядре браузер не выходит в сеть (kill switch).
- DNS leak-тест чистый, DoH/DoT работает.
- Soak без падений и роста памяти.
- Обновление с предыдущей сборки проходит end-to-end.

Буфер: 18–24 января. Только багфиксы и релиз, без новых фич.

## 6. Приоритеты и cut-line

Порядок отказа при отставании:
1. DNS DoH/DoT (оставить leak-тест и откат на системный DNS).
2. Windows per-app split (оставить kill switch и глобальный TUN).
3. VMess (перенести на следующий цикл).

Не режем:
- Реальную проверку на Pixel и Windows.
- UDP для SS/Trojan.
- Kill switch.
- Подписанный релиз и soak.
- Отсутствие утечек.

## 7. Риски

| Риск | Вероятность | Влияние | Мера |
|---|---|---|---|
| WFP сложнее оценки | Высокая | Высокое | Spike 1 день, fallback на kill switch + глобальный TUN |
| VLESS UDP несовместим с серверами | Средняя | Среднее | Матрица серверов, явное ограничение, без тихого direct |
| Пользовательский TCP медленнее Happ | Средняя | Высокое | Буферы, batching, замер; цель ≥70%, иначе отдельный datapath-проект |
| Нет Pixel/админа | Высокая | Блокер | Gate недели 1; без устройств релиз не выпускаем |
| Reality/Hysteria2 ждут пользователи | Высокая | Среднее | Явно вне цикла; отдельный roadmap на 8–12 недель |
| Подпись и Store | Средняя | Среднее | Keystore и internal testing с недели 1 |
| Секреты в логах/артефактах | Средняя | Высокое | `check-secrets.py`, redaction, ревью перед релизом |
| Потеря данных при обновлении | Низкая | Высокое | Тест upgrade с прошлой сборки, backup/export |

## 8. Метрики

Снимаем на одном и том же сервере, в одно время, 3 прогона:

- TCP throughput: median, Мбит/с; сравнение с Happ.
- UDP/QUIC: успешные сессии, потери, jitter.
- Latency: median RTT и p95.
- CPU: среднее и пик при 100 Мбит/с.
- RSS: idle и под нагрузкой.
- Battery: %/час в idle VPN на Pixel.
- Reconnect: время после Wi-Fi/LTE и sleep/resume.
- Stability: 8h soak, 50 циклов connect/disconnect.
- Leaks: DNS, IPv4, IPv6, WebRTC.

Целевые значения:
- Throughput ≥ 70% Happ.
- Reconnect < 5 с.
- RSS < 200 МБ Windows, < 150 МБ Android.
- Idle CPU < 1%.
- 0 утечек в leak-тестах.
- 0 падений за 8 часов.

## 9. Что после 6 недель

Следующий цикл (8–12 недель, ориентировочно):
- Reality/Vision/XTLS: 10–15 дней.
- Hysteria2: 8–12 дней.
- TUIC: 6–8 дней.
- gRPC/HTTP2/HTTPUpgrade: 4–6 дней.
- Группы, цепочки, балансировка подписок: 8–10 дней.
- Play Store production, macOS/iOS/Linux: отдельные проекты.

Если цель — полный Happ за 2 месяца, честный путь — разрешить готовое ядро (Xray/sing-box) и оставить свой UI/routing. С текущим ограничением «только свой Rust» полный паритет реалистичен за 4–6 месяцев.

## 10. Ближайшие три действия

1. Подготовить Pixel с USB-отладкой и Windows-стенд с админскими правами.
2. Собрать 30 реальных конфигов (VLESS/Trojan/SS/VMess) и 2 сервера на протокол; хранить вне репозитория.
3. Сгенерировать release keystore, собрать подписанный APK и снять baseline против Happ.

После этого стартует неделя 1. Без устройств можно начать только с release-сборки и тест-харнесса; VPN-runtime проверять не на чем.
