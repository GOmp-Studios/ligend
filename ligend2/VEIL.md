# Veil: ядро Ligend

Veil это Go-ядро, на котором работают приложения Ligend для Windows и Android. Оно же есть на сервере.
Модуль: `github.com/ZakharKutikov/ligend/ligend2`. Названия пакетов остались прежними, Veil это имя ядра целиком.

Что умеет Veil:
- протокол Ligend v2: HTTP/2 поверх TLS с отпечатком браузера, режимы `stream`, `split` и `auto`, выравнивание первых пакетов;
- ключи `vless://` (Reality, Vision, xhttp, grpc, ws, httpupgrade, tcp, kcp) через встроенный xray-core;
- маршрутизацию: российские сайты напрямую, остальное через VPN, либо весь трафик через VPN;
- локальный SOCKS5, системный туннель (Windows) и TUN по файловому дескриптору (Android, iOS).

## Инструкция для ИИ

Скопируйте этот блок в чат с ИИ и приложите файлы из раздела «Что прикрепить».

```
Ты встраиваешь ядро Veil в моё приложение. Ядро написано на Go, модуль github.com/ZakharKutikov/ligend/ligend2, исходники приложены.

Правила:
1. Не переписывай ядро и не меняй протокол. Подключай как есть. Файлы в protocol/, client/, route/, vless/ не правь.
2. Выбери способ встраивания по моей платформе:
   - любое приложение или язык: запусти бинарник `ligend connect --link '<ключ>' --socks 127.0.0.1:1080` как дочерний процесс и направь прокси приложения на этот адрес. Ключ ligend2://;
   - приложение на Go: импортируй client, protocol, socks. Порядок: protocol.ParseLink, client.New, c.Start(ctx), дальше c.DialTCP(ctx, "host:port") и c.DialUDP(ctx), либо готовый прокси (&socks.Server{D: c, Log: log}).Serve(listener);
   - Android или iOS: собери пакет mobile через gomobile (`gomobile bind -target=android -javapkg com.ligend.core -o ligend.aar ./mobile`) и вызывай Mobile.setSettings, Mobile.start(ключи, tunFd, mtu), Mobile.status, Mobile.stop. Своё приложение исключи из VPN (на Android addDisallowedApplication).
3. Ключи vless:// понимает только пакет vless/xray (он тянет xray-core, около 20 МБ). Если они не нужны, не импортируй его.
4. Настройки протокола: client.SetTuning(client.Tuning{...}) до client.New. Все значения ограничены Clean(), плохое значение ничего не сломает.
5. Маршруты: route.New(route.Config{Mode: "smart"|"all", BypassLAN: true, DirectDomains, ProxyDomains, DirectCIDRs}).Direct("host:port"). Режим smart отправляет российские домены и IP напрямую.
6. После работы покажи, какие файлы ты добавил, как собрать и как проверить, что трафик идёт через сервер.
7. Если чего-то не хватает (ключа, платформы, версии Go), спроси, не выдумывай.

Про Veil нельзя обещать: что закрытые приложения со своим ядром (Happ, v2rayNG и подобные) его загрузят, и что обычный сервер xray или sing-box поймёт протокол Ligend. Они поймут только vless:// ключи и SOCKS5.
```

## Что прикрепить

Минимум для способов Go и sidecar:
- `go.mod`, `go.sum`
- `client/`, `protocol/`, `socks/`, `route/`, `profile/`
- `cmd/ligend/main.go`
- `VEIL.md`, `PROTOCOL.md`

Для vless:// добавьте `vless/` (внутри `vless/xray/`).
Для Android и iOS добавьте `mobile/` и `scripts/build.sh`, для iOS ещё `scripts/build-ios.sh` и папку `ios/`.
Для сервера: `server/`, `store/`, `panel/`, `scripts/install.sh`.

Готовый архив со всем нужным лежит в `dist/veil-core-src.zip`. Он без бинарников и без папки `dist`.

## Сборка

```
go build ./cmd/ligend            # консольный клиент и сервер
bash scripts/build.sh            # все платформы в dist/
bash scripts/build.sh --android  # плюс .aar
```

## Чего пока нет

DLL для C#, Python, Electron: нужна сборка с компилятором C и обёртка на `//export`. Пока для них работает sidecar со SOCKS5.
