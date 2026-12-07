# Ligend v2

Стойкий к блокировкам прокси-протокол: снаружи — обычный сайт по HTTPS,
внутри — быстрый L4-туннель с автовыбором маршрута. Описание протокола — в [PROTOCOL.md](PROTOCOL.md).

В репозитории:

| Папка | Что это |
|---|---|
| `cmd/ligend` | один бинарник: сервер, панель, CLI, десктоп-клиент (SOCKS5) |
| `protocol/` `client/` `server/` | ядро протокола |
| `panel/` | веб-панель (клиенты, лимиты, подписки, QR) |
| `mobile/` | API для Android (gomobile → `android/app/libs/ligend.aar`) |
| `scripts/install.sh` | установщик для VPS |

## Установка на VPS

Что нужно:
- VPS на Ubuntu/Debian/CentOS/Alma (amd64 или arm64) с systemd.
- Домен с A-записью на IP сервера. Если домен в Cloudflare, запись должна быть **серой** (DNS only).
- Свободные порты 80 и 443.

С компьютера, где лежит папка `dist`:

```bash
scp -r dist root@IP_СЕРВЕРА:/root/ligend
ssh root@IP_СЕРВЕРА "bash /root/ligend/install.sh"
```

Скрипт спросит домен и почту, затем:
- настроит ядро: BBR, буферы, `tcp_notsent_lowat` для низкой задержки;
- поставит сервис под отдельным пользователем;
- сам получит сертификат Let's Encrypt (nginx и certbot не нужны);
- откроет порты в ufw или firewalld, если они включены;
- выведет адрес панели, логин и пароль, а также ключ первого клиента.

Без вопросов: `bash install.sh install --domain vpn.example.com --email me@mail.com --yes`

Управление после установки:

```
ligend-ctl info          адрес панели и ключ первого клиента
ligend-ctl add Вася --days 30 --gb 100
ligend-ctl passwd        сменить логин и пароль панели
ligend-ctl logs | status | restart
ligend-ctl update /root/ligend/ligend-linux-amd64
ligend-ctl uninstall
```

## Панель

`https://домен:ПОРТ/секретный-путь/`. Порт и путь случайные, их выдаёт установщик.
- клиенты: лимит трафика, срок действия, включение и выключение, онлайн, сброс трафика, перевыпуск ключа;
- для каждого клиента: ключ `ligend2://`, ссылка на подписку и QR-коды;
- настройки: домен, CDN-хост, пути, порты, TLS-отпечаток, свой сайт-прикрытие.

## Запасной канал через Cloudflare (рекомендуется)

Если IP сервера заблокируют, клиенты автоматически перейдут на CDN.
1. В Cloudflare добавьте поддомен, например `cdn.example.com`, на тот же IP с **оранжевым** облаком.
2. SSL/TLS → режим **Full**.
3. В панели в поле «CDN-хост» укажите `cdn.example.com`.

В подписке у клиентов появится второй сервер (режим split), и приложение
в режиме «Авто» будет переключаться на него само.

## Приложение (Android)

Ключ вставляется из буфера обмена, по QR-коду, по ссылке `ligend2://` из мессенджера
или через URL подписки. Режим «Авто» выбирает лучший сервер и сам переключается
при блокировке или смене сети.

Сборка:
```bash
bash scripts/build.sh --android     # пересобрать ligend.aar
cd ../android && gradle assembleRelease
```

## Приложение (iPhone / iPad)

Проект в [../ios](../ios): SwiftUI-приложение и Packet Tunnel на том же ядре.
Собирается на Mac: `bash scripts/build-ios.sh`, затем `xcodegen` в папке `ios`.
Подробности — в [ios/README.md](../ios/README.md).

## Приложение (Windows 10/11)

`dist/LigendApp-windows-amd64.exe` — один файл, установка не нужна. При запуске
Windows запросит права администратора: без них нельзя создать сетевой адаптер.

- **Весь трафик** — виртуальный адаптер (wintun): через VPN идут все программы, игры, UDP и DNS.
- **Только браузеры** — системный прокси `127.0.0.1:10808` (HTTP и SOCKS5). При отключении
  прежние настройки прокси восстанавливаются, в том числе после сбоя.
- Ключи `ligend2://` открываются в приложении по клику из Telegram или браузера.
- Настройки и журнал хранятся в `%APPDATA%\Ligend`.

Нужен Microsoft Edge WebView2 Runtime: он уже есть в Windows 10 и 11.
Код — в `desktop/` и `cmd/ligend-app/`. Wintun © WireGuard LLC, лицензия — в `desktop/wintun/LICENSE.txt`.

## Десктоп и проверка

```bash
ligend test --link 'ligend2://…'                      # проверить все маршруты
ligend connect --link 'ligend2://…' --socks 127.0.0.1:1080
```

## Разработка

```bash
go test ./...          # сквозные тесты: TCP и UDP через stream и split, сайт-прикрытие, подписка
bash scripts/build.sh  # бинарники в dist/
```
