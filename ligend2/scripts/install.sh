#!/usr/bin/env bash
# Ligend v2 — installer and manager for a Linux VPS.
#
# Самый простой способ (от root на новом сервере):
#   curl -fsSL https://raw.githubusercontent.com/ZakharKutikov/ligend/main/ligend2/scripts/install.sh -o install.sh && bash install.sh
#
#   bash install.sh                 install / reinstall (interactive)
#   bash install.sh install --domain vpn.example.com [--email you@mail] [--binary ./ligend-linux-amd64] [--yes]
#   ligend-ctl info|status|logs|restart|passwd|add NAME|update [binary]|uninstall
#
# After installation this script lives at /usr/local/bin/ligend-ctl.
set -euo pipefail

BIN=/usr/local/bin/ligend
CTL=/usr/local/bin/ligend-ctl
DATA=/etc/ligend
DB=$DATA/ligend.db
UNIT=/etc/systemd/system/ligend.service
SVC_USER=ligend
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Откуда скачивать готовый бинарник, если рядом его нет.
BASE_URL=${LIGEND_BASE_URL:-https://raw.githubusercontent.com/ZakharKutikov/ligend/main/bin}

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
bold()  { printf '\033[1m%s\033[0m\n' "$*"; }
step()  { printf '\n\033[36m==>\033[0m \033[1m%s\033[0m\n' "$*"; }
die()   { red "Ошибка: $*"; exit 1; }

ASSUME_YES=0
ask() { # ask "question" default -> REPLY
    local q=$1 def=${2:-}
    if [[ $ASSUME_YES == 1 ]]; then REPLY=$def; return; fi
    read -r -p "$q${def:+ [$def]}: " REPLY </dev/tty || true
    REPLY=${REPLY:-$def}
}
confirm() { # confirm "question" -> 0/1, default yes
    [[ $ASSUME_YES == 1 ]] && return 0
    local a; read -r -p "$1 [Y/n]: " a </dev/tty || true
    [[ -z $a || $a =~ ^[YyДд] ]]
}

need_root() { [[ $EUID -eq 0 ]] || die "запустите от root: sudo bash $0 $*"; }
as_svc() { runuser -u "$SVC_USER" -- "$@"; }

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo amd64 ;;
        aarch64|arm64) echo arm64 ;;
        *) die "архитектура $(uname -m) не поддерживается" ;;
    esac
}

install_deps() {
    step "Установка зависимостей"
    if command -v apt-get >/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates iproute2 >/dev/null
    elif command -v dnf >/dev/null; then
        dnf install -y -q curl ca-certificates iproute >/dev/null
    elif command -v yum >/dev/null; then
        yum install -y -q curl ca-certificates iproute >/dev/null
    else
        command -v curl >/dev/null || die "установите curl вручную"
    fi
    command -v systemctl >/dev/null || die "нужен systemd"
}

find_binary() { # $1 = explicit path or empty
    local arch; arch=$(detect_arch)
    for f in "${1:-}" "$SCRIPT_DIR/ligend-linux-$arch" "$SCRIPT_DIR/../dist/ligend-linux-$arch" "./ligend-linux-$arch"; do
        [[ -n $f && -f $f ]] && { echo "$f"; return; }
    done
    local url=${LIGEND_DOWNLOAD_URL:-$BASE_URL/ligend-linux-$arch}
    url=${url//\{arch\}/$arch}
    local tmp; tmp=$(mktemp)
    echo "Скачиваю Ligend ($arch)..." >&2
    curl -fsSL "$url" -o "$tmp" || die "не удалось скачать $url. Проверьте интернет на сервере или укажите свой файл: --binary PATH"
    if [[ -z ${LIGEND_DOWNLOAD_URL:-} ]]; then
        # Проверка целостности: контрольная сумма лежит рядом с бинарником.
        local want got
        want=$(curl -fsSL "$BASE_URL/SHA256SUMS" | awk -v f="ligend-linux-$arch" '$2==f{print $1}')
        got=$(sha256sum "$tmp" | cut -d' ' -f1)
        [[ -n $want && $want == "$got" ]] || die "контрольная сумма не совпала, файл повреждён; запустите установку ещё раз"
    fi
    echo "$tmp"
}

public_ip() {
    curl -4 -fsS --max-time 6 https://api.ipify.org 2>/dev/null ||
    curl -4 -fsS --max-time 6 https://ifconfig.me 2>/dev/null ||
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' || true
}

resolve_a() { { getent ahostsv4 "$1" 2>/dev/null || true; } | awk '{print $1}' | sort -u; }

port_owner() { { ss -ltnpH "sport = :$1" 2>/dev/null || true; } | { grep -o 'users:(("[^"]*' || true; } | head -1 | cut -d'"' -f2; }

check_ports() {
    step "Проверка портов 80 и 443"
    local p owner
    for p in 443 80; do
        owner=$(port_owner $p)
        [[ -z $owner || $owner == ligend ]] && continue
        red "Порт $p занят процессом: $owner"
        local unit=""
        for u in nginx apache2 httpd caddy x-ui 3x-ui xray; do
            systemctl is-active --quiet "$u" 2>/dev/null && unit=$u && break
        done
        if [[ -n $unit ]] && confirm "Остановить и отключить сервис $unit? Ligend сам обслуживает сайт и сертификат"; then
            systemctl disable --now "$unit"
            sleep 1
        fi
        owner=$(port_owner $p)
        [[ -z $owner || $owner == ligend ]] || die "порт $p всё ещё занят ($owner). Освободите его и запустите снова"
    done
    green "Порты свободны"
}

tune_system() {
    step "Сетевые настройки ядра (BBR, буферы, низкая задержка)"
    modprobe tcp_bbr 2>/dev/null || true
    cat > /etc/sysctl.d/99-ligend.conf <<'EOF'
# Ligend: throughput and latency tuning
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_mtu_probing = 1
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.ip_local_port_range = 10240 65000
net.ipv4.tcp_keepalive_time = 300
fs.file-max = 1048576
EOF
    sysctl --system >/dev/null 2>&1 || true
    if [[ $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null) == bbr ]]; then
        green "BBR включён"
    else
        red "BBR недоступен в этом ядре, остальные настройки применены"
    fi
}

open_firewall() { # ports...
    if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        for p in "$@"; do ufw allow "$p"/tcp >/dev/null; done
        green "ufw: открыты порты $*"
    elif systemctl is-active --quiet firewalld 2>/dev/null; then
        for p in "$@"; do firewall-cmd --permanent --add-port="$p"/tcp >/dev/null; done
        firewall-cmd --reload >/dev/null
        green "firewalld: открыты порты $*"
    fi
}

write_unit() {
    cat > "$UNIT" <<EOF
[Unit]
Description=Ligend v2 server
After=network-online.target
Wants=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_USER
ExecStart=$BIN server --db $DB
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitNOFILE=1048576
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$DATA

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

setting() { as_svc "$BIN" info --db "$DB" | sed -n "s/^$1=//p"; }

cmd_install() {
    local domain="" email="" binary=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --domain) domain=$2; shift 2 ;;
            --email) email=$2; shift 2 ;;
            --binary) binary=$2; shift 2 ;;
            --yes|-y) ASSUME_YES=1; shift ;;
            *) die "неизвестный параметр $1" ;;
        esac
    done
    need_root
    bold "Ligend v2 — установка"
    install_deps
    binary=$(find_binary "$binary")

    local reinstall=0
    [[ -f $DB ]] && reinstall=1

    if [[ $reinstall == 0 || -n $domain ]]; then
        local ip; ip=$(public_ip)
        echo
        echo "Нужен домен, A-запись которого указывает на IP этого сервера ($ip)."
        echo "Без домена протокол не сможет выглядеть как обычный сайт."
        [[ -n $domain ]] || { ask "Домен"; domain=$REPLY; }
        domain=${domain,,}
        [[ $domain =~ ^[a-z0-9.-]+\.[a-z]{2,}$ ]] || die "неверный домен: $domain"
        local resolved; resolved=$(resolve_a "$domain" | tr '\n' ' ')
        if [[ " $resolved " != *" $ip "* ]]; then
            red "Домен $domain указывает на: ${resolved:-ничего}, а IP сервера: $ip"
            echo "Сертификат Let's Encrypt не выпустится, пока A-запись не укажет на этот сервер"
            echo "(в Cloudflare запись должна быть серой — DNS only)."
            confirm "Продолжить всё равно?" || exit 1
        else
            green "DNS в порядке: $domain → $ip"
        fi
        [[ -n $email ]] || { ask "E-mail для Let's Encrypt (можно пусто)" ""; email=$REPLY; }
    fi

    echo
    check_ports
    tune_system

    step "Установка ligend"
    id "$SVC_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
    systemctl stop ligend 2>/dev/null || true
    install -m 755 "$binary" "$BIN"
    install -d -m 700 -o "$SVC_USER" -g "$SVC_USER" "$DATA"
    [[ "$(readlink -f "$0")" == "$CTL" ]] || install -m 755 "$0" "$CTL"
    "$BIN" version >/dev/null || die "бинарник не запускается на этой системе"

    local admin_user="" admin_pass=""
    local args=(init --db "$DB")
    [[ -n $domain ]] && args+=(--domain "$domain")
    [[ -n $email ]] && args+=(--email "$email")
    if [[ $reinstall == 0 ]]; then
        admin_user="admin$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        admin_pass=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
        admin_pass=${admin_pass:0:16}
        args+=(--admin-user "$admin_user" --admin-pass "$admin_pass")
    fi
    as_svc "$BIN" "${args[@]}" >/dev/null

    local panel_port; panel_port=$(setting PANEL_URL | sed -E 's#https://[^:]+:([0-9]+)/.*#\1#')
    open_firewall 80 443 "$panel_port"

    write_unit
    systemctl enable --now ligend >/dev/null 2>&1
    sleep 2
    systemctl is-active --quiet ligend || { journalctl -u ligend -n 30 --no-pager; die "сервис не запустился"; }

    step "Получение сертификата Let's Encrypt"
    domain=$(as_svc "$BIN" info --db "$DB" | sed -n 's#^PANEL_URL=https://\([^:]*\):.*#\1#p')
    local ok=0
    for _ in $(seq 1 30); do
        if curl -fsS --max-time 5 -o /dev/null "https://$domain/" 2>/dev/null; then ok=1; break; fi
        sleep 2
    done
    if [[ $ok == 1 ]]; then green "Сертификат получен, сайт https://$domain/ открывается"
    else red "Сертификат пока не получен. Проверьте DNS и что порты 80/443 открыты у хостера: ligend-ctl logs"; fi

    print_summary "$admin_user" "$admin_pass"
}

print_summary() {
    local user=$1 pass=$2
    local info; info=$(as_svc "$BIN" info --db "$DB")
    local url; url=$(sed -n 's/^PANEL_URL=//p' <<<"$info")
    local link; link=$(sed -n 's/^FIRST_LINK=//p' <<<"$info")
    echo
    bold "════════════════════  Ligend готов  ════════════════════"
    echo " Панель:   $url"
    if [[ -n $pass ]]; then
        echo " Логин:    $user"
        echo " Пароль:   $pass"
        printf 'PANEL_URL=%s\nUSER=%s\nPASSWORD=%s\n' "$url" "$user" "$pass" > "$DATA/credentials"
        chmod 600 "$DATA/credentials"; chown "$SVC_USER:$SVC_USER" "$DATA/credentials"
        echo "           (сохранено в $DATA/credentials — смените пароль в панели)"
    else
        echo " Логин:    $(sed -n 's/^PANEL_USER=//p' <<<"$info")  (пароль прежний; сброс: ligend-ctl passwd)"
    fi
    echo
    echo " Ключ первого клиента (вставьте в приложение Ligend):"
    echo " $link"
    echo
    echo " Что дальше:"
    echo "   1. Скопируйте ключ выше и вставьте его в приложение Ligend (кнопка «Добавить»)."
    echo "   2. Откройте панель по ссылке выше, чтобы добавлять других людей."
    echo "   3. Новый человек: ligend-ctl add ИМЯ"
    echo
    echo " Управление: ligend-ctl info | status | logs | restart | add ИМЯ | passwd | update | uninstall"
    bold "════════════════════════════════════════════════════════"
}

cmd_update() {
    need_root
    local binary; binary=$(find_binary "${1:-}")
    systemctl stop ligend
    install -m 755 "$binary" "$BIN"
    systemctl start ligend
    green "Обновлено до $("$BIN" version)"
}

cmd_uninstall() {
    need_root
    confirm "Удалить Ligend вместе с базой клиентов и сертификатами?" || exit 0
    systemctl disable --now ligend 2>/dev/null || true
    rm -f "$UNIT" "$BIN" /etc/sysctl.d/99-ligend.conf
    rm -rf "$DATA"
    systemctl daemon-reload
    userdel "$SVC_USER" 2>/dev/null || true
    green "Ligend удалён"
    rm -f "$CTL"
}

cmd_passwd() {
    need_root
    ask "Новый логин" "admin"; local u=$REPLY
    local p; read -r -s -p "Новый пароль (от 8 символов): " p </dev/tty; echo
    as_svc "$BIN" passwd --db "$DB" --user "$u" --pass "$p"
    green "Готово"
}

main() {
    local cmd=${1:-install}; [[ $# -gt 0 ]] && shift
    case $cmd in
        install) cmd_install "$@" ;;
        --domain|--email|--binary|--yes|-y) cmd_install "$cmd" "$@" ;;
        update) cmd_update "$@" ;;
        uninstall) cmd_uninstall ;;
        info) need_root; as_svc "$BIN" info --db "$DB" ;;
        status) systemctl status ligend --no-pager ;;
        logs) journalctl -u ligend -n 100 -f ;;
        restart) need_root; systemctl restart ligend && green "Перезапущен" ;;
        passwd) cmd_passwd ;;
        add) need_root; [[ $# -ge 1 ]] || die "ligend-ctl add ИМЯ [--days N] [--gb N]"; as_svc "$BIN" add "$1" --db "$DB" "${@:2}" ;;
        *) sed -n '2,9p' "$0"; exit 2 ;;
    esac
}

main "$@"
