#!/bin/bash
###############################################################################
# Базовый firewall (iptables) для веб-сервера + интеграция с auto-block
#
#   - SSH (порт $SSH_PORT) только из приватных сетей 10/8, 172.16/12, 192.168/16
#   - открыты 80 и 443 (HTTP/HTTPS) отовсюду
#   - loopback, established/related, ICMP — разрешены; INVALID — дроп
#   - IP из ipset blocked_ips (его наполняет auto-block-suspicious.sh) дропаются
#     ПЕРВЫМ правилом, т.е. раньше, чем ACCEPT на 80/443
#   - политика INPUT по умолчанию: DROP
#
# БЕЗОПАСНОСТЬ: команда apply НЕ сохраняет правила. Применили -> проверили SSH
# в НОВОЙ сессии -> только потом `save`. Если залочитесь — перезагрузка вернёт
# прежние правила (они ещё не сохранены).
###############################################################################
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# ------------------------------- Настройки -----------------------------------
# Значения по умолчанию (fallback). Переопределяются файлом .env — см. ниже.
# Списки (сети, порты) — строкой через пробел: удобно хранить в .env.
SSH_PORT="22"
SSH_ALLOWED="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"   # кому разрешён SSH
WEB_PORTS="80 443"                                        # открытые web-порты
ALLOW_PING="1"                                            # 1 — отвечать на ICMP echo
IPSET_NAME="blocked_ips"                                  # должен совпадать с auto-block-suspicious.sh
BLOCK_TIMEOUT="7200"                                      # timeout ipset, сек
# IPv6: по умолчанию ВЫКЛ, чтобы случайно не залочить mgmt по v6. Если 1 —
# аналогичная политика к ip6tables, но SSH по IPv6 закрыт (lo, established,
# ICMPv6, 80/443). Включать, только если управляете сервером по IPv4.
ENABLE_IPV6="0"

# --- Загрузка настроек из .env ---
# Порядок поиска: $FIREWALL_ENV -> <каталог скрипта>/firewall.env -> <каталог>/.env
# -> /etc/auto-block-waf/firewall.env. Первый существующий побеждает.
# Файл .env — это обычные строки KEY=value (см. firewall.env.example).
_SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
FW_ENV_LOADED=""
_env_candidates="${FIREWALL_ENV:-} ${_SCRIPT_DIR}/firewall.env ${_SCRIPT_DIR}/.env /etc/auto-block-waf/firewall.env"
for _env in $_env_candidates; do
    [ -n "$_env" ] && [ -f "$_env" ] || continue
    # shellcheck disable=SC1090
    set -a; . "$_env"; set +a
    FW_ENV_LOADED="$_env"
    break
done

# -----------------------------------------------------------------------------
require_root() {
    if [ "$EUID" -ne 0 ]; then
        echo "Ошибка: запуск только от root"; exit 1
    fi
}

ensure_ipset() {
    if ! command -v ipset >/dev/null 2>&1; then
        echo "Ошибка: не установлен ipset (apt install -y ipset)"; exit 1
    fi
    if ! ipset list "$IPSET_NAME" >/dev/null 2>&1; then
        ipset create "$IPSET_NAME" hash:ip timeout "$BLOCK_TIMEOUT"
        echo "Создан ipset $IPSET_NAME (timeout ${BLOCK_TIMEOUT}s)"
    fi
}

apply_rules() {
    require_root
    command -v iptables >/dev/null 2>&1 || { echo "Нет iptables"; exit 1; }
    ensure_ipset

    echo "Применяю правила iptables (SSH из приватных сетей, 80/443 открыты)..."
    [ -n "$FW_ENV_LOADED" ] && echo "Настройки из: $FW_ENV_LOADED"
    echo "  SSH_PORT=$SSH_PORT; SSH из: $SSH_ALLOWED; web: $WEB_PORTS; IPv6=$ENABLE_IPV6"

    # Чистим INPUT (политику пока НЕ трогаем — текущая SSH-сессия жива,
    # т.к. established/related разрешаем первым делом)
    iptables -F INPUT

    # 1) Блок-лист WAF — раньше всех, чтобы резать и уже установленные сессии
    iptables -A INPUT -m set --match-set "$IPSET_NAME" src -j DROP

    # 2) Базовая гигиена
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT -m conntrack --ctstate INVALID -j DROP

    # 3) ICMP (ping)
    if [ "$ALLOW_PING" = "1" ]; then
        iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 5/s -j ACCEPT
    fi

    # 4) SSH только из приватных сетей
    for net in $SSH_ALLOWED; do
        iptables -A INPUT -p tcp --dport "$SSH_PORT" -s "$net" -m conntrack --ctstate NEW -j ACCEPT
    done

    # 5) HTTP/HTTPS отовсюду
    for p in $WEB_PORTS; do
        iptables -A INPUT -p tcp --dport "$p" -m conntrack --ctstate NEW -j ACCEPT
    done

    # 6) Политика по умолчанию — DROP (ставим ПОСЛЕ правил)
    iptables -P INPUT DROP
    # FORWARD закрываем, если сервер не роутер; OUTPUT оставляем открытым
    iptables -P FORWARD DROP
    iptables -P OUTPUT ACCEPT

    [ "$ENABLE_IPV6" = "1" ] && apply_rules_v6

    echo
    echo "Готово (в памяти, НЕ сохранено)."
    echo ">>> Проверьте SSH в НОВОЙ сессии. Если всё ок — выполните: $0 save"
    echo ">>> Если залочились — просто перезагрузите сервер, правила откатятся."
}

apply_rules_v6() {
    command -v ip6tables >/dev/null 2>&1 || { echo "ip6tables нет — IPv6 пропущен"; return; }
    echo "Применяю IPv6-политику (SSH по v6 закрыт)..."
    ip6tables -F INPUT
    ip6tables -A INPUT -i lo -j ACCEPT
    ip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip6tables -A INPUT -m conntrack --ctstate INVALID -j DROP
    # ICMPv6 обязателен для работы IPv6 (ND, PMTU) — разрешаем полностью
    ip6tables -A INPUT -p ipv6-icmp -j ACCEPT
    for p in $WEB_PORTS; do
        ip6tables -A INPUT -p tcp --dport "$p" -m conntrack --ctstate NEW -j ACCEPT
    done
    ip6tables -P INPUT DROP
    ip6tables -P FORWARD DROP
    ip6tables -P OUTPUT ACCEPT
}

save_rules() {
    require_root
    local saved=0
    # ipset: сохраняем, чтобы набор существовал на старте (иначе iptables-restore
    # не сможет загрузить правило со ссылкой на несуществующий set)
    if command -v ipset >/dev/null 2>&1; then
        mkdir -p /etc/iptables 2>/dev/null
        ipset save > /etc/ipset.conf 2>/dev/null && echo "ipset -> /etc/ipset.conf"
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save && { echo "Сохранено через netfilter-persistent"; saved=1; }
    fi
    if [ "$saved" -eq 0 ]; then
        mkdir -p /etc/iptables 2>/dev/null
        if iptables-save > /etc/iptables/rules.v4 2>/dev/null; then
            echo "iptables -> /etc/iptables/rules.v4"; saved=1
        elif iptables-save > /etc/sysconfig/iptables 2>/dev/null; then
            echo "iptables -> /etc/sysconfig/iptables"; saved=1
        fi
        [ "$ENABLE_IPV6" = "1" ] && command -v ip6tables-save >/dev/null 2>&1 && \
            ip6tables-save > /etc/iptables/rules.v6 2>/dev/null && echo "ip6tables -> /etc/iptables/rules.v6"
    fi
    if [ "$saved" -eq 0 ]; then
        echo "⚠ Не удалось сохранить автоматически. Поставьте iptables-persistent:"
        echo "   apt install -y iptables-persistent ipset   (затем снова $0 save)"
        exit 1
    fi
    echo "ВАЖНО: для автозагрузки ipset на Debian включите сервис: systemctl enable netfilter-persistent"
}

show_rules() {
    echo "=== INPUT (iptables) ==="
    iptables -L INPUT -n -v --line-numbers
    echo; echo "=== ipset $IPSET_NAME (первые записи) ==="
    ipset list "$IPSET_NAME" 2>/dev/null | head -20
}

reset_rules() {
    require_root
    echo "Сброс в ACCEPT (открытый firewall)..."
    iptables -P INPUT ACCEPT; iptables -P FORWARD ACCEPT; iptables -P OUTPUT ACCEPT
    iptables -F
    echo "Готово. (не сохранено — для постоянного сброса выполните $0 save)"
}

case "${1:-}" in
    apply|"")  apply_rules ;;
    save)      save_rules ;;
    show)      show_rules ;;
    reset)     reset_rules ;;
    -h|--help|help)
        cat <<EOF
Использование: $(basename "$0") [команда]

  apply   применить правила (НЕ сохраняет) — по умолчанию
  save    сохранить текущие правила + ipset для автозагрузки
  show    показать активные правила INPUT и ipset
  reset   открыть firewall (политика ACCEPT, flush)

Настройки (.env или дефолты вверху скрипта):
  .env загружен: ${FW_ENV_LOADED:-<не найден, используются дефолты>}
  SSH_PORT=$SSH_PORT, ENABLE_IPV6=$ENABLE_IPV6
  SSH разрешён из: ${SSH_ALLOWED}
  Открытые web-порты: ${WEB_PORTS}

Файл .env ищется: \$FIREWALL_ENV -> <каталог скрипта>/firewall.env ->
<каталог>/.env -> /etc/auto-block-waf/firewall.env (см. firewall.env.example).
EOF
        ;;
    *) echo "Неизвестная команда: $1 (см. --help)"; exit 1 ;;
esac
