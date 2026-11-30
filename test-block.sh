#!/bin/bash
###############################################################################
# test-block.sh <ip> — объяснить, почему IP блокируется (или нет)
#
# Прогоняет запросы указанного IP из nginx-логов через ТЕ ЖЕ правила, что и
# auto-block-suspicious.sh, и показывает: какое правило на каком URL сработало,
# сколько «жёстких»/«мягких» попаданий, перейдён ли порог и будет ли блок.
# Ничего не блокирует и не меняет — только диагностика.
#
# Конфиг (NGINX_LOG_DIR, пороги, профиль) берётся из того же .env, что и основной
# скрипт. Правила держать в синхроне с auto-block-suspicious.sh.
###############################################################################
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

IP="$1"
if [ -z "$IP" ]; then
    echo "Использование: $(basename "$0") <ip>"
    exit 1
fi
# строгая валидация IPv4
if ! [[ "$IP" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    echo "Ошибка: '$IP' не похож на IPv4"; exit 1
fi
for o in "${BASH_REMATCH[@]:1}"; do ((o <= 255)) || { echo "Ошибка: неверный IPv4 '$IP'"; exit 1; }; done

# --- Конфиг: BASE_DIR + .env (как в auto-block-suspicious.sh) ---
_SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"
BASE_DIR="${BASE_DIR:-$(cd "$(dirname "$_SELF")" && pwd)}"
ENV_LOADED=""
for _env in ${AUTOBLOCK_ENV:-} "$BASE_DIR/.env" "$BASE_DIR/auto-block.env" /etc/auto-block-waf/auto-block.env; do
    [ -n "$_env" ] && [ -f "$_env" ] || continue
    # shellcheck disable=SC1090
    set -a; . "$_env"; set +a; ENV_LOADED="$_env"; break
done

STATE_DIR="${STATE_DIR:-$BASE_DIR/state}"
WHITELIST_FILE="$STATE_DIR/whitelist.txt"
PROFILE_FILE="$STATE_DIR/profile"
NGINX_LOG_DIR="${NGINX_LOG_DIR:-/srv/nginx/logs}"
[ -f "$STATE_DIR/log_dir" ] && NGINX_LOG_DIR=$(head -n1 "$STATE_DIR/log_dir" 2>/dev/null)
ACCESS_LOG_GLOB="${ACCESS_LOG_GLOB:-$NGINX_LOG_DIR/*.access.log}"
[ -f "$STATE_DIR/access_glob" ] && ACCESS_LOG_GLOB=$(head -n1 "$STATE_DIR/access_glob" 2>/dev/null)
MIN_SUSPICIOUS_REQUESTS="${MIN_SUSPICIOUS_REQUESTS:-3}"
WP_SOFT_THRESHOLD="${WP_SOFT_THRESHOLD:-20}"
CMS_PROFILE="${CMS_PROFILE:-generic}"
[ -f "$PROFILE_FILE" ] && CMS_PROFILE=$(tr '[:upper:]' '[:lower:]' < "$PROFILE_FILE" 2>/dev/null)
case "$CMS_PROFILE" in wordpress|bitrix|generic) ;; *) CMS_PROFILE="generic" ;; esac

# gawk обязателен (3-арг. match)
AWK_CMD=""
if command -v gawk >/dev/null 2>&1; then AWK_CMD="gawk"
elif awk 'BEGIN{if(match("ab",/a/,m))exit 0;exit 1}' >/dev/null 2>&1; then AWK_CMD="awk"
else echo "Ошибка: нужен gawk (apt install -y gawk)"; exit 1; fi

# --- Список лог-файлов по маске ---
log_files=()
for pattern in $ACCESS_LOG_GLOB; do
    for f in $pattern; do [ -f "$f" ] && log_files+=("$f"); done
done
if [ ${#log_files[@]} -eq 0 ]; then
    echo "Ошибка: не найдено лог-файлов по маске: $ACCESS_LOG_GLOB"; exit 1
fi

echo "IP:        $IP"
echo "Профиль:   $CMS_PROFILE | порог жёстких: $MIN_SUSPICIOUS_REQUESTS | порог WP-мягких: $WP_SOFT_THRESHOLD"
echo "Логи:      $ACCESS_LOG_GLOB (${#log_files[@]} файл(ов))"
[ -n "$ENV_LOADED" ] && echo ".env:      $ENV_LOADED"
# whitelist
if [ -f "$WHITELIST_FILE" ] && grep -qxF "$IP" "$WHITELIST_FILE" 2>/dev/null; then
    echo "WHITELIST: IP есть в $WHITELIST_FILE — блокировка НЕ применяется."
fi
echo "--------------------------------------------------------------------"

grep -hE "(^| )$IP[ ]" "${log_files[@]}" 2>/dev/null | "$AWK_CMD" \
    -v profile="$CMS_PROFILE" -v hardthr="$MIN_SUSPICIOUS_REQUESTS" -v softthr="$WP_SOFT_THRESHOLD" '
{
    total_lines++
    # --- извлечение URL (как в auto-block-suspicious.sh) ---
    url=""
    for (i=1;i<=NF;i++){
        if ($i ~ /^"[A-Z]+/){
            rest=substr($0,index($0,$i))
            match(rest,/"[A-Z]+[ \t]+([^ \t"]+)/,p)
            if (p[1]!=""){ url=p[1]; break }
        }
    }
    if (url=="") next
    # --- извлечение User-Agent (последнее поле в кавычках, с fallback) ---
    line=$0; qn=0; delete q
    while (match(line,/"([^"]*)"/,m)){ qn++; q[qn]=m[1]; line=substr(line,RSTART+RLENGTH) }
    ua=""
    if (qn>=1){ ua=q[qn]; if ((ua=="-"||ua ~ /^[0-9.]+$/)&&qn>=2) ua=q[qn-1] }
    if (ua!="" && sample_ua=="") sample_ua=ua

    ud=url; gsub(/%2e/i,".",ud); gsub(/%2f/i,"/",ud); gsub(/%5c/i,"\\",ud)

    hard=0; soft=0
    # 1 backdoors
    if (url ~ /(wso\.php|shell\.php|cmd\.php|c99\.php|r57\.php|byp8\.php|zwso\.php|shoha\.php|raw\.php|berlin\.php|num\.php|yu\.php|widgets\.php|ioxi-o\.php|class-t\.api\.php|class19\.php|chosen\.php|dejavu\.php|well-known\/acme-challenge.*\.php|\.well-known.*\.php)/){ hard=1; mark("backdoor",url) }
    # 2 wp
    if (url ~ /(xmlrpc\.php|wp-cron\.php|\/wp-json\/|admin-ajax\.php|\/wp-config\.php)/){ if (profile=="wordpress"){ soft=1; mark("wp-soft",url) } else { hard=1; mark("wp",url) } }
    # 3 bitrix
    if (profile=="bitrix" && url ~ /(wp-login\.php|\/wp-admin(\/|$))/){ hard=1; mark("bitrix-wp",url) }
    # 4 config
    if (url ~ /(\.env|\.git|\.svn|config\.php|configuration\.php|settings\.php|database\.yml)/){ hard=1; mark("config",url) }
    # 5 sqli
    if (url ~ /(union.*select|concat.*\(|char\()/ || url ~ /(^|[^0-9a-zA-Z])0x[0-9a-f]{6,}/){ hard=1; mark("sqli",url) }
    # 6 cmd/exec
    if (url ~ /(\/etc\/passwd|\/bin\/bash|\/usr\/bin|system\()/ || url ~ /(cmd|exec)=[^&]*(%20|%2[fF]|%3[bB]|%7[cC]|%60|%24|[ +\/;|`$])/){ hard=1; mark("cmd-inj",url) }
    # 7 scanner
    if (url ~ /(phpMyAdmin|phpmyadmin|pma\/|adminer|cgi-bin|\.cgi)/){ hard=1; mark("scanner",url) }
    # 8 traversal
    if (url ~ /(\.\.\/\.\.|\.\.\/|etc\/passwd|proc\/self)/ || ud ~ /\.\.\//){ hard=1; mark("traversal",url) }
    # 9 misc
    if (url ~ /(\/tmb\/wso\.php|\/1\.php$|\/b\.php$|\/nc4\.php|\/d4\.php|\/cc\.php|\/abcd\.php|\/test\.php$)/){ hard=1; mark("misc-backdoor",url) }

    if (hard) hard_hits++
    if (soft) soft_hits++
}
function mark(rule,u,  k){ k=rule SUBSEP u; cnt[k]++; rules[rule]++ }
END{
    print "Всего запросов с IP: " total_lines+0
    if (sample_ua!="") print "User-Agent (пример): " sample_ua
    print ""
    if (length(cnt)==0){
        print "Подозрительных запросов НЕ найдено — по текущим правилам IP не блокируется."
    } else {
        print "Сработавшие правила (правило | кол-во | URL):"
        for (k in cnt){ split(k,a,SUBSEP); printf "  %-14s %4d  %s\n", a[1], cnt[k], a[2] }
        print ""
        print "Жёстких попаданий (запросов): " hard_hits+0 "  (порог " hardthr ")"
        if (profile=="wordpress") print "Мягких WP-попаданий: " soft_hits+0 "  (порог " softthr ")"
    }
    print "--------------------------------------------------------------------"
    verdict="НЕ будет заблокирован"
    if (hard_hits+0 >= hardthr+0) verdict="БУДЕТ заблокирован (жёстких >= порога)"
    else if (profile=="wordpress" && soft_hits+0 >= softthr+0) verdict="БУДЕТ заблокирован (WP-мягких >= порога)"
    print "ВЕРДИКТ: " verdict
}'
