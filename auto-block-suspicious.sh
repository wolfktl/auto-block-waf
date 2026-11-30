#!/bin/bash
###############################################################################
# Скрипт автоматической блокировки подозрительных IP на 2 часа
# Анализирует логи веб-сервера и блокирует IP, пытающиеся найти уязвимости
# НЕ БЛОКИРУЕТ легитимных ботов (поисковики, боты накрутки)
###############################################################################
# Установка PATH для cron
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Полные пути к командам
IPSET_CMD="/usr/sbin/ipset"
IPTABLES_CMD="/usr/sbin/iptables"
IPTABLES_SAVE_CMD="/usr/sbin/iptables-save"

# Конфигурация
VERSION="2.4.0-selfcontained"

# Корень проекта = каталог этого скрипта (симлинки резолвятся). Все рабочие
# данные лежат ВНУТРИ проекта, рядом со скриптом — проект самодостаточен
# (легко переносить/бэкапить/версионировать). Можно переопределить переменными
# окружения BASE_DIR / STATE_DIR / LOG_FILE.
_SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"
BASE_DIR="${BASE_DIR:-$(cd "$(dirname "$_SELF")" && pwd)}"

# --- Загрузка настроек из .env ---
# Все переменные ниже можно задать в .env (см. auto-block.env.example). Дефолты
# в скрипте — fallback. Порядок поиска: $AUTOBLOCK_ENV -> <проект>/.env ->
# <проект>/auto-block.env -> /etc/auto-block-waf/auto-block.env (первый найденный).
ENV_LOADED=""
_env_candidates="${AUTOBLOCK_ENV:-} ${BASE_DIR}/.env ${BASE_DIR}/auto-block.env /etc/auto-block-waf/auto-block.env"
for _env in $_env_candidates; do
    [ -n "$_env" ] && [ -f "$_env" ] || continue
    # shellcheck disable=SC1090
    set -a; . "$_env"; set +a
    ENV_LOADED="$_env"
    break
done

STATE_DIR="${STATE_DIR:-$BASE_DIR/state}"      # было /var/lib/auto-block
LOG_FILE="${LOG_FILE:-$BASE_DIR/logs/auto-block.log}"
mkdir -p "$STATE_DIR" "$(dirname "$LOG_FILE")" 2>/dev/null

COMPONENTS_DIR="$STATE_DIR/components"
# Legacy-флаг (для обратной совместимости со старыми установками)
LEGACY_STATE_FILE="$STATE_DIR/enabled"
SUSPICIOUS_STATE_FILE="$COMPONENTS_DIR/suspicious.enabled"
WHITELIST_FILE="$STATE_DIR/whitelist.txt"
# Профиль сайта / CMS (generic|bitrix|wordpress)
PROFILE_FILE="$STATE_DIR/profile"
# Файл с переопределением пути к access_log (если задан установщиком)
ACCESS_LOG_FILE="$STATE_DIR/access_log"

# Каталог с логами nginx (по файлу на сайт: <site>.access.log)
NGINX_LOG_DIR="${NGINX_LOG_DIR:-/srv/nginx/logs}"

# Per-site логи: glob-маска — анализируются ВСЕ совпавшие файлы сразу
# (*.error.log не трогаются). Можно несколько масок через пробел. Пусто = старое
# автоопределение одного лога. Оба параметра переопределяются файлами в STATE_DIR:
#   $STATE_DIR/log_dir     — переопределяет NGINX_LOG_DIR
#   $STATE_DIR/access_glob — переопределяет ACCESS_LOG_GLOB целиком
if [ -f "$STATE_DIR/log_dir" ]; then
    NGINX_LOG_DIR=$(head -n1 "$STATE_DIR/log_dir" 2>/dev/null)
fi
ACCESS_LOG_GLOB="${ACCESS_LOG_GLOB:-$NGINX_LOG_DIR/*.access.log}"
if [ -f "$STATE_DIR/access_glob" ]; then
    ACCESS_LOG_GLOB=$(head -n1 "$STATE_DIR/access_glob" 2>/dev/null)
fi
# Анализировать свежие .gz-архивы ротации (0/1) и сколько архивов на каждый лог
ANALYZE_GZ="${ANALYZE_GZ:-0}"
GZ_PER_LOG="${GZ_PER_LOG:-1}"

# --- Экспорт блок-листа (для внешних потребителей, напр. MikroTik) ---
# После каждого прохода актуальный набор заблокированных IP (из ipset) выгружается
# в файлы. Их можно отдавать MikroTik'у (через nginx + /tool fetch), чтобы роутер
# тоже блокировал эти адреса. Пустое значение переменной = формат отключён.
EXPORT_FILE="${EXPORT_FILE:-$BASE_DIR/list/blocked.list}"   # плоский список IP (по одному на строку)
EXPORT_RSC="${EXPORT_RSC:-$BASE_DIR/list/blocked.rsc}"      # готовый RouterOS-скрипт для /import
MIKROTIK_LIST="${MIKROTIK_LIST:-waf_blacklist}"         # имя address-list на MikroTik (для .rsc)
# Переопределение путей без правки скрипта:
[ -f "$STATE_DIR/export_file" ] && EXPORT_FILE=$(head -n1 "$STATE_DIR/export_file" 2>/dev/null)
[ -f "$STATE_DIR/export_rsc" ]  && EXPORT_RSC=$(head -n1 "$STATE_DIR/export_rsc" 2>/dev/null)

# Определение лог-файла
# 0) Режим per-site по glob-маске имеет приоритет
if [ -n "$ACCESS_LOG_GLOB" ]; then
    LOG_FORMAT="nginx"
    ACCESS_LOG=""
    for _g in $ACCESS_LOG_GLOB; do
        for _f in $_g; do
            if [ -f "$_f" ]; then ACCESS_LOG="$_f"; break; fi
        done
        [ -n "$ACCESS_LOG" ] && break
    done
    [ -z "$ACCESS_LOG" ] && ACCESS_LOG="${ACCESS_LOG_GLOB%% *}"
# 1) Если установщик сохранил явный путь в STATE_DIR/access_log — используем его
elif [ -f "$ACCESS_LOG_FILE" ]; then
    ACCESS_LOG=$(head -n1 "$ACCESS_LOG_FILE" 2>/dev/null)
    # Пробуем угадать формат по пути
    if echo "$ACCESS_LOG" | grep -qi "httpd"; then
        LOG_FORMAT="apache"
    else
        LOG_FORMAT="nginx"
    fi
else
    # 2) Автоматическое определение веб-сервера и лог-файла
    if [ -f "/var/log/nginx/default_access.log" ]; then
        ACCESS_LOG="/var/log/nginx/default_access.log"  # Nginx (BitrixVM)
        LOG_FORMAT="nginx"
    elif [ -f "/var/log/nginx/access.log" ]; then
        ACCESS_LOG="/var/log/nginx/access.log"  # Nginx (стандартный)
        LOG_FORMAT="nginx"
    elif [ -f "/var/log/httpd/access_log" ]; then
        ACCESS_LOG="/var/log/httpd/access_log"  # Apache
        LOG_FORMAT="apache"
    else
        # Попытка найти лог автоматически
        if systemctl is-active --quiet nginx 2>/dev/null; then
            # Проверяем BitrixVM формат
            if [ -f "/var/log/nginx/default_access.log" ]; then
                ACCESS_LOG="/var/log/nginx/default_access.log"
            else
                ACCESS_LOG="/var/log/nginx/access.log"
            fi
            LOG_FORMAT="nginx"
        elif systemctl is-active --quiet httpd 2>/dev/null; then
            ACCESS_LOG="/var/log/httpd/access_log"
            LOG_FORMAT="apache"
        else
            # По умолчанию пробуем BitrixVM формат
            if [ -f "/var/log/nginx/default_access.log" ]; then
                ACCESS_LOG="/var/log/nginx/default_access.log"
            else
                ACCESS_LOG="/var/log/nginx/access.log"
            fi
            LOG_FORMAT="nginx"
        fi
    fi
fi

# Профиль сайта (generic|bitrix|wordpress). Берётся из .env (CMS_PROFILE),
# либо из файла state/profile — файл имеет приоритет.
CMS_PROFILE="${CMS_PROFILE:-generic}"
if [ -f "$PROFILE_FILE" ]; then
    CMS_PROFILE=$(tr '[:upper:]' '[:lower:]' < "$PROFILE_FILE" 2>/dev/null || echo "generic")
    case "$CMS_PROFILE" in
        wordpress|bitrix|generic)
            ;;
        *)
            CMS_PROFILE="generic"
            ;;
    esac
fi

# Пороги для блокировки
MIN_SUSPICIOUS_REQUESTS="${MIN_SUSPICIOUS_REQUESTS:-3}"    # Минимум «жёстких» подозрительных запросов
WP_SOFT_THRESHOLD="${WP_SOFT_THRESHOLD:-20}"         # Порог для «мягких» WordPress‑паттернов (брутфорс)
TIME_WINDOW="${TIME_WINDOW:-300}"              # Окно анализа в секундах (5 минут)

# На сколько блокировать IP (в секундах). Это таймаут записи ipset: по его
# истечении адрес автоматически разблокируется. Применяется и к ipset, и к
# экспортируемому .rsc для MikroTik.
# Примеры: 3600=1ч, 7200=2ч, 21600=6ч, 86400=1 сутки, 604800=7 суток.
BLOCK_DURATION="${BLOCK_DURATION:-7200}"
# Переопределение без правки скрипта: положить число в $STATE_DIR/block_duration
if [ -f "$STATE_DIR/block_duration" ]; then
    _bd=$(head -n1 "$STATE_DIR/block_duration" 2>/dev/null | tr -cd '0-9')
    [ -n "$_bd" ] && [ "$_bd" -gt 0 ] 2>/dev/null && BLOCK_DURATION="$_bd"
fi

# Белый список User-Agent (регулярные выражения) - НЕ блокировать
WHITELIST_USER_AGENTS=(
    "Googlebot"
    "Google-InspectionTool"
    "bingbot"
    "YandexBot"
    "YandexImages"
    "YandexMetrika"
    "Mail\.RU_Bot"
    "DuckDuckBot"
    "Baiduspider"
    "facebookexternalhit"
    "Twitterbot"
    "LinkedInBot"
    "Slackbot"
    "TelegramBot"
    "WhatsApp"
    "AhrefsBot"
    "SemrushBot"
    "DotBot"
    "MJ12bot"
    "BLEXBot"
    "SEMrushBot"
    "proximic"
    "Chrome-Lighthouse"
    "PTST"
    "StatusCake"
    "UptimeRobot"
    "Pingdom"
    "GTmetrix"
    "monitis"
)

# Подозрительные паттерны URL - признаки поиска уязвимостей.
# ВНИМАНИЕ: этот массив в коде НЕ используется (реальный детект — в awk-правилах
# внутри analyze_logs_fast). Оставлен как справочник паттернов. Держим его в
# синхроне с awk, чтобы не путать при чтении.
SUSPICIOUS_PATTERNS=(
    # PHP backdoors и shells
    "/admin\.php"
    "/wso\.php"
    "/shell\.php"
    "/cmd\.php"
    "/c99\.php"
    "/r57\.php"
    "/byp8\.php"
    "/zwso\.php"
    "/shoha\.php"
    "/raw\.php"
    "/berlin\.php"
    "/num\.php"
    "/yu\.php"
    "/widgets\.php"
    "/ioxi-o\.php"
    "/class-t\.api\.php"
    "/class19\.php"
    "/chosen\.php"
    "/dejavu\.php"
    "/well-known/acme-challenge.*\.php"
    "/\.well-known.*\.php"
    
    # Конфигурационные файлы
    "/\.env"
    "/\.git"
    "/\.svn"
    "/config\.php"
    "/configuration\.php"
    "/settings\.php"
    "/database\.yml"
    
    # Попытки SQL инъекций в URL
    "union.*select"
    "concat.*\("
    "char\(.*\)"
    "(^|[^0-9a-zA-Z])0x[0-9a-f]{6,}"
    
    # Попытки выполнения команд
    "/etc/passwd"
    "/bin/bash"
    "/usr/bin"
    "(cmd|exec)=[^&]*(%20|%2[fF]|%3[bB]|%7[cC]|%60|%24|[ +/;|\`\$])"
    "system\("
    
    # Сканеры и эксплойты
    "/phpMyAdmin"
    "/phpmyadmin"
    "/pma/"
    "/mysql"
    "/adminer"
    "/cgi-bin"
    "\.cgi"
    "/xmlrpc\.php"
    "/wp-cron\.php"
    
    # Файловые операции
    "\.\./\.\."
    "\.\./"
    "etc/passwd"
    "/proc/self"
    
    # Специфичные backdoor паттерны
    "/tmb/wso\.php"
    "/1\.php"
    "/b\.php"
    "/nc4\.php"
    "/d4\.php"
    "/cc\.php"
    "/abcd\.php"
    "/test\.php"
)

# Функция логирования
log_message() {
    echo "$(date '+%Y-%m-%d %H:%M:%S'): $1" >> "$LOG_FILE"
}

# Выбор awk: анализатору нужен gawk (3-аргументный match(str, re, arr)),
# которого НЕТ в mawk (awk по умолчанию в Debian/Ubuntu). Ищем gawk явно.
AWK_CMD=""
if command -v gawk >/dev/null 2>&1; then
    AWK_CMD="gawk"
elif awk 'BEGIN{if(match("ab",/a/,m))exit 0;exit 1}' >/dev/null 2>&1; then
    AWK_CMD="awk"
fi

# Кросс-платформенное сохранение правил iptables
persist_iptables_rules() {
    if command -v netfilter-persistent >/dev/null 2>&1; then
        if netfilter-persistent save >/dev/null 2>&1; then
            return 0
        fi
    fi

    if [ -d "/etc/iptables" ]; then
        mkdir -p /etc/iptables 2>/dev/null || true
        if iptables-save > /etc/iptables/rules.v4 2>/dev/null; then
            return 0
        fi
    fi

    if iptables-save > /etc/sysconfig/iptables 2>/dev/null; then
        return 0
    fi

    log_message "⚠ Не удалось сохранить правила iptables (будут действовать до перезагрузки)"
    return 1
}

# Функция проверки состояния модуля auto-block suspicious
is_suspicious_enabled() {
    # Новый формат: отдельный флаг компонента
    if [ -f "$SUSPICIOUS_STATE_FILE" ]; then
        return 0
    fi

    # Обратная совместимость: если компонентный флаг ещё не создан,
    # используем legacy-файл включения
    if [ ! -d "$COMPONENTS_DIR" ] && [ -f "$LEGACY_STATE_FILE" ]; then
        return 0
    fi

    return 1
}

# Функция проверки IP в белом списке
is_whitelisted_ip() {
    local ip=$1
    
    # Если файл белого списка не существует, IP не в белом списке
    if [ ! -f "$WHITELIST_FILE" ]; then
        return 1
    fi
    
    # Проверяем точное совпадение IP
    if grep -qFx "$ip" "$WHITELIST_FILE" 2>/dev/null; then
        return 0  # IP в белом списке
    fi
    
    return 1  # IP не в белом списке
}

# Функция проверки, заблокирован ли уже IP
is_blocked() {
    local ip=$1
    # Проверяем через ipset test, ищем строку "is in set"
    if ipset test blocked_ips "$ip" 2>/dev/null | grep -q "is in set"; then
        return 0  # IP заблокирован
    else
        return 1  # IP не заблокирован
    fi
}

# Функция блокировки IP
block_ip() {
    local ip=$1
    local reason=$2
    
    # Проверяем белый список - IP в белом списке никогда не блокируются
    if is_whitelisted_ip "$ip"; then
        log_message "IP $ip в белом списке, блокировка пропущена"
        return 0
    fi
    
    # Проверяем, что это валидный IP адрес (не сетевой адрес .0 или .255)
    if [[ "$ip" =~ \.(0|255)$ ]] && [[ ! "$ip" =~ ^127\. ]]; then
        # Пропускаем сетевые адреса (.0) и broadcast (.255), кроме localhost
        return 0
    fi
    
    if is_blocked "$ip"; then
        log_message "IP $ip уже заблокирован, пропускаем"
        return 0
    fi
    
    # Добавляем IP в набор блокировки с явным таймаутом.
    # Разблокировка — автоматически по истечении timeout на стороне ipset,
    # поэтому фоновый sleep не нужен (он плодил процессы и дублировал логику).
    local error_output
    error_output=$(ipset add blocked_ips "$ip" timeout "$BLOCK_DURATION" 2>&1)
    local exit_code=$?

    if [ $exit_code -eq 0 ]; then
        log_message "✓ Заблокирован IP: $ip (на ${BLOCK_DURATION}s) | Причина: $reason"
        return 0
    else
        # Проверяем, не потому ли ошибка, что IP уже существует
        if echo "$error_output" | grep -qi "already added\|element is in set"; then
            # IP уже в наборе - это нормально, просто пропускаем
            return 0
        else
            # Другая ошибка - логируем с деталями
            log_message "✗ Ошибка блокировки IP: $ip (${error_output})"
            return 1
        fi
    fi
}


# Функция для чтения логов (поддерживает .gz файлы)
read_log_file() {
    local file=$1
    local lines=${2:-50000}
    
    if [[ "$file" == *.gz ]]; then
        # Сжатый файл - используем zcat
        if command -v zcat >/dev/null 2>&1; then
            zcat "$file" 2>/dev/null | tail -n "$lines"
        elif command -v gunzip >/dev/null 2>&1; then
            gunzip -c "$file" 2>/dev/null | tail -n "$lines"
        else
            log_message "Ошибка: не найдены утилиты для чтения .gz файлов (zcat/gunzip)"
            return 1
        fi
    else
        # Обычный текстовый файл
        tail -n "$lines" "$file" 2>/dev/null
    fi
}

# Функция проверки User-Agent в белом списке
is_whitelisted_bot() {
    local user_agent="$1"
    
    for pattern in "${WHITELIST_USER_AGENTS[@]}"; do
        if echo "$user_agent" | grep -qiE "$pattern"; then
            return 0  # Это легитимный бот
        fi
    done
    
    return 1  # Не в белом списке
}

# Улучшенная функция анализа с использованием awk для производительности
# Поддерживает как Apache, так и Nginx форматы логов, включая .gz архивы
# БЛОКИРУЕТ ТОЛЬКО по подозрительным паттернам URL
analyze_logs_fast() {
    log_message "Начало анализа логов ($LOG_FORMAT формат) v$VERSION"
    log_message "Режим: блокировка ТОЛЬКО по подозрительным паттернам (профиль: $CMS_PROFILE)"
    
    # Создаём временный файл для результатов
    local temp_file=$(mktemp)
    local temp_suspicious=$(mktemp)
    
    # Получаем список логов для анализа
    local log_files=()
    while IFS= read -r file; do
        if [ -n "$file" ] && [ -f "$file" ]; then
            log_files+=("$file")
        fi
    done < <(get_log_files)
    
    if [ ${#log_files[@]} -eq 0 ]; then
        log_message "Ошибка: не найдены файлы логов для анализа"
        rm -f "$temp_file" "$temp_suspicious"
        return 1
    fi
    
    log_message "Анализирую ${#log_files[@]} файл(ов) логов:"
    for log_file in "${log_files[@]}"; do
        log_message "  - $(basename "$log_file")"
    done
    
    # Анализируем логи (начинаем с текущего, затем архивы)
    # Универсальный парсер для Apache и Nginx
    # БЛОКИРУЕТ ТОЛЬКО по подозрительным паттернам URL
    {
        for log_file in "${log_files[@]}"; do
            if [[ "$log_file" == *.gz ]]; then
                read_log_file "$log_file" 50000
            else
                # Текущий лог - берём последние строки
                read_log_file "$log_file" 50000
            fi
        done
    } | "$AWK_CMD" -v profile="$CMS_PROFILE" -v default_threshold="$MIN_SUSPICIOUS_REQUESTS" -v wp_soft_threshold="$WP_SOFT_THRESHOLD" '
    {
        # IP всегда в первом поле
        ip = $1
        
        # Пропускаем локальные IP
        if (ip ~ /^127\./ || ip == "::1" || ip == "-") next
        
        # Инициализация переменных
        url = ""
        user_agent = ""
        
        # Извлекаем User-Agent
        # В стандартном формате: последнее поле в кавычках
        # В формате BitrixVM: предпоследнее поле в кавычках (последнее часто "-")
        # Собираем все поля в кавычках в массив
        original_line = $0
        quoted_fields_count = 0
        delete quoted_array
        while (match(original_line, /"([^"]*)"/, match_result)) {
            quoted_fields_count++
            quoted_array[quoted_fields_count] = match_result[1]
            original_line = substr(original_line, RSTART + RLENGTH)
        }
        
        # User-Agent: в стандартном nginx/apache combined это ПОСЛЕДНЕЕ поле в
        # кавычках. В BitrixVM последним часто идёт "-" или gzip-ratio — тогда
        # берём предыдущее значимое поле. Корректно работает для обоих форматов
        # (в оригинале UA бралось строго предпоследним, из-за чего в стандартном
        # nginx вместо UA подхватывался Referer и ломался белый список ботов).
        if (quoted_fields_count >= 1) {
            user_agent = quoted_array[quoted_fields_count]
            if ((user_agent == "-" || user_agent ~ /^[0-9.]+$/) && quoted_fields_count >= 2) {
                user_agent = quoted_array[quoted_fields_count - 1]
            }
        }
        
        # Извлекаем URL - ищем строку в кавычках с методом и URL
        # Формат: "GET /path HTTP/1.1" или "POST /path HTTP/1.1"
        for (i = 1; i <= NF; i++) {
            # Ищем поле, которое начинается с кавычки и содержит метод
            if ($i ~ /^"[A-Z]+/) {
                # Извлекаем URL из строки типа "GET /path HTTP/1.1"
                rest = substr($0, index($0, $i))
                match(rest, /"[A-Z]+[ \t]+([^ \t"]+)/, parts)
                if (parts[1] != "") {
                    url = parts[1]
                    # НЕ убираем параметры - они могут быть частью атаки
                    break
                }
            }
        }
        
        # Если URL не найден, пробуем найти его между кавычками в другом формате
        if (url == "") {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^\//) {
                    url = $i
                    gsub(/^"/, "", url)
                    gsub(/".*$/, "", url)
                    break
                }
            }
        }
        
        # Пропускаем записи без URL
        if (url == "") next
        
        # Декодируем URL для обнаружения попыток обхода (базовое декодирование)
        url_decoded = url
        gsub(/%2e/i, ".", url_decoded)
        gsub(/%2f/i, "/", url_decoded)
        gsub(/%5c/i, "\\", url_decoded)
        
        # Проверяем подозрительные паттерны (расширенный список)
        suspicious_match = 0      # «жёсткие» паттерны (backdoor, конфиги и т.п.)
        wp_soft_match = 0        # «мягкие» WP‑паттерны (брутфорс логина и пр.)
        
        # PHP backdoors и shells (жёсткие паттерны)
        if (url ~ /(wso\.php|shell\.php|cmd\.php|c99\.php|r57\.php|byp8\.php|zwso\.php|shoha\.php|raw\.php|berlin\.php|num\.php|yu\.php|widgets\.php|ioxi-o\.php|class-t\.api\.php|class19\.php|chosen\.php|dejavu\.php|well-known\/acme-challenge.*\.php|\.well-known.*\.php)/) {
            suspicious_match = 1
        }

        # WordPress‑специфичные точки входа:
        # xmlrpc.php, wp-cron.php, admin-ajax.php, wp-json, wp-config.php и др.
        # ВАЖНО: для профиля wordpress wp-login.php и /wp-admin считаются
        # легитимными точками входа и НЕ используются как триггер блокировки,
        # чтобы не ловить нормальные заходы админов/пользователей.
        if (url ~ /(xmlrpc\.php|wp-cron\.php|\/wp-json\/|admin-ajax\.php|\/wp-config\.php)/) {
            if (profile == "wordpress") {
                wp_soft_match = 1
            } else {
                suspicious_match = 1
            }
        }

        # Для профиля bitrix обращения к wp-login.php и /wp-admin почти всегда
        # являются сканами/ботами, поэтому можем считать их жёсткими паттернами.
        if (profile == "bitrix" && url ~ /(wp-login\.php|\/wp-admin(\/|$))/) {
            suspicious_match = 1
        }
        
        # Конфигурационные файлы (жёсткие паттерны)
        if (url ~ /(\.env|\.git|\.svn|config\.php|configuration\.php|settings\.php|database\.yml)/) {
            suspicious_match = 1
        }
        
        # SQL инъекции (жёсткие паттерны)
        # SQL-инъекции. Паттерн hex-литерала 0x... намеренно сужен: перед "0x"
        # не должно быть буквы/цифры и требуется >=6 hex подряд — иначе он ловил
        # случайные "0x+hex" внутри токенов (напр. access_token Nextcloud) и давал
        # массовые ложные блокировки легитимного трафика.
        if (url ~ /(union.*select|concat.*\(|char\()/ ||
            url ~ /(^|[^0-9a-zA-Z])0x[0-9a-f]{6,}/) {
            suspicious_match = 1
        }
        
        # Выполнение команд (жёсткие паттерны). cmd=/exec= срабатывают ТОЛЬКО если
        # за ними идёт шелл-метасимвол, пробел или слеш (признак инъекции:
        # cmd=;id, cmd=|whoami, cmd=cat /etc/passwd, cmd=$(...), в т.ч. url-encoded).
        # Иначе ловили легитимные параметры приложений (напр. 1С: cmd=layouter).
        if (url ~ /(\/etc\/passwd|\/bin\/bash|\/usr\/bin|system\()/ ||
            url ~ /(cmd|exec)=[^&]*(%20|%2[fF]|%3[bB]|%7[cC]|%60|%24|[ +\/;|`$])/) {
            suspicious_match = 1
        }
        
        # Сканеры (жёсткие паттерны)
        if (url ~ /(phpMyAdmin|phpmyadmin|pma\/|adminer|cgi-bin|\.cgi)/) {
            suspicious_match = 1
        }
        
        # Path traversal (жёсткие паттерны)
        if (url ~ /(\.\.\/\.\.|\.\.\/|etc\/passwd|proc\/self)/ || url_decoded ~ /\.\.\//) {
            suspicious_match = 1
        }
        
        # Backdoor паттерны (жёсткие)
        if (url ~ /(\/tmb\/wso\.php|\/1\.php$|\/b\.php$|\/nc4\.php|\/d4\.php|\/cc\.php|\/abcd\.php|\/test\.php$)/) {
            suspicious_match = 1
        }
        
        if (suspicious_match == 1 || wp_soft_match == 1) {
            # Сохраняем информацию: IP|URL|UserAgent
            if (suspicious_match == 1) {
                suspicious[ip]++
            }
            if (wp_soft_match == 1) {
                wp_suspicious[ip]++
            }
            if (!(ip in sample_url)) {
                sample_url[ip] = url
            }
            if (!(ip in sample_ua)) {
                sample_ua[ip] = user_agent
            }
        }
    }
    END {
        # Блокируем IP ТОЛЬКО если есть подозрительные запросы
        for (ip in suspicious) {
            hard_hits = suspicious[ip]
            soft_hits = (ip in wp_suspicious ? wp_suspicious[ip] : 0)

            # Условие блокировки:
            #  - всегда: достаточно default_threshold «жёстких» попаданий
            #  - дополнительно для WordPress: много «мягких» попаданий (брутфорс)
            if (hard_hits >= default_threshold ||
                (profile == "wordpress" && soft_hits >= wp_soft_threshold)) {
                total_hits = hard_hits + soft_hits
                # Формат: IP|количество|пример_URL|UserAgent
                print ip "|suspicious:" total_hits "|url:" sample_url[ip] "|ua:" sample_ua[ip]
            }
        }
    }' > "$temp_suspicious"
    
    # Фильтруем по белому списку User-Agent
    while IFS= read -r line; do
        if [ -z "$line" ]; then
            continue
        fi
        
        # Парсим строку формата: IP|suspicious:N|url:URL|ua:UA
        ip=$(echo "$line" | cut -d'|' -f1)
        reason=$(echo "$line" | sed -n 's/.*suspicious:\([0-9]*\).*/\1/p')
        url=$(echo "$line" | sed -n 's/.*url:\([^|]*\).*/\1/p')
        ua=$(echo "$line" | sed -n 's/.*ua:\(.*\)/\1/p')
        
        if [ -z "$ip" ]; then
            continue
        fi
        
        # Проверяем User-Agent в белом списке
        is_bot=0
        if [ -n "$ua" ]; then
            for pattern in "${WHITELIST_USER_AGENTS[@]}"; do
                if echo "$ua" | grep -qiE "$pattern"; then
                    is_bot=1
                    log_message "Пропускаем IP $ip - легитимный бот: $(echo "$ua" | grep -oiE "$pattern" | head -1)"
                    break
                fi
            done
        fi
        
        # Если не бот - добавляем в список блокировки
        if [ $is_bot -eq 0 ]; then
            echo "$ip|$reason" >> "$temp_file"
        fi
    done < "$temp_suspicious"
    
    # Блокируем найденные IP
    local blocked_count=0
    local skipped_count=0
    
    while IFS='|' read -r ip reason; do
        if [ -n "$ip" ]; then
            if is_blocked "$ip"; then
                ((skipped_count++))
            else
                block_ip "$ip" "$reason"
                ((blocked_count++))
            fi
        fi
    done < "$temp_file"
    
    rm -f "$temp_file" "$temp_suspicious"
    
    if [ $blocked_count -gt 0 ]; then
        log_message "Анализ завершён. Заблокировано новых IP: $blocked_count (пропущено уже заблокированных: $skipped_count)"
    else
        log_message "Анализ завершён. Подозрительных IP не найдено (пропущено уже заблокированных: $skipped_count)"
    fi
}

# Функция для получения списка логов (включая .gz архивы)
get_log_files() {
    # Режим per-site: все файлы по glob-маске(ам) + опционально их .gz
    if [ -n "$ACCESS_LOG_GLOB" ]; then
        local files=() f base gz gz_count
        for pattern in $ACCESS_LOG_GLOB; do
            for f in $pattern; do
                [ -f "$f" ] || continue
                files+=("$f")
                if [ "$ANALYZE_GZ" = "1" ]; then
                    base="${f%.log}"
                    gz_count=0
                    while IFS= read -r gz; do
                        [ -n "$gz" ] && [ -f "$gz" ] || continue
                        files+=("$gz")
                        ((gz_count++))
                        [ "$gz_count" -ge "$GZ_PER_LOG" ] && break
                    done < <(ls -t "${base}".log*.gz "${base}".log-*.gz 2>/dev/null | head -n "$GZ_PER_LOG")
                fi
            done
        done
        printf '%s\n' "${files[@]}"
        return
    fi

    local log_dir=$(dirname "$ACCESS_LOG")
    local log_name=$(basename "$ACCESS_LOG")
    local log_base="${log_name%.*}"  # Имя без расширения (например, default_access)

    local files=()
    
    # Текущий лог (приоритет) - может быть как default_access.log, так и default_access.log-YYYYMMDD
    if [ -f "$ACCESS_LOG" ]; then
        files+=("$ACCESS_LOG")
    fi
    
    # Также проверяем файлы с датами без .gz (например, default_access.log-20251226)
    # Это файлы текущего дня, которые ещё не сжаты
    if [ -d "$log_dir" ]; then
        while IFS= read -r file; do
            if [ -n "$file" ] && [ -f "$file" ] && [[ ! "$file" == *.gz ]]; then
                # Проверяем, что это не основной файл и что это файл с датой
                local basename_file=$(basename "$file")
                if [[ "$file" != "$ACCESS_LOG" ]] && [[ "$basename_file" =~ ${log_base}\.log-[0-9]{8}$ ]]; then
                    files+=("$file")
                fi
            fi
        done < <(ls -t "$log_dir"/${log_base}.log-* 2>/dev/null | grep -v "\.gz$" | head -1)
    fi
    
    # Архивные логи .gz (последние 1-2 файла для анализа, чтобы не перегружать)
    # Анализируем только самые свежие архивы
    if [ -d "$log_dir" ]; then
        local gz_count=0
        while IFS= read -r file; do
            if [ -n "$file" ] && [ -f "$file" ] && [[ "$file" == *.gz ]]; then
                files+=("$file")
                ((gz_count++))
                [ $gz_count -ge 2 ] && break  # Максимум 2 архива
            fi
        done < <(ls -t "$log_dir"/${log_base}*.gz 2>/dev/null | head -2)
    fi
    
    # Возвращаем массив файлов
    printf '%s\n' "${files[@]}"
}

# Инициализация ipset набора для блокировки
init_ipset() {
    if ! ipset list blocked_ips >/dev/null 2>&1; then
        # Создаём набор с автоматическим истечением через 2 часа
        ipset create blocked_ips hash:ip timeout $BLOCK_DURATION
        log_message "Создан набор ipset: blocked_ips с timeout $BLOCK_DURATION сек"
    else
        # Проверяем, что timeout установлен правильно
        # Ищем timeout только в строке Header, а не для каждого IP
        local current_timeout=$(ipset list blocked_ips 2>/dev/null | grep "^Header:" | grep -oE "timeout [0-9]+" | awk '{print $2}')
        if [ -n "$current_timeout" ] && [ "$current_timeout" != "$BLOCK_DURATION" ]; then
            log_message "Внимание: timeout в ipset ($current_timeout) не совпадает с настройкой ($BLOCK_DURATION)"
        fi
    fi
    
    # Добавляем правило iptables для блокировки, только если модуль включен
    if is_suspicious_enabled; then
        if ! iptables -C INPUT -m set --match-set blocked_ips src -j DROP 2>/dev/null; then
            # Вставляем правило в начало цепочки без указания индекса,
            # чтобы избежать ошибок \"Index of insertion too big\"
            iptables -I INPUT -m set --match-set blocked_ips src -j DROP
            persist_iptables_rules || true
            log_message "Добавлено правило iptables для blocked_ips (вставлено в начало цепочки INPUT)"
        fi
    fi
}

# Экспорт текущего набора заблокированных IP в файлы.
# Источник истины — живой ipset blocked_ips: протухшие по timeout записи
# автоматически исчезают, так что файл всегда отражает актуальные блокировки.
export_block_list() {
    [ -n "$EXPORT_FILE" ] || [ -n "$EXPORT_RSC" ] || return 0

    # Текущее содержимое ipset -> отсортированный уникальный список IP
    local ips
    ips=$(ipset save blocked_ips 2>/dev/null | awk '$1=="add"{print $3}' | sort -u)

    # Права на итоговые файлы (читатель — nginx/MikroTik-fetch). Выставляем 644
    # на ВРЕМЕННЫЙ файл ДО атомарного mv, чтобы после rename файл сразу был 644
    # (без окна, когда права — от umask). Переопределяется переменной EXPORT_MODE.
    local mode="${EXPORT_MODE:-644}"

    # 1) Плоский список IP (по одному на строку)
    if [ -n "$EXPORT_FILE" ]; then
        local d; d=$(dirname "$EXPORT_FILE"); mkdir -p "$d" 2>/dev/null
        local tmp="${EXPORT_FILE}.tmp.$$"
        if printf '%s\n' "$ips" | sed '/^$/d' > "$tmp"; then
            chmod "$mode" "$tmp" 2>/dev/null
            mv -f "$tmp" "$EXPORT_FILE"      # atomic rename в пределах каталога
        else
            rm -f "$tmp" 2>/dev/null
        fi
    fi

    # 2) Готовый RouterOS-скрипт для /import (remove+add => обновляет timeout)
    if [ -n "$EXPORT_RSC" ]; then
        local d; d=$(dirname "$EXPORT_RSC"); mkdir -p "$d" 2>/dev/null
        local to
        to=$(printf '%02d:%02d:%02d' $((BLOCK_DURATION/3600)) $(((BLOCK_DURATION%3600)/60)) $((BLOCK_DURATION%60)))
        local tmp="${EXPORT_RSC}.tmp.$$"
        if {
            echo "# auto-block WAF feed ($(date '+%Y-%m-%d %H:%M:%S')); list=$MIKROTIK_LIST timeout=$to"
            printf '%s\n' "$ips" | sed '/^$/d' | while IFS= read -r ip; do
                echo ":do { /ip firewall address-list remove [find list=$MIKROTIK_LIST address=$ip] } on-error={}"
                echo "/ip firewall address-list add list=$MIKROTIK_LIST address=$ip timeout=$to comment=waf-auto"
            done
        } > "$tmp"; then
            chmod "$mode" "$tmp" 2>/dev/null
            mv -f "$tmp" "$EXPORT_RSC"       # atomic rename в пределах каталога
        else
            rm -f "$tmp" 2>/dev/null
        fi
    fi

    log_message "Экспорт блок-листа обновлён: $(printf '%s\n' "$ips" | sed '/^$/d' | wc -l) IP"
}

# Основная функция
main() {
    # Проверяем права root
    if [ "$EUID" -ne 0 ]; then
        echo "Ошибка: скрипт должен запускаться от root"
        exit 1
    fi
    
    # Проверяем наличие лог-файла или логов в директории
    local log_dir=$(dirname "$ACCESS_LOG")
    if [ ! -f "$ACCESS_LOG" ] && [ ! -d "$log_dir" ]; then
        log_message "Ошибка: директория логов не найдена: $log_dir"
        log_message "Попытка найти альтернативный лог..."
        
        # Пробуем найти лог в стандартных местах
        if [ -f "/var/log/nginx/default_access.log" ]; then
            ACCESS_LOG="/var/log/nginx/default_access.log"
            LOG_FORMAT="nginx"
            log_message "Найден лог Nginx (BitrixVM): $ACCESS_LOG"
        elif [ -f "/var/log/nginx/access.log" ]; then
            ACCESS_LOG="/var/log/nginx/access.log"
            LOG_FORMAT="nginx"
            log_message "Найден лог Nginx: $ACCESS_LOG"
        elif [ -f "/var/log/httpd/access_log" ]; then
            ACCESS_LOG="/var/log/httpd/access_log"
            LOG_FORMAT="apache"
            log_message "Найден лог Apache: $ACCESS_LOG"
        else
            log_message "Критическая ошибка: не удалось найти файл логов"
            exit 1
        fi
    fi
    
    # Проверяем, есть ли хотя бы один лог-файл в директории
    local log_files_count=$(get_log_files | wc -l)
    if [ "$log_files_count" -eq 0 ]; then
        log_message "Предупреждение: не найдено файлов логов для анализа в $log_dir"
        log_message "Продолжаем работу, возможно логи появятся позже"
    fi
    
    [ -n "$ENV_LOADED" ] && log_message "Настройки из .env: $ENV_LOADED"
    log_message "Используется лог: $ACCESS_LOG (формат: $LOG_FORMAT)"
    
    # Проверяем состояние модуля suspicious
    if ! is_suspicious_enabled; then
        log_message "⚠ Модуль suspicious отключен. Анализ пропущен. Используйте: auto-block-control.sh suspicious-enable"
        return 0
    fi

    # Анализатору нужен gawk
    if [ -z "$AWK_CMD" ]; then
        log_message "✗ Не найден gawk (нужен 3-арг. match). Установите: apt install -y gawk"
        echo "Ошибка: нужен gawk. Установите: apt install -y gawk"
        exit 1
    fi

    # Инициализируем ipset
    init_ipset

    # Запускаем анализ
    analyze_logs_fast

    # Выгружаем актуальный блок-лист в файлы (для MikroTik и пр.)
    export_block_list
}

# Запуск
main "$@"

