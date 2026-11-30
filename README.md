# auto-block (iptables) + базовый firewall

Локальный вариант: детект сканеров по логам nginx/apache и блокировка через
**ipset + iptables** на самом сервере (без MikroTik). Переработка оригинального
[auto-block-suspicious.sh](https://github.com/NickRudoy/bash-waf-iptables).

Два скрипта:
- `auto-block-suspicious.sh` — анализ логов → блокировка плохих IP в ipset `blocked_ips`;
- `firewall-setup.sh` — базовая политика iptables (SSH из приватных сетей, 80/443).

## Исправления и доработки относительно оригинала

- **URL-парсинг:** из-за `\s` внутри `[...]` в gawk путь обрезался на первой букве
  `s` — не детектились `/shell.php`, `/wso.php`, `/etc/passwd`, `settings.php` и т.п. Исправлено.
- **User-Agent:** в оригинале бралось строго предпоследнее поле (под BitrixVM), из-за
  чего в стандартном nginx `combined` вместо UA подхватывался Referer и ломался белый
  список ботов. Теперь корректно для обоих форматов.
- **SQLi-паттерн `0x…`** сужен (перед `0x` не буква/цифра и ≥6 hex подряд) — убраны
  массовые ложные блокировки на случайных токенах (например, `access_token` Nextcloud).
- **gawk** вызывается явно (не абстрактный `awk`): в Debian/Ubuntu по умолчанию mawk,
  который не умеет 3-арг. `match()`. Добавлена проверка с понятной ошибкой.
- **Per-site логи:** каталог логов задаётся переменной `NGINX_LOG_DIR`
  (по умолчанию `/srv/nginx/logs`), из неё строится маска
  `ACCESS_LOG_GLOB="$NGINX_LOG_DIR/*.access.log"` — анализ логов всех сайтов сразу
  (`*.error.log` не трогаются). Можно переопределить без правки скрипта файлами
  `state/log_dir` (каталог) или `state/access_glob` (маска целиком).
  Пустая маска = прежнее автоопределение одного лога.

## Структура проекта (self-contained)

Проект самодостаточный: все рабочие данные лежат **внутри папки проекта**, рядом
со скриптами. Корень определяется автоматически по расположению скрипта
(`BASE_DIR` = каталог `auto-block-suspicious.sh`), поэтому проект можно держать и
запускать из любого места.

```
auto-block-waf/
├── auto-block-suspicious.sh
├── firewall-setup.sh
├── waf-ipset.service
├── state/                  # создаётся автоматически (было /var/lib/auto-block)
│   ├── whitelist.txt
│   ├── profile
│   ├── block_duration
│   ├── access_glob / log_dir
│   └── components/suspicious.enabled
├── logs/
│   └── auto-block.log      # (было /var/log/auto-block.log)
└── list/                   # экспорт блок-листа (создаётся автоматически)
    ├── blocked.list
    └── blocked.rsc
```

Переопределить при желании: переменные окружения `BASE_DIR`, `STATE_DIR`, `LOG_FILE`.

## Установка

Разверните проект в отдельный каталог (например `/srv/auto-block-waf`) и запускайте
скрипты оттуда — `state/` и `logs/` создадутся внутри него автоматически.

```bash
apt install -y gawk ipset iptables-persistent
git clone https://github.com/wolfktl/auto-block-waf /srv/auto-block-waf
cd /srv/auto-block-waf
chmod +x auto-block-suspicious.sh firewall-setup.sh
```

### Настройки через .env

Все переменные `auto-block-suspicious.sh` можно задать одним файлом `.env`
(каталоги логов, пороги детекта, срок блокировки, профиль, пути экспорта).
Дефолты в скрипте — fallback.

```bash
cp auto-block.env.example .env     # рядом со скриптом в каталоге проекта
# правишь значения под себя
```

Пример `.env`:
```ini
NGINX_LOG_DIR=/srv/nginx/logs
CMS_PROFILE=generic              # generic|bitrix|wordpress
MIN_SUSPICIOUS_REQUESTS=3
BLOCK_DURATION=7200
EXPORT_FILE=/srv/waf/blocked.list
EXPORT_RSC=/srv/waf/blocked.rsc
MIKROTIK_LIST=waf_blacklist
```

Поиск файла: `$AUTOBLOCK_ENV` → `<проект>/.env` → `<проект>/auto-block.env` →
`/etc/auto-block-waf/auto-block.env` (первый найденный; попадает в лог при запуске).
Приоритет: быстрые файлы-переопределения в `state/` (`block_duration`, `profile`,
`access_glob`, `log_dir`) перекрывают `.env` — удобно для разовой правки без
редактирования `.env`.

Включить модуль (иначе анализ пропускается):
```bash
mkdir -p state/components
touch state/components/suspicious.enabled
```

Профиль CMS (если сайты на WordPress — чтобы не ловить штатные wp-точки):
```bash
echo wordpress > state/profile   # generic|bitrix|wordpress
```

Белый список своих IP (по адресу на строку) — не блокировать никогда:
```bash
echo 1.2.3.4 >> state/whitelist.txt
```

### Миграция со старого расположения

Если раньше данные лежали в `/var/lib/auto-block` — перенесите их в проект:
```bash
cp -a /var/lib/auto-block/. /srv/auto-block-waf/state/
```

Срок блокировки задаётся переменной `BLOCK_DURATION` (секунды) вверху скрипта —
это таймаут записи ipset, по истечении которого IP разблокируется автоматически.
Применяется и к ipset, и к экспортируемому `.rsc`. Можно переопределить без правки
скрипта:
```bash
echo 21600 > state/block_duration   # напр. 6 часов
# 3600=1ч, 7200=2ч, 86400=1 сутки, 604800=7 суток
```

## Firewall

Порядок действий безопасный — применили, проверили SSH в **новой** сессии, потом
сохранили. Если залочитесь на этапе apply — перезагрузка откатит (ещё не сохранено).

```bash
/srv/auto-block-waf/firewall-setup.sh apply     # применить (НЕ сохраняет)
# -> открыть вторую SSH-сессию и убедиться, что доступ есть
/srv/auto-block-waf/firewall-setup.sh save      # сохранить правила + ipset для автозагрузки
/srv/auto-block-waf/firewall-setup.sh show      # показать активные правила и ipset
/srv/auto-block-waf/firewall-setup.sh reset     # открыть всё (политика ACCEPT, flush)
```

Политика INPUT:
- `blocked_ips` (ipset WAF) → DROP первым правилом;
- loopback, established/related → ACCEPT; invalid → DROP; ICMP echo (limit 5/s);
- SSH (порт 22) только из `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`;
- TCP 80 и 443 — отовсюду;
- по умолчанию INPUT **DROP**, FORWARD DROP, OUTPUT ACCEPT.

### Настройки через .env

Параметры задаются в `.env` (дефолты зашиты в скрипт как fallback). Скопируйте
`firewall.env.example`:

```bash
cp firewall.env.example /srv/auto-block-waf/firewall.env
chmod 600 /srv/auto-block-waf/firewall.env     # читается от root
```

```ini
SSH_PORT=22
SSH_ALLOWED="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"   # сети через пробел
WEB_PORTS="80 443"
ALLOW_PING=1
IPSET_NAME=blocked_ips
BLOCK_TIMEOUT=7200
ENABLE_IPV6=0
```

Порядок поиска файла: `$FIREWALL_ENV` → `<каталог скрипта>/firewall.env` →
`<каталог>/.env` → `/etc/auto-block-waf/firewall.env` (первый существующий).
Какой файл подхватился и с какими значениями — видно в `firewall-setup.sh --help`
и при `apply`.

`ENABLE_IPV6=0` — IPv6 не трогается (если на сервере есть IPv6, SSH/сервисы по v6
остаются открыты; `ENABLE_IPV6=1` применяет аналогичную политику к ip6tables).

### Автозагрузка (persistence)

Для сохранения правил между перезагрузками нужен `netfilter-persistent`:

```bash
apt install -y netfilter-persistent iptables-persistent ipset
systemctl enable netfilter-persistent
```

`firewall-setup.sh save` сохранит правила (`/etc/iptables/rules.v4`) и ipset
(`/etc/ipset.conf`). Но при старте `iptables-restore` ссылается на ipset
`blocked_ips`, который должен существовать **до** восстановления правил. Поэтому
поставьте юнит `waf-ipset.service` (есть в репозитории), создающий набор на раннем
этапе загрузки:

```bash
install -m 0644 waf-ipset.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable waf-ipset.service
```

Записи набора по timeout протухают к перезагрузке — их заново наполнит
`auto-block-suspicious.sh` по cron. Юнит нужен только чтобы сам набор существовал.
Подстраховка: `init_ipset` в auto-block пересоздаёт набор и правило DROP при каждом
запуске, так что защита восстанавливается в течение одного cron-цикла и без юнита.

## Запуск по расписанию (cron)

```cron
# /etc/cron.d/auto-block
*/5 * * * * root /srv/auto-block-waf/auto-block-suspicious.sh >/dev/null 2>&1
```

> **Важно про права на cron-файл.** Файлы в `/etc/cron.d` cron выполняет, только
> если они принадлежат root и не доступны на запись group/other, иначе задача молча
> игнорируется (в логе `INSECURE MODE (group/other writable)`):
> ```bash
> chown root:root /etc/cron.d/auto-block
> chmod 644 /etc/cron.d/auto-block
> ```
> Имя файла — без точек/расширений. Проверка, что cron запускает задачу:
> `journalctl -u cron --since "-3min" | grep auto-block` (должно быть `CMD (...)`).

Лог работы: `logs/auto-block.log` в каталоге проекта (путь — переменная `LOG_FILE`).

## Экспорт блок-листа на MikroTik

После каждого прохода актуальный набор заблокированных IP (из живого ipset, то есть
без протухших по timeout) выгружается в два файла:

- `list/blocked.list` — плоский список IP (по одному на строку), универсальный;
- `list/blocked.rsc` — готовый RouterOS-скрипт для `/import` (на каждый IP
  `remove`+`add` в address-list, с обновлением timeout).

По умолчанию кладутся внутрь проекта — `$BASE_DIR/list/` (каталог создаётся сам).
Пути и имя address-list настраиваются в `.env` (`EXPORT_FILE`, `EXPORT_RSC`,
`MIKROTIK_LIST`) или файлами `state/export_file`, `state/export_rsc`.
Пустое значение переменной отключает соответствующий формат.

### Отдать файл роутеру через nginx

Проще всего — отдавать `.rsc` по HTTP(S), ограничив доступ IP роутера (путь — туда,
куда указывает `EXPORT_RSC`):

```nginx
location = /waf/blocked.rsc {
    alias /srv/auto-block-waf/list/blocked.rsc;   # = $BASE_DIR/list/blocked.rsc
    allow 10.123.247.1;   # IP MikroTik
    deny all;
}
```

> Если удобнее отдавать из привычного места (`/srv/waf/…`) — задай абсолютные пути
> в `.env`: `EXPORT_FILE=/srv/waf/blocked.list`, `EXPORT_RSC=/srv/waf/blocked.rsc`.

### Приём на MikroTik (RouterOS)

Планировщик на роутере раз в 5 минут скачивает и импортирует список
(`address-list` наполняется адресами с нужным timeout):

```rsc
/system scheduler add name=waf-import interval=5m on-event={
    /tool fetch url="https://webproxy.example/waf/blocked.rsc" \
        dst-path="waf-blocked.rsc" mode=https check-certificate=no;
    :delay 2s;
    /import file-name="waf-blocked.rsc";
}
```

Останется повесить правило `drop` по этому списку (если ещё нет):

```rsc
/ip firewall filter add chain=input  src-address-list=waf_blacklist action=drop
/ip firewall filter add chain=forward src-address-list=waf_blacklist action=drop
```

> `check-certificate=no` нужен только для самоподписанного сертификата; на LAN можно
> и по `http`. Таким образом один детектор (этот сервер) кормит и локальный iptables,
> и MikroTik одновременно.

## Как разобрать, за что заблокирован IP

В ipset хранится только адрес, без причины. Чтобы понять, почему IP блокируется
(или убедиться, что нет) — `test-block.sh`:

```bash
./test-block.sh 91.234.48.102
```

Он прогоняет запросы этого IP через **те же правила**, что и анализатор (конфиг —
`NGINX_LOG_DIR`, пороги, профиль — из того же `.env`), и показывает: сколько
запросов, какое правило на каком URL сработало, число жёстких/мягких попаданий и
вердикт «будет / не будет заблокирован». Ничего не меняет — только диагностика; в
выводе также видно, если IP уже в whitelist.

Пример вывода для сканера:
```
Сработавшие правила (правило | кол-во | URL):
  scanner           1  /phpmyadmin/index.php
  config            1  /.env
  cmd-inj           1  /?cmd=cat%20/etc/passwd
Жёстких попаданий (запросов): 3  (порог 3)
ВЕРДИКТ: БУДЕТ заблокирован (жёстких >= порога)
```

Снять блок вручную: `ipset del blocked_ips <IP>` (или дождаться timeout).
Если это ложное срабатывание — в whitelist: `echo <IP> >> state/whitelist.txt`.
