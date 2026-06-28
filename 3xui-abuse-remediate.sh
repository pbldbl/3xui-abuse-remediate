#!/usr/bin/env bash
#
# 3x-ui abuse remediation  (инцидент socks5_systemz / C&C dnsrec.info)
# ---------------------------------------------------------------------------
# Идемпотентно. Запускать от root НА ПОРАЖЁННОМ СЕРВЕРЕ.
#
# Делает то же, что было сделано вручную на первом сервере:
#   1. Блок C&C на firewall (nftables) + persistence через oneshot-сервис
#   2. Включение access/error логов Xray + дубль блока C&C в routing
#      (через xrayTemplateConfig в БД, с бэкапом и АВТООТКАТОМ при сбое)
#   3. logrotate для логов Xray
#   4. Отключение входа по паролю в SSH (только если есть ключи — иначе пропуск)
#   5. Проверка сервера на признаки заражения (информативно)
#   6. Отчёт-артефакт в /root/abuse-remediation-report.txt
#
# Использование:
#   bash 3xui-abuse-remediate.sh                       # дефолтные IoC
#   bash 3xui-abuse-remediate.sh dnsrec.info 1.2.3.4   # + свои домены/IP из письма
# ---------------------------------------------------------------------------
set -uo pipefail

# ---------- настройки / IoC ----------
CC_DOMAINS_DEFAULT=( dnsrec.info )
CC_IPS_DEFAULT=( 34.16.47.102 34.29.85.190 )

XUI_DB="/etc/x-ui/x-ui.db"
XUI_CFG="/usr/local/x-ui/bin/config.json"
XRAY_BIN="/usr/local/x-ui/bin/xray-linux-amd64"
ACCESS_LOG="/usr/local/x-ui/access.log"
ERROR_LOG="/usr/local/x-ui/error.log"
TS="$(date +%F)"
NFT_FILE="/etc/nftables-incident.conf"
NFT_UNIT="/etc/systemd/system/nft-incident.service"

# ---------- разбор аргументов: домены vs IP ----------
CC_DOMAINS=( "${CC_DOMAINS_DEFAULT[@]}" )
CC_IPS=( "${CC_IPS_DEFAULT[@]}" )
for a in "$@"; do
  if [[ "$a" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then CC_IPS+=( "$a" ); else CC_DOMAINS+=( "$a" ); fi
done

# ---------- утилиты вывода ----------
PASS=(); FAILS=(); SKIPS=()
ok()   { echo "  [OK]   $*"; PASS+=("$*"); }
fail() { echo "  [FAIL] $*"; FAILS+=("$*"); }
skip() { echo "  [SKIP] $*"; SKIPS+=("$*"); }
hdr()  { echo; echo "============================================================"; echo "== $*"; echo "============================================================"; }

[[ $EUID -eq 0 ]] || { echo "Запускать от root."; exit 1; }
HAVE_PY=0; command -v python3 >/dev/null 2>&1 && HAVE_PY=1

# ---------- резолв доменов в текущие IP ----------
hdr "IoC для блокировки"
for d in "${CC_DOMAINS[@]}"; do
  for ip in $(getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}' | sort -u); do
    [[ " ${CC_IPS[*]} " == *" $ip "* ]] || CC_IPS+=( "$ip" )
  done
done
# уникализируем
mapfile -t CC_IPS < <(printf '%s\n' "${CC_IPS[@]}" | sort -u)
echo "Домены: ${CC_DOMAINS[*]}"
echo "IP:     ${CC_IPS[*]}"

# ===========================================================================
hdr "1. Firewall: блок C&C (nftables) + persistence"
# ===========================================================================
{
  echo "#!/usr/sbin/nft -f"
  echo "add table inet incident"
  echo "delete table inet incident"
  echo "table inet incident {"
  echo "    chain output {"
  echo "        type filter hook output priority filter; policy accept;"
  for ip in "${CC_IPS[@]}"; do echo "        ip daddr $ip drop"; done
  echo "    }"
  echo "}"
} > "$NFT_FILE"
chmod 0644 "$NFT_FILE"

if nft -f "$NFT_FILE"; then ok "правила nft применены ($NFT_FILE)"; else fail "nft -f не отработал"; fi

# persistence: отдельный oneshot-сервис (не конфликтует с тем, что уже управляет nft)
cat > "$NFT_UNIT" <<EOF
[Unit]
Description=Load incident C&C nftables blocks
After=network-pre.target nftables.service
Wants=nftables.service

[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f $NFT_FILE
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
if systemctl enable nft-incident.service >/dev/null 2>&1; then ok "persistence: nft-incident.service enabled (переживёт reboot)"; else fail "не удалось enable nft-incident.service"; fi
# верификация
if nft list table inet incident >/dev/null 2>&1; then ok "таблица inet incident активна"; else fail "таблица incident не найдена"; fi

# ===========================================================================
hdr "2. Xray: access/error логи + дубль блока C&C в routing"
# ===========================================================================
if [[ $HAVE_PY -eq 0 ]]; then
  skip "нет python3 — пропускаю правку конфига Xray (firewall-блок уже стоит)"
elif [[ ! -f "$XUI_DB" || ! -f "$XUI_CFG" ]]; then
  skip "не найден x-ui ($XUI_DB / $XUI_CFG) — это не сервер 3x-ui? пропускаю"
else
  BAK="/root/x-ui.db.bak-$TS"
  cp -a "$XUI_DB" "$BAK" && ok "бэкап БД: $BAK"

  # клиентов ДО
  CNT_BEFORE=$(python3 - "$XUI_CFG" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
print(sum(len((i.get("settings") or {}).get("clients") or []) for i in c.get("inbounds",[])))
PY
)
  echo "  клиентов в текущем конфиге: $CNT_BEFORE"

  # строим xrayTemplateConfig из текущего config.json (inbounds[] подставит панель)
  python3 - "$XUI_CFG" "$XUI_DB" "$ACCESS_LOG" "$ERROR_LOG" "${CC_DOMAINS[@]}" "--ips" "${CC_IPS[@]}" <<'PY'
import json,sys,sqlite3,copy
cfg_path,db_path,acc,err=sys.argv[1:5]
rest=sys.argv[5:]
i=rest.index("--ips"); domains=rest[:i]; ips=rest[i+1:]
cfg=json.load(open(cfg_path))
tpl=copy.deepcopy(cfg)
tpl["inbounds"]=[]                       # панель сама заполнит из БД
tpl["log"]={"access":acc,"error":err,"loglevel":"warning","dnsLog":False,"maskAddress":""}
tpl.setdefault("routing",{}).setdefault("rules",[])
rules=tpl["routing"]["rules"]
# дедуп: добавляем блок-правила только если их ещё нет
have_dom={d for r in rules if r.get("outboundTag")=="blocked" for d in (r.get("domain") or [])}
have_ip ={x for r in rules if r.get("outboundTag")=="blocked" for x in (r.get("ip") or [])}
nd=[d for d in domains if d not in have_dom]
if nd: rules.append({"type":"field","outboundTag":"blocked","domain":nd})
ni=[f"{x}/32" for x in ips if f"{x}/32" not in have_ip and x not in have_ip]
if ni: rules.append({"type":"field","outboundTag":"blocked","ip":ni})
val=json.dumps(tpl,ensure_ascii=False)
db=sqlite3.connect(db_path)
db.execute("delete from settings where key='xrayTemplateConfig'")
db.execute("insert into settings(key,value) values('xrayTemplateConfig',?)",(val,))
db.commit()
print("  template записан, routing.rules:",len(rules))
PY

  echo "  перезапуск x-ui..."
  systemctl restart x-ui
  # ждём пересборки конфига (панель чистит просроченных юзеров — может занять время)
  for _ in $(seq 1 20); do
    sleep 2
    [[ "$(systemctl is-active x-ui)" == "active" ]] && grep -q "$ACCESS_LOG" "$XUI_CFG" 2>/dev/null && break
  done

  # верификация
  CNT_AFTER=$(python3 - "$XUI_CFG" <<'PY'
import json,sys
try:
  c=json.load(open(sys.argv[1]))
  print(sum(len((i.get("settings") or {}).get("clients") or []) for i in c.get("inbounds",[])))
except Exception: print(0)
PY
)
  LOG_OK=0; grep -q "\"access\": \"$ACCESS_LOG\"" "$XUI_CFG" 2>/dev/null && LOG_OK=1
  TEST_OK=0; "$XRAY_BIN" -test -c "$XUI_CFG" >/dev/null 2>&1 && TEST_OK=1
  ACTIVE_OK=0; [[ "$(systemctl is-active x-ui)" == "active" ]] && ACTIVE_OK=1

  echo "  клиентов после: $CNT_AFTER | log: $LOG_OK | xray-test: $TEST_OK | active: $ACTIVE_OK"

  if [[ "$ACTIVE_OK" -eq 1 && "$TEST_OK" -eq 1 && "$LOG_OK" -eq 1 && "$CNT_AFTER" -gt 0 ]]; then
    ok "логи включены, C&C в routing, клиентов сохранено: $CNT_AFTER"
  else
    fail "верификация не прошла — ОТКАТ из бэкапа"
    cp -a "$BAK" "$XUI_DB"
    systemctl restart x-ui
    sleep 5
    [[ "$(systemctl is-active x-ui)" == "active" ]] && echo "  откат выполнен, x-ui снова active"
  fi
fi

# ===========================================================================
hdr "3. logrotate для логов Xray"
# ===========================================================================
cat > /etc/logrotate.d/x-ui-xray <<EOF
$ACCESS_LOG $ERROR_LOG {
    daily
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
    maxsize 500M
}
EOF
if logrotate -d /etc/logrotate.d/x-ui-xray >/dev/null 2>&1; then ok "logrotate настроен и валиден"; else fail "logrotate конфиг невалиден"; fi

# ===========================================================================
hdr "4. SSH: отключение входа по паролю (только при наличии ключей)"
# ===========================================================================
KEYS=0
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [[ -s "$f" ]] && KEYS=$((KEYS+1))
done
if [[ "$KEYS" -eq 0 ]]; then
  skip "не найдено ни одного authorized_keys — НЕ отключаю пароль (риск лок-аута)"
else
  # нейтрализуем чужие drop-in, которые включают пароль (напр. 50-cloud-init.conf)
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [[ -f "$f" && "$f" != *00-disable-password-auth.conf ]] || continue
    sed -ri 's/^[[:space:]]*(PasswordAuthentication[[:space:]]+)yes/#\1yes  # off by abuse-remediation/I' "$f"
  done
  # имя 00- => читается первым => sshd берёт первое совпадение => наша настройка побеждает
  rm -f /etc/ssh/sshd_config.d/99-disable-password-auth.conf 2>/dev/null
  cat > /etc/ssh/sshd_config.d/00-disable-password-auth.conf <<'EOF'
# Отключение входа по паролю после abuse-инцидента. Вход только по ключу.
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
  if sshd -t 2>/dev/null; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
    PA="$(sshd -T 2>/dev/null | awk '/^passwordauthentication/{print $2}')"
    if [[ "$PA" == "no" ]]; then
      ok "вход по паролю отключён (найдено ключей: $KEYS), вход по ключу сохранён"
    else
      fail "настройка не применилась (passwordauthentication=$PA)"
    fi
  else
    fail "sshd -t невалиден — удаляю drop-in, ничего не меняю"
    rm -f /etc/ssh/sshd_config.d/00-disable-password-auth.conf
  fi
fi

# ===========================================================================
hdr "5. Проверка сервера на заражение (информативно)"
# ===========================================================================
echo "-- ld.so.preload (руткит-вектор):"; [[ -e /etc/ld.so.preload ]] && cat /etc/ld.so.preload || echo "   отсутствует (хорошо)"
echo "-- слушающие сокеты:"; ss -tulnp 2>/dev/null | awk 'NR==1||/LISTEN|UNCONN/' | head -20
echo "-- исполняемые в /tmp /dev/shm /var/tmp (свежие):"; find /tmp /dev/shm /var/tmp -type f -perm -u+x -mtime -10 2>/dev/null | head || true
echo "-- успешные SSH-входы (последние):"; grep -aE "Accepted (password|publickey)" /var/log/auth.log 2>/dev/null | tail -5 || true

# ===========================================================================
hdr "6. Отчёт-артефакт"
# ===========================================================================
{
  echo "Отчёт по устранению abuse (socks5_systemz / dnsrec.info) — $TS"
  echo
  echo "Источник: заражённое устройство клиента VPN, трафик транзитом через 3x-ui прокси."
  echo
  echo "1) Firewall (nftables, output drop), персистентно ($NFT_FILE + nft-incident.service):"
  nft list table inet incident 2>/dev/null
  echo
  echo "2) Дубль блока на уровне прокси (Xray routing -> blackhole):"
  echo "   домены: ${CC_DOMAINS[*]}"
  echo "   ip:     ${CC_IPS[*]}"
  echo
  echo "3) Логирование Xray включено: $ACCESS_LOG (email клиента + домен), ротация настроена."
} > /root/abuse-remediation-report.txt
ok "создан /root/abuse-remediation-report.txt"

# ===========================================================================
hdr "ИТОГ"
# ===========================================================================
echo "OK:   ${#PASS[@]}"
echo "SKIP: ${#SKIPS[@]}"; for s in "${SKIPS[@]:-}"; do [[ -n "$s" ]] && echo "   - $s"; done
echo "FAIL: ${#FAILS[@]}"; for f in "${FAILS[@]:-}"; do [[ -n "$f" ]] && echo "   - $f"; done
echo
echo "Поиск нарушителя при новой жалобе:"
echo "  grep -iE 'dnsrec.info|<плохой_домен>' $ACCESS_LOG   # -> email: <ID>@<inbound>"
[[ ${#FAILS[@]} -eq 0 ]] && exit 0 || exit 1
