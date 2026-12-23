#!/usr/bin/env bash
# Проверка перед коммитом: в репозитории не должно быть личных данных.
# Ищет IPv4-адреса (кроме служебных 0.0.0.0 и 127.0.0.1), заголовки приватных
# ключей, похожие на ключи API строки и пароли в явном виде.
# Запуск из корня репозитория: bash scripts/check-privacy.sh
set -u

fail=0
files=$(git ls-files --cached --others --exclude-standard | grep -v '^scripts/check-privacy.sh$')

check() {
  local title="$1" pattern="$2" allowed="${3:-}"
  local hits="" f found
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    # Разрешённые значения вырезаются из текста, а не вся строка целиком:
    # иначе настоящий адрес рядом с 127.0.0.1 прошёл бы незамеченным.
    if [ -n "$allowed" ]; then
      found=$(sed -E "s#$allowed##g" "$f" | grep -nIP -e "$pattern")
    else
      found=$(grep -nIP -e "$pattern" "$f")
    fi
    [ -n "$found" ] && hits+="$f: $found"$'\n'
  done <<< "$files"
  if [ -n "$hits" ]; then
    echo "НАЙДЕНО: $title"
    echo "$hits"
    echo
    fail=1
  fi
}

# 192.0.2.x, 198.51.100.x и 203.0.113.x зарезервированы для примеров (RFC 5737).
check "IPv4-адреса" '\b(?:\d{1,3}\.){3}\d{1,3}\b' '\b(0\.0\.0\.0|127\.0\.0\.1|(192\.0\.2|198\.51\.100|203\.0\.113)\.[0-9]{1,3})\b'
check "приватные ключи" '-----BEGIN [A-Z ]*PRIVATE KEY-----'
check "строки, похожие на ключ API" '(sk-ant-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})'
check "пароли в явном виде" '(?i)(password|passwd|пароль)\s*[:=]\s*\S+' 'NOPASSWD:ALL'

if [ "$fail" -eq 0 ]; then
  echo "Проверка пройдена: личных данных не найдено."
else
  echo "Проверка НЕ пройдена. Коммитить нельзя."
  exit 1
fi
