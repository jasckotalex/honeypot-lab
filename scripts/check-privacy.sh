#!/usr/bin/env bash
# Проверка перед коммитом: в репозитории не должно быть личных данных.
# Ищет IPv4-адреса (кроме служебных 0.0.0.0 и 127.0.0.1), заголовки приватных
# ключей, похожие на ключи API строки и пароли в явном виде.
# Запуск из корня репозитория: bash scripts/check-privacy.sh
set -u

fail=0
files=$(git ls-files --cached --others --exclude-standard | grep -v '^scripts/check-privacy.sh$')

check() {
  local title="$1" pattern="$2" extra="${3:-}"
  local hits
  hits=$(echo "$files" | xargs -r grep -nIP "$pattern" 2>/dev/null | { if [ -n "$extra" ]; then grep -vP "$extra"; else cat; fi; })
  if [ -n "$hits" ]; then
    echo "НАЙДЕНО: $title"
    echo "$hits"
    echo
    fail=1
  fi
}

check "IPv4-адреса" '\b(?:\d{1,3}\.){3}\d{1,3}\b' '\b0\.0\.0\.0\b|\b127\.0\.0\.1\b'
check "приватные ключи" '-----BEGIN [A-Z ]*PRIVATE KEY-----'
check "строки, похожие на ключ API" '(sk-ant-|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})'
check "пароли в явном виде" '(?i)(password|passwd|пароль)\s*[:=]\s*\S+'

if [ "$fail" -eq 0 ]; then
  echo "Проверка пройдена: личных данных не найдено."
else
  echo "Проверка НЕ пройдена. Коммитить нельзя."
  exit 1
fi
