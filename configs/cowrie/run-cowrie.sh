#!/usr/bin/env bash
# Запуск приманки Cowrie в Docker.
# Порт 22 снаружи ведёт на порт 2222 внутри контейнера.
# Логи лежат в томе cowrie-var и переживают пересоздание контейнера.
#
# Параметры:
#   -d                         запуск в фоне
#   --restart unless-stopped   автоподъём после перезагрузки сервера
#   --memory 256m              потолок памяти (на сервере всего 1 ГБ)
#   -p 22:2222                 пробросить порт сервера 22 в контейнер 2222
#   -v cowrie-var:...          постоянное хранилище для журналов
set -euo pipefail

docker rm -f cowrie 2>/dev/null || true

docker run -d \
  --name cowrie \
  --restart unless-stopped \
  --memory 256m \
  -p 22:2222 \
  -v cowrie-var:/cowrie/cowrie-git/var \
  cowrie/cowrie:latest

docker ps --filter name=cowrie
