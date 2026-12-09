#!/bin/sh
# Two test sites on each server (app and api), made through each agent's API
# from inside the stack (the agents publish no port)
set -eu
cd "$(dirname "$0")"
for s in "caddy-agent test-agent-maison-0123456789abcdef0123 maison" "caddy-agent2 test-agent-vps-0123456789abcdef012345678 vps"; do
  set -- $s
  for site in app api; do
    body="{\"name\":\"$site\",\"enabled\":true,\"raw\":\"http://$site.$3.localhost {\\n\\timport base\\n\\treverse_proxy targets:8080\\n}\\n\"}"
    docker compose exec -T "$1" wget -q -O - --header "Authorization: Bearer $2" --header 'content-type: application/json' \
      --header 'x-requested-by: caddy-sites-ui' --post-data "$body" http://127.0.0.1:8080/api/sites || true
    echo " $3/$site"
  done
done
