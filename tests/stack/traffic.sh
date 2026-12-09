#!/bin/sh
# Some requests on both servers (sites made by ./sites.sh), for the views to show something
set -eu
n=${1:-50}
i=0
while [ "$i" -lt "$n" ]; do
  for h in app api; do
    curl -s -o /dev/null -H "Host: $h.maison.localhost" "http://127.0.0.1:38080/p$i" || true
    curl -s -o /dev/null -H "Host: $h.vps.localhost" "http://127.0.0.1:38081/p$i" || true
  done
  curl -s -o /dev/null -H "Host: app.maison.localhost" "http://127.0.0.1:38080/admin/.env" || true
  i=$((i + 1))
done
echo "$((n * 5)) requests sent"
