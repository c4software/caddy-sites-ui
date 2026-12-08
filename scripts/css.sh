#!/bin/sh
# Builds static/css/tailwind.css, as the image does (Tailwind's standalone
# binary, checked against its checksum), in a container: nothing installed here.
set -e
cd "$(dirname "$0")/.."
docker build -q --target css -t caddy-sites-ui-css . >/dev/null
docker run --rm caddy-sites-ui-css cat /src/static/css/tailwind.css > static/css/tailwind.css.tmp
mv static/css/tailwind.css.tmp static/css/tailwind.css
echo "static/css/tailwind.css: $(wc -c < static/css/tailwind.css) bytes"
