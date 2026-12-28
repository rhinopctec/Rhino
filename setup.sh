#!/bin/sh
# First-time setup. Usage: ./setup.sh <name-or-IP-of-this-server> [port]
set -eu
cd "$(dirname "$0")"
docker compose version >/dev/null 2>&1 || { echo "Docker with Compose is needed first."; exit 1; }
if [ -e .env ]; then echo ".env already exists, so nothing was changed. Start Rhino with: ./rhino.sh up"; exit 0; fi
host="${1:-}"; port="${2:-8447}"
[ -n "$host" ] || { echo "Usage: ./setup.sh <name-or-IP-of-this-server> [port]"; exit 1; }
case "$host" in *[!A-Za-z0-9.-]*) echo "That does not look like a name or an IP address."; exit 1;; esac
case "$port" in ''|*[!0-9]*) echo "The port must be a number."; exit 1;; esac
rand() { od -An -tx1 -N"$1" /dev/urandom | tr -d " \n"; }
umask 077
sed -e "s|^SITE_HOST=.*|SITE_HOST=$host|" -e "s|^APP_PORT=.*|APP_PORT=$port|" \
    -e "s|^RHINO_PASSWORD=.*|RHINO_PASSWORD=$(rand 10)|" -e "s|^RHINO_ASK_PASSWORD=.*|RHINO_ASK_PASSWORD=$(rand 8)|" -e "s|^RHINO_SECRET=.*|RHINO_SECRET=$(rand 32)|" .env.example > .env
echo "Created .env. Next, run these two:"
echo "  ./rhino.sh model    downloads the model (several GB)"
echo "  ./rhino.sh up       starts Rhino"
echo "Then open https://$host:$port"
echo "Your password is in .env, on the RHINO_PASSWORD line."
