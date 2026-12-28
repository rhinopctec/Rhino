#!/bin/sh
# Everyday commands for Rhino
set -eu
cd "$(dirname "$0")"
[ -e .env ] || { echo "Run ./setup.sh first."; exit 1; }
case "${1:-}" in
  up)      docker compose up -d --build ;;
  down)    docker compose down ;;
  model)   docker compose --profile download run --rm model ;;
  logs)    docker compose logs --tail 100 -f rhino ;;
  cert)    docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./rhino-root.crt
           echo "Saved rhino-root.crt. Install it on your PC as a trusted root certificate." ;;
  backup)  umask 077; mkdir -p backups; f="rhino-$(date +%Y%m%d-%H%M%S).tar.gz"
           docker compose stop rhino
           trap 'docker compose start rhino' EXIT
           docker compose run --rm --no-deps -T --entrypoint tar rhino -C /data -czf - . > "backups/$f"
           echo "Saved backups/$f. It holds case evidence, so store it encrypted. Keep .env with it, but separately." ;;
  *)       echo "Usage: ./rhino.sh up | down | model | logs | cert | backup"; exit 1 ;;
esac
