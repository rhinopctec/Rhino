#!/usr/bin/env bash
# Rhino quick installer for a Linux Docker host.
# Safe to run again: it updates Rhino and keeps cases, evidence, passwords and settings.
#
#   curl -fsSL https://raw.githubusercontent.com/rhinopctec/Rhino/main/install.sh | bash
#
# Optional settings, used on the first install:
#   RHINO_HOST   name or IP address you type in the browser (default: this server's main address)
#   RHINO_PORT   port (default: 8447)
#   RHINO_MODEL  model from ollama.com (default: qwen3.5:9b, or qwen3.5:4b with less than 12 GB of memory)
#   RHINO_DIR    install folder (default: ~/docker/rhino)
#   e.g.  curl -fsSL <url> | RHINO_HOST=rhino.example.com bash
set -euo pipefail

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
setting() { sed -n "s/^$1=//p" "$dir/.env"; }

main() {
  dir="${RHINO_DIR:-$HOME/docker/rhino}"
  [ "$(uname -s)" = Linux ] || die "Run this on your Linux Docker host."
  command -v docker >/dev/null || die "Docker is not installed. See https://docs.docker.com/engine/install/ and run this again."
  docker info >/dev/null 2>&1 || die "Can't reach Docker. Run this as root (sudo -i), and check that Docker is running."
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing. Install the docker-compose-plugin package."

  local owner
  owner=$(docker ps -a --filter label=com.docker.compose.project=rhino --format '{{.Label "com.docker.compose.project.working_dir"}}' | head -n 1)
  [ -z "$owner" ] || [ "$owner" = "$(realpath -m "$dir")" ] || die "Rhino is already installed in $owner
To update it, run this again with RHINO_DIR set to that folder."

  local host="" port="" model="" memory
  if [ ! -e "$dir/.env" ]; then
    host="${RHINO_HOST:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
    port="${RHINO_PORT:-8447}"
    [ -n "$host" ] || die "Can't find this server's address. Set RHINO_HOST."
    if command -v ss >/dev/null && [ -n "$(ss -Hltn "sport = :$port")" ]; then die "Port $port is already in use. Pick another one, e.g. RHINO_PORT=8449"; fi
    memory=$(awk '/^MemTotal/ {print int($2 / 1000000)}' /proc/meminfo)
    model="${RHINO_MODEL:-}"
    [ -n "$model" ] || { if [ "$memory" -lt 12 ]; then model=qwen3.5:4b; else model=qwen3.5:9b; fi; }
    case "$model" in *[!A-Za-z0-9._:/-]*) die "That does not look like a model name.";; esac
  fi

  say "Getting Rhino"
  # Not local: the exit trap runs after main has ended
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  if [ -n "${RHINO_SOURCE:-}" ]; then cp "$RHINO_SOURCE" "$tmp/rhino.tar.gz"  # a local copy, for testing
  else curl -fsSL https://github.com/rhinopctec/Rhino/archive/refs/heads/main.tar.gz -o "$tmp/rhino.tar.gz" || die "The download failed."; fi
  mkdir "$tmp/new"
  tar -xzf "$tmp/rhino.tar.gz" -C "$tmp/new" --strip-components=1
  [ -f "$tmp/new/docker-compose.yml" ] || die "The download is not complete."
  mkdir -p "$dir"
  rm -rf "$dir/app"
  cp -R "$tmp/new/." "$dir/"
  cd "$dir"
  chmod +x setup.sh rhino.sh

  if [ -n "$host" ]; then
    ./setup.sh "$host" "$port" >/dev/null || die "Setup failed. Check RHINO_HOST and RHINO_PORT."
    sed -i "s|^RHINO_MODEL=.*|RHINO_MODEL=$model|" .env
  fi

  # Older installs get the Ask-only password. A blank line means it was turned off on purpose
  local added=""
  if ! grep -q '^RHINO_ASK_PASSWORD=' .env; then
    added=1
    printf '\n# For people who only ask Rhino questions. It cannot open cases. Blank turns it off.\nRHINO_ASK_PASSWORD=%s\n' "$(od -An -tx1 -N8 /dev/urandom | tr -d ' \n')" >> .env
  fi

  say "Building and starting Rhino"
  ./rhino.sh up </dev/null
  if [ "$(setting COMPOSE_PROFILES)" = local ] && ! docker compose exec -T ollama ollama show "$(setting RHINO_MODEL)" </dev/null >/dev/null 2>&1; then
    say "Downloading the model $(setting RHINO_MODEL). This is several GB"
    ./rhino.sh model </dev/null || die "The model download failed. Rhino is running, so try again with: $dir/rhino.sh model"
  fi

  say "Rhino is ready"
  echo "Open:      https://$(setting SITE_HOST):$(setting APP_PORT)"
  if [ -n "$host" ]; then echo "Password:  $(setting RHINO_PASSWORD)"; else echo "Password:  not changed"; fi
  if [ -n "$host$added" ]; then echo "Ask-only:  $(setting RHINO_ASK_PASSWORD)   (for people who only ask questions, cannot open cases)"; fi
  echo "Folder:    $dir"
  echo "Your browser warns about the certificate at first. To fix that, run: $dir/rhino.sh cert"
}

main
