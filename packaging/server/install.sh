#!/bin/bash
# Passwordkept Server - password manager
# Original project by Thomas Stocco
# SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
#
# Installs Passwordkept Server with one command, on Debian or Ubuntu with Docker:
#   curl -fsSL https://raw.githubusercontent.com/stoccothomas/passwordkept/main/packaging/server/install.sh | sudo bash
# It asks the name, the port and how to get the HTTPS certificate, then does the rest. Run it again to update the
# files: settings, secrets and data are kept. Without questions (automation):
#   install.sh --yes --name pk.example.com --port 8443 --cert-mode letsencrypt --dns-provider cloudflare \
#              --email admin@example.com --accept-tos        (credentials of the provider in the environment)
#   install.sh --yes --name pk.example.com --cert-mode own --cert-file /path/full.crt --key-file /path/key.pem
#   install.sh --yes --name pk.example.com --cert-mode selfsigned          (tests only)
# Moving an installation made by hand with docker-compose.yml from the sources (same data, same secrets), and
# adopting a lego folder already used for its certificate (no new certificate is asked for):
#   install.sh --migrate-from /opt/passwordkept --acme-dir /opt/passwordkept-acme --acme-env /root/acme-cpanel.env \
#              --dns-provider cpanel --name pk.example.com --port 8443
set -euo pipefail

PK_DIR="${PK_DIR:-/opt/passwordkept-server}"
PK_ETC="${PK_ETC:-/etc/passwordkept}"
PK_SOURCE="${PK_SOURCE:-https://raw.githubusercontent.com/stoccothomas/passwordkept/main/packaging/server}"
LEGO_IMAGE="${LEGO_IMAGE:-goacme/lego:v5.9.0}"
CONF="$PK_ETC/server.conf"

case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in it*) IT=1 ;; *) IT=0 ;; esac
say() { if [ "$IT" = 1 ]; then echo "$1"; else echo "$2"; fi; }
title() { echo; say "== $1" "== $2"; }
die() { echo >&2; say "Errore: $1" "Error: $2" >&2; exit 1; }

# ---- options
YES=0; NAME=""; PORT=""; CERT_MODE=""; ACME_PROVIDER=""; ACME_EMAIL=""; ACME_WAIT=""; ACME_SERVER="${ACME_SERVER:-}"
TOS=no; CERT_FILE=""; KEY_FILE=""; BW_APPS=""; PK_IMAGE="${PK_IMAGE:-}"; PK_VERSION="${PK_VERSION:-}"
ACME_DIR=""; ACME_ENV=""; MIGRATE=""; ADOPTED=0; PLACEHOLDER=0
while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) YES=1 ;;
    --name) NAME="$2"; shift ;;
    --port) PORT="$2"; shift ;;
    --cert-mode) CERT_MODE="$2"; shift ;;
    --dns-provider) ACME_PROVIDER="$2"; shift ;;
    --email) ACME_EMAIL="$2"; shift ;;
    --dns-wait) ACME_WAIT="$2"; shift ;;
    --acme-server) ACME_SERVER="$2"; shift ;;
    --accept-tos) TOS=yes ;;
    --cert-file) CERT_FILE="$2"; shift ;;
    --key-file) KEY_FILE="$2"; shift ;;
    --bitwarden-apps) BW_APPS="$2"; shift ;;
    --acme-dir) ACME_DIR="$2"; shift ;;
    --acme-env) ACME_ENV="$2"; shift ;;
    --migrate-from) MIGRATE="$2"; shift ;;
    --image) PK_IMAGE="$2"; shift ;;
    --version) PK_VERSION="$2"; shift ;;
    -h|--help) sed -n '6,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "opzione sconosciuta: $1" "unknown option: $1" ;;
  esac
  shift
done

# ---- questions go to the terminal, also when the script itself comes from a pipe (curl | bash)
TTY=0; if [ "$YES" = 0 ] && { : < /dev/tty; } 2>/dev/null; then TTY=1; fi
ask() { # ask VAR "question it" "question en" default [secret]
  local var="$1" q def="$4" secret="${5:-}" a=""
  if [ "$IT" = 1 ]; then q="$2"; else q="$3"; fi
  if [ "$TTY" = 0 ]; then printf -v "$var" '%s' "$def"; return; fi
  if [ -n "$def" ] && [ -z "$secret" ]; then q="$q [$def]"; elif [ -n "$def" ]; then q="$q [$(say 'invariato' 'unchanged')]"; fi
  if [ -n "$secret" ]; then read -r -s -p "$q: " a < /dev/tty; echo > /dev/tty; else read -r -p "$q: " a < /dev/tty; fi
  printf -v "$var" '%s' "${a:-$def}"
}
yesno() { # yesno "question it" "question en" default(y/n): true on yes
  local a="" d="$3"
  if [ "$TTY" = 0 ]; then [ "$d" = y ]; return; fi
  if [ "$IT" = 1 ]; then read -r -p "$1 [$( [ "$d" = y ] && echo S/n || echo s/N)] " a < /dev/tty
  else read -r -p "$2 [$( [ "$d" = y ] && echo Y/n || echo y/N)] " a < /dev/tty; fi
  a="${a:-$d}"; case "$a" in [sSyY]*) return 0 ;; *) return 1 ;; esac
}

[ "$(id -u)" = 0 ] || die "lancialo da root: ... | sudo bash" "run it as root: ... | sudo bash"
[ "$(uname -s)" = Linux ] || die "serve Linux (Debian o Ubuntu)." "Linux is needed (Debian or Ubuntu)."

say "Passwordkept Server: installazione" "Passwordkept Server: installation"

# ---- earlier installation: its answers are the defaults, its secrets are kept
OLD=0
if [ -r "$CONF" ]; then
  OLD=1
  # shellcheck source=/dev/null
  . "$CONF"
  say "Trovata un'installazione in $PK_DIR: tengo impostazioni, segreti e dati." "Found an installation in $PK_DIR: settings, secrets and data are kept."
  NAME="${NAME:-$PK_NAME}"
  CERT_MODE_OLD="$CERT_MODE"
fi

# ---- Docker
title "Docker" "Docker"
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  say "Docker o il suo plugin compose non ci sono." "Docker or its compose plugin is missing."
  [ -r /etc/os-release ] || die "sistema sconosciuto: installa Docker (https://docs.docker.com/engine/install/)." "unknown system: install Docker (https://docs.docker.com/engine/install/)."
  # shellcheck source=/dev/null
  . /etc/os-release
  case "${ID:-}" in
    debian) pkgs="docker.io docker-compose" ;;
    ubuntu) pkgs="docker.io docker-compose-v2" ;;
    *) die "installa Docker con il plugin compose (https://docs.docker.com/engine/install/), poi rilancia." "install Docker with the compose plugin (https://docs.docker.com/engine/install/), then run again." ;;
  esac
  yesno "Li installo dai pacchetti di ${NAME:-$ID} ($pkgs)?" "Install them from the $ID packages ($pkgs)?" n \
    || die "installa Docker, poi rilancia." "install Docker, then run again."
  apt-get update -q
  # shellcheck disable=SC2086
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q $pkgs openssl
  systemctl enable --now docker 2>/dev/null || true
  docker compose version >/dev/null 2>&1 || die "manca ancora docker compose: vedi https://docs.docker.com/engine/install/" "docker compose still missing: see https://docs.docker.com/engine/install/"
fi
command -v openssl >/dev/null || { apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q openssl; }
say "$(docker --version), $(docker compose version | head -1)" "$(docker --version), $(docker compose version | head -1)"

# ---- an installation made by hand from the sources: its secrets and its data volumes are taken over
if [ -n "$MIGRATE" ]; then
  title "Migrazione" "Migration"
  [ -r "$MIGRATE/.env" ] || die "non trovo $MIGRATE/.env" "cannot find $MIGRATE/.env"
  old_env() { sed -n "s/^$1=//p" "$MIGRATE/.env" | tail -1; }
  MIG_TOKEN=$(old_env PK_ADMIN_TOKEN); MIG_DBPASS=$(old_env POSTGRES_PASSWORD)
  [ -n "$MIG_TOKEN" ] && [ -n "$MIG_DBPASS" ] || die "$MIGRATE/.env senza PK_ADMIN_TOKEN o POSTGRES_PASSWORD." "$MIGRATE/.env without PK_ADMIN_TOKEN or POSTGRES_PASSWORD."
  MIG_PROJECT=$(basename "$MIGRATE" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')
  for v in pk-data pk-db; do
    docker volume inspect "${MIG_PROJECT}_$v" >/dev/null 2>&1 || die "manca il volume ${MIG_PROJECT}_$v" "volume ${MIG_PROJECT}_$v is missing"
  done
  [ -n "$BW_APPS" ] || BW_APPS=$(old_env PK_BITWARDEN_APPS)
  if [ -z "$NAME" ]; then NAME=$(old_env PK_PUBLIC_URL | sed -E 's#^https?://##; s#[:/].*##'); fi
  say "Prendo da $MIGRATE: codice della console, password del database, volumi ${MIG_PROJECT}_pk-data e ${MIG_PROJECT}_pk-db." \
      "Taken from $MIGRATE: console token, database password, volumes ${MIG_PROJECT}_pk-data and ${MIG_PROJECT}_pk-db."
fi

# ---- name and port
title "Indirizzo" "Address"
while :; do
  ask NAME "Nome con cui i colleghi raggiungono il server (es. pk.azienda.it)" "Name the colleagues reach the server by (e.g. pk.example.com)" "${NAME:-}"
  NAME=$(echo "$NAME" | tr '[:upper:]' '[:lower:]')
  [[ "$NAME" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$ ]] && break
  [ "$TTY" = 1 ] || die "nome non valido: '$NAME' (--name pk.azienda.it)" "not a valid name: '$NAME' (--name pk.example.com)"
  say "Non è un nome valido." "Not a valid name."
done
OLD_PORT=""; [ -r "$PK_DIR/.env" ] && OLD_PORT=$(sed -n 's/^PK_HTTPS_PORT=//p' "$PK_DIR/.env")
DEF_PORT="${OLD_PORT:-443}"
if [ -z "$OLD_PORT" ] && command -v ss >/dev/null && [ -n "$(ss -Hltn 'sport = :443' 2>/dev/null)" ]; then
  say "La porta 443 è già usata da un altro programma: propongo la 8443." "Port 443 is already used by another program: 8443 is proposed."
  DEF_PORT=8443
fi
while :; do
  [ -n "$PORT" ] && [ "$TTY" = 0 ] || ask PORT "Porta HTTPS" "HTTPS port" "${PORT:-$DEF_PORT}"
  [[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] && break
  [ "$TTY" = 1 ] || die "porta non valida: $PORT" "not a valid port: $PORT"
  PORT=""
done
URL="https://$NAME"; [ "$PORT" = 443 ] || URL="$URL:$PORT"

# ---- certificate
title "Certificato HTTPS" "HTTPS certificate"
[ -z "$CERT_MODE" ] && [ -n "$ACME_DIR" ] && CERT_MODE=letsencrypt
if [ -z "$CERT_MODE" ]; then
  if [ "$TTY" = 1 ]; then
    say "1) Let's Encrypt, gratuito e automatico: verifica con il DNS del dominio (serve l'accesso al provider DNS)
2) Un certificato che hai già (file .crt con la catena e file della chiave)
3) Fatto qui, non riconosciuto dai dispositivi: solo per prove" \
        "1) Let's Encrypt, free and automatic: checked through the DNS of the domain (access to the DNS provider needed)
2) A certificate you already have (.crt file with the chain and key file)
3) Made here, not trusted by the devices: tests only"
    d=1; case "${CERT_MODE_OLD:-}" in own) d=2 ;; selfsigned) d=3 ;; esac
    c=""; ask c "Scelta" "Choice" "$d"
    case "$c" in 1) CERT_MODE=letsencrypt ;; 2) CERT_MODE=own ;; 3) CERT_MODE=selfsigned ;; *) die "scelta non valida." "not a valid choice." ;; esac
  else
    CERT_MODE="${CERT_MODE_OLD:-}"; [ -n "$CERT_MODE" ] || die "manca --cert-mode (letsencrypt, own, selfsigned)." "--cert-mode missing (letsencrypt, own, selfsigned)."
  fi
fi

mkdir -p "$PK_ETC"; chmod 700 "$PK_ETC"
case "$CERT_MODE" in
  letsencrypt)
    if [ -n "$ACME_DIR" ]; then
      [ -s "$ACME_DIR/certificates/$NAME.crt" ] && [ -s "$ACME_DIR/certificates/$NAME.key" ] \
        || die "in $ACME_DIR/certificates non c'è il certificato di $NAME." "no certificate of $NAME in $ACME_DIR/certificates."
      mkdir -p "$PK_ETC/acme"; chmod 700 "$PK_ETC/acme"
      cp -a "$ACME_DIR/." "$PK_ETC/acme/"
      if [ -n "$ACME_ENV" ]; then
        [ -r "$ACME_ENV" ] || die "non riesco a leggere $ACME_ENV" "cannot read $ACME_ENV"
        install -m 600 "$ACME_ENV" "$PK_ETC/acme.env"
      fi
      # The account was registered with lego: its folder is named after the e-mail, and the terms were accepted then.
      acct=$(find "$PK_ETC/acme/accounts" -mindepth 2 -maxdepth 2 -type d 2>/dev/null | head -1)
      [ -n "$ACME_EMAIL" ] || ACME_EMAIL=$(basename "${acct:-}")
      [ -n "$acct" ] && TOS=yes
      ADOPTED=1
      say "Uso l'account e il certificato di $ACME_DIR: nessun certificato nuovo viene chiesto ora." \
          "Using the account and the certificate of $ACME_DIR: no new certificate is asked for now."
    fi
    say "Let's Encrypt verifica che il dominio è tuo con un record TXT temporaneo: il programma lego lo crea e lo cancella
attraverso il tuo provider DNS. Codici dei provider: https://go-acme.github.io/lego/dns/" \
        "Let's Encrypt checks that the domain is yours with a temporary TXT record: the lego program creates and deletes it
through your DNS provider. Provider codes: https://go-acme.github.io/lego/dns/"
    while :; do
      [ -n "$ACME_PROVIDER" ] && [ "$TTY" = 0 ] || ask ACME_PROVIDER "Codice del provider DNS (es. cloudflare, cpanel, aruba, ovh)" "DNS provider code (e.g. cloudflare, cpanel, ovh)" "${ACME_PROVIDER:-}"
      HELP=$(docker run --rm "$LEGO_IMAGE" dnshelp --code "$ACME_PROVIDER" 2>/dev/null) && break
      [ "$TTY" = 1 ] || die "provider DNS sconosciuto: $ACME_PROVIDER" "unknown DNS provider: $ACME_PROVIDER"
      say "Codice sconosciuto per lego." "Code unknown to lego."; ACME_PROVIDER=""
    done
    # The credentials the provider needs, as lego lists them
    mapfile -t VARS < <(echo "$HELP" | awk '/^Credentials:/{f=1;next} f&&/^[[:space:]]*$/{exit} f' | sed -n 's/.*"\([A-Z0-9_]*\)".*/\1/p')
    touch "$PK_ETC/acme.env"; chmod 600 "$PK_ETC/acme.env"
    NEWENV=$(mktemp); chmod 600 "$NEWENV"
    for v in "${VARS[@]}"; do
      old=$(sed -n "s/^$v=//p" "$PK_ETC/acme.env" | tail -1)
      val="${!v:-$old}"
      desc=$(echo "$HELP" | sed -n "s/.*\"$v\":[[:space:]]*//p" | head -1)
      secret=""; case "$v" in *TOKEN*|*KEY*|*SECRET*|*PASSWORD*|*PASS) secret=1 ;; esac
      if [ "$ADOPTED" = 0 ] || [ -z "$val" ]; then ask val "$v ($desc)" "$v ($desc)" "$val" "$secret"; fi
      [ -n "$val" ] || die "$v è obbligatorio." "$v is required."
      echo "$v=$val" >> "$NEWENV"
    done
    mv -f "$NEWENV" "$PK_ETC/acme.env"
    [ -n "$ACME_EMAIL" ] && [ "$TTY" = 0 ] || ask ACME_EMAIL "E-mail per l'account Let's Encrypt" "E-mail for the Let's Encrypt account" "${ACME_EMAIL:-}"
    [ -n "$ACME_EMAIL" ] || die "serve un'e-mail (--email)." "an e-mail is needed (--email)."
    if [ -z "$ACME_WAIT" ] && [ "$TTY" = 0 ]; then ACME_WAIT=0; [ "$ACME_PROVIDER" = cpanel ] && ACME_WAIT=65m; fi
    if [ -z "$ACME_WAIT" ]; then
      dw=0; [ "$ACME_PROVIDER" = cpanel ] && dw=65m
      say "Alcuni provider pubblicano le modifiche del DNS con ritardo (es. cPanel di molti hosting: fino a un'ora).
In quel caso lego aspetta un tempo fisso invece di controllare: 0 = controlla, oppure es. 65m." \
          "Some providers publish DNS changes late (e.g. the cPanel of many hosts: up to an hour).
Then lego waits a fixed time instead of checking: 0 = check, or e.g. 65m."
      ask ACME_WAIT "Attesa" "Wait" "$dw"
    fi
    if [ "$TOS" != yes ] && [ "${ACME_TOS_ACCEPTED:-no}" != yes ]; then
      say "Condizioni d'uso di Let's Encrypt: https://letsencrypt.org/repository/" "Let's Encrypt terms of use: https://letsencrypt.org/repository/"
      yesno "Accetti le condizioni d'uso di Let's Encrypt?" "Do you accept the Let's Encrypt terms of use?" n \
        || die "senza accettarle non si può avere il certificato di Let's Encrypt." "without accepting them there is no Let's Encrypt certificate."
      TOS=yes
    fi
    [ "$TOS" = yes ] || TOS="${ACME_TOS_ACCEPTED:-no}"
    ;;
  own)
    [ -n "$CERT_FILE" ] && [ "$TTY" = 0 ] || ask CERT_FILE "File del certificato (PEM, con la catena)" "Certificate file (PEM, with the chain)" "${CERT_FILE:-}"
    [ -n "$KEY_FILE" ] && [ "$TTY" = 0 ] || ask KEY_FILE "File della chiave privata (PEM)" "Private key file (PEM)" "${KEY_FILE:-}"
    [ -r "$CERT_FILE" ] && [ -r "$KEY_FILE" ] || die "non riesco a leggere $CERT_FILE o $KEY_FILE." "cannot read $CERT_FILE or $KEY_FILE."
    openssl x509 -noout -in "$CERT_FILE" 2>/dev/null || die "$CERT_FILE non è un certificato PEM." "$CERT_FILE is not a PEM certificate."
    CERT_FILE=$(readlink -f "$CERT_FILE"); KEY_FILE=$(readlink -f "$KEY_FILE")
    say "Se il certificato viene rinnovato da un altro programma, 'pk-server renew' (ogni notte) copia quello nuovo." \
        "If the certificate is renewed by another program, 'pk-server renew' (nightly) copies the new one."
    ;;
  selfsigned)
    say "Attenzione: i dispositivi mostreranno un avviso e le app Bitwarden lo rifiutano. Solo per prove." \
        "Note: devices will show a warning and the Bitwarden apps refuse it. Tests only." ;;
  *) die "--cert-mode: letsencrypt, own o selfsigned." "--cert-mode: letsencrypt, own or selfsigned." ;;
esac

# ---- Bitwarden apps
if [ -z "$BW_APPS" ]; then
  OLD_BW=""; [ -r "$PK_DIR/.env" ] && OLD_BW=$(sed -n 's/^PK_BITWARDEN_APPS=//p' "$PK_DIR/.env")
  if [ -n "$OLD_BW" ]; then BW_APPS="$OLD_BW"
  else
    title "App Bitwarden" "Bitwarden apps"
    say "Le app Bitwarden (telefono, browser) possono collegarsi anche loro: comodo, ma le loro chiavi passano con RSA.
Senza, entra solo Passwordkept e tutto è post-quantistico." \
        "The Bitwarden apps (phone, browser) may connect too: handy, but their keys go through RSA.
Without them, only Passwordkept signs in and everything is post-quantum."
    if yesno "Permetto le app Bitwarden?" "Allow the Bitwarden apps?" y; then BW_APPS=true; else BW_APPS=false; fi
  fi
fi

# ---- files
title "File" "Files"
mkdir -p "$PK_DIR/certs"
fetch() { # fetch name destination
  local here; here=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)
  if [ -n "$here" ] && [ -f "$here/$1" ] && [ -f "$here/compose.yml" ]; then cp "$here/$1" "$2"
  else curl -fsSL "$PK_SOURCE/$1" -o "$2" || die "non riesco a scaricare $PK_SOURCE/$1" "cannot download $PK_SOURCE/$1"; fi
}
fetch compose.yml "$PK_DIR/compose.yml"
fetch pk-server /usr/local/sbin/pk-server; chmod 755 /usr/local/sbin/pk-server

secret() { openssl rand -base64 33 | tr '+/' '-_'; }
touch "$PK_DIR/.env"; chmod 600 "$PK_DIR/.env"
env_set() { if grep -q "^$1=" "$PK_DIR/.env"; then sed -i "s|^$1=.*|$1=$2|" "$PK_DIR/.env"; else echo "$1=$2" >> "$PK_DIR/.env"; fi; }
env_keep() { grep -q "^$1=." "$PK_DIR/.env" || env_set "$1" "$2"; }
env_set PK_IMAGE "${PK_IMAGE:-$(sed -n 's/^PK_IMAGE=//p' "$PK_DIR/.env" | grep . || echo ghcr.io/stoccothomas/passwordkept-server)}"
env_set PK_VERSION "${PK_VERSION:-$(sed -n 's/^PK_VERSION=//p' "$PK_DIR/.env" | grep . || echo latest)}"
env_set PK_PUBLIC_URL "$URL"
env_set PK_HTTPS_PORT "$PORT"
env_set PK_BITWARDEN_APPS "$BW_APPS"
env_keep PK_UPDATE_CHECK true
env_keep PK_LOG_REQUESTS false
env_keep PK_LEAK_DATABASE false
env_keep PK_TRUSTED_PROXIES ""
if [ -n "$MIGRATE" ]; then
  env_set PK_ADMIN_TOKEN "$MIG_TOKEN"
  env_set POSTGRES_PASSWORD "$MIG_DBPASS"
  env_set PK_DATA_VOLUME "${MIG_PROJECT}_pk-data"
  env_set PK_DB_VOLUME "${MIG_PROJECT}_pk-db"
  env_set PK_VOLUMES_EXTERNAL true
fi
env_keep PK_ADMIN_TOKEN "$(secret)"
env_keep POSTGRES_PASSWORD "$(secret)"
env_keep PK_DATA_VOLUME passwordkept-server_pk-data
env_keep PK_DB_VOLUME passwordkept-server_pk-db
env_keep PK_VOLUMES_EXTERNAL false

umask 077
cat > "$CONF" <<EOF
# Written by install.sh: run it again to change these answers.
PK_DIR='$PK_DIR'
PK_ETC='$PK_ETC'
PK_NAME='$NAME'
CERT_MODE='$CERT_MODE'
CERT_FILE='$CERT_FILE'
KEY_FILE='$KEY_FILE'
ACME_PROVIDER='$ACME_PROVIDER'
ACME_EMAIL='$ACME_EMAIL'
ACME_WAIT='$ACME_WAIT'
ACME_SERVER='$ACME_SERVER'
ACME_TOS_ACCEPTED='$TOS'
LEGO_IMAGE='$LEGO_IMAGE'
BACKUP_DIR='${BACKUP_DIR:-/var/backups/passwordkept}'
BACKUP_KEEP='${BACKUP_KEEP:-14}'
EOF
umask 022
export PK_CONF="$CONF"

# ---- the Update button of the console: the state read by the server, and the one folder where it leaves its requests
mkdir -p "$PK_DIR/update/state" "$PK_DIR/update/request"
chmod 755 "$PK_DIR/update" "$PK_DIR/update/state"
chown 1654:1654 "$PK_DIR/update/request"; chmod 700 "$PK_DIR/update/request"

# ---- daily certificate check, nightly backup, check for new versions every 30 minutes, the Update button
if [ -d /run/systemd/system ]; then
  for u in pk-server-renew.service pk-server-renew.timer pk-server-backup.service pk-server-backup.timer \
           pk-server-update-check.service pk-server-update-check.timer pk-server-update.path pk-server-update.service; do
    fetch "systemd/$u" "/etc/systemd/system/$u"
  done
  sed -i "s|/opt/passwordkept-server/|$PK_DIR/|" /etc/systemd/system/pk-server-update.path
  systemctl daemon-reload
  systemctl enable --now pk-server-renew.timer pk-server-backup.timer pk-server-update-check.timer pk-server-update.path >/dev/null
  say "Controllo del certificato ogni giorno, copia dei dati ogni notte e controllo delle versioni nuove ogni 30 minuti: attivi." \
      "Daily certificate check, nightly backup and check for new versions every 30 minutes: on."
else
  say "systemd non c'è: lancia tu 'pk-server renew', 'pk-server backup' e 'pk-server check-update' (per esempio da cron)." \
      "No systemd: run 'pk-server renew', 'pk-server backup' and 'pk-server check-update' yourself (from cron, for example)."
fi

# ---- start: with a temporary certificate if Let's Encrypt has not given one yet
title "Avvio" "Start"
case "$CERT_MODE" in
  own|selfsigned) pk-server renew ;;
esac
if [ "$ADOPTED" = 1 ]; then
  install -m 644 -o 1654 -g 1654 "$PK_ETC/acme/certificates/$NAME.crt" "$PK_DIR/certs/server.crt"
  install -m 600 -o 1654 -g 1654 "$PK_ETC/acme/certificates/$NAME.key" "$PK_DIR/certs/server.key"
fi
if [ -n "$MIGRATE" ]; then
  say "Fermo l'installazione di $MIGRATE (i dati restano nei volumi)." "Stopping the installation in $MIGRATE (the data stays in the volumes)."
  docker compose --project-name "$MIG_PROJECT" --project-directory "$MIGRATE" down
fi
if [ "$CERT_MODE" = letsencrypt ] && [ ! -s "$PK_DIR/certs/server.crt" ]; then
  # Same command, self-signed only until Let's Encrypt answers
  tmpconf=$(mktemp); sed "s/^CERT_MODE=.*/CERT_MODE='selfsigned'/" "$CONF" > "$tmpconf"
  PK_CONF="$tmpconf" pk-server renew --force >/dev/null; rm -f "$tmpconf"
  PLACEHOLDER=1
fi
img="$(sed -n 's/^PK_IMAGE=//p' "$PK_DIR/.env"):$(sed -n 's/^PK_VERSION=//p' "$PK_DIR/.env")"
docker image inspect "$img" >/dev/null 2>&1 || docker pull "$img"
pk-server start

# Only when the server still has the temporary certificate: a valid one is renewed by the daily check when due.
if [ "$CERT_MODE" = letsencrypt ] && [ "$PLACEHOLDER" = 1 ]; then
  title "Let's Encrypt" "Let's Encrypt"
  if [ -n "$ACME_WAIT" ] && [ "$ACME_WAIT" != 0 ]; then
    say "Chiedo il certificato: lego aspetterà $ACME_WAIT prima della verifica. Puoi lasciarlo lavorare." "Asking for the certificate: lego will wait $ACME_WAIT before the check. You can leave it working."
  fi
  if ! pk-server renew; then
    say "Il certificato non è arrivato: il server intanto usa un certificato provvisorio. Riprova con 'sudo pk-server renew';
il controllo automatico ci riprova comunque ogni giorno." \
        "The certificate did not arrive: meanwhile the server uses a temporary one. Try again with 'sudo pk-server renew';
the automatic check tries again every day anyway."
  fi
fi

# ---- done
title "Fatto" "Done"
say "Passwordkept Server è acceso:   $URL
Console di amministrazione:     $URL/admin
Codice della console:           sudo pk-server token
Gestione:                       sudo pk-server status | logs | update | backup | renew

Ora:
1. Nel DNS dell'ufficio (o in quello pubblico) fai puntare $NAME all'indirizzo di questo computer.
2. Apri la console, invita il tuo indirizzo e-mail.
3. In Passwordkept scegli \"Server aziendale\", scrivi $URL e crea l'account." \
"Passwordkept Server is running:  $URL
Admin console:                    $URL/admin
Console token:                    sudo pk-server token
Manage it:                        sudo pk-server status | logs | update | backup | renew

Next:
1. In the office DNS (or the public one) point $NAME to the address of this computer.
2. Open the console, invite your own e-mail address.
3. In Passwordkept choose \"Company server\", type $URL and create the account."
[ -n "$MIGRATE" ] && say "La vecchia cartella $MIGRATE non serve più: quando hai verificato che tutto funziona puoi cancellarla." "The old folder $MIGRATE is no longer needed: once everything works you may delete it."
[ "$OLD" = 1 ] && say "(Aggiornamento di un'installazione esistente: dati e segreti sono quelli di prima.)" "(Update of an existing installation: data and secrets are the ones from before.)"
exit 0
