# Passwordkept Server: installation

One command on Debian or Ubuntu (Docker is installed if missing, after asking):

```
curl -fsSL https://raw.githubusercontent.com/stoccothomas/passwordkept/main/packaging/server/install.sh | sudo bash
```

It asks:

1. **The name** the colleagues use, such as `pk.example.com`. Point it to this computer in the DNS.
2. **The HTTPS port**: 443, or 8443 when another program already uses 443 (it checks).
3. **The certificate**:
   - **Let's Encrypt**, free and renewed by itself. The domain is checked through its DNS: give the code of your DNS
     provider ([list](https://go-acme.github.io/lego/dns/): `cloudflare`, `cpanel`, `ovh`, ...) and its credentials,
     which are kept in `/etc/passwordkept/acme.env`, readable by root only. You are asked to accept the Let's Encrypt
     terms. Providers that publish DNS changes late (the cPanel of many hosts) need a wait such as `65m`.
   - **Your own certificate**: the PEM file with its chain and the key file.
   - **Self-signed**, for tests only.
4. **The Bitwarden apps**: allowed, or Passwordkept only (everything post-quantum).

Then it generates the secrets, starts the server with PostgreSQL from the published image
(`ghcr.io/stoccothomas/passwordkept-server`), and turns on a daily certificate check and a nightly backup.
Run it again to update the files: settings, secrets and data are kept.

## Managing it

```
sudo pk-server status        # containers, address, certificate, timers, last backup
sudo pk-server logs          # log of the server (logs db for the database)
sudo pk-server last 80       # the last 80 lines, without following
sudo pk-server debug on      # one line per request (no secrets), to see what an app asks; debug off to stop
sudo pk-server update [ver]  # backs up the data, refreshes compose.yml and pk-server, then the newest image or the version given (such as 0.3.10-test); --no-backup skips the copy
sudo pk-server backup        # database, data of the server (without the leaked-passwords database) and settings to /var/backups/passwordkept (last 14 kept)
sudo pk-server restore DIR   # back to a backup
sudo pk-server renew         # certificate: renewed when due, the server restarted if it changed
sudo pk-server token         # the code of the admin console
sudo pk-server setup         # folders and systemd units of the Update button (run once after updating from 1.2.3 or older)
sudo pk-server check-update  # looks for a newer version now (systemd does it every 30 minutes)
sudo pk-server uninstall     # stops and removes it; the data stays (--purge deletes it too)
```

Files: `/opt/passwordkept-server` (compose.yml, .env, certs, update), `/etc/passwordkept` (answers, DNS credentials, lego
account), `/var/backups/passwordkept`. Timers: `pk-server-renew.timer` (daily), `pk-server-backup.timer` (nightly),
`pk-server-update-check.timer` (every 30 minutes).

## Updating from the console

The Stato page of the console shows the installed version, the newest published one and the button **Aggiorna**.
The server never updates itself and has no access to Docker:

- every 30 minutes `pk-server check-update` reads the released versions on GitHub (test versions left out),
  downloads a newer image in advance and writes what it found in `update/state/check.json`, mounted read-only
  in the server;
- **Aggiorna** and **Controlla ora** only leave `update/request/request.json`, in the one folder the server may write
  in. `pk-server-update.path` sees it and runs `pk-server web-update`, which reads only the action and the version,
  installs only the version it found itself (newer than the running one), backs up the data first and writes the
  outcome in `update/state/update.json` (output in `update/state/update.log`).

Updating from 1.2.3 or older: once `sudo pk-server update`, then `sudo pk-server setup`. From then on the console is
enough.

A backup holds the database, the data folder of the server (its token-signing key) and the settings with their
secrets: keep the folder as protected as the server. The passwords inside are encrypted by the apps; the server
never reads them.

## Leaked-password database on the server

Passwordkept marks the passwords found in the Have I Been Pwned lists. Without the server, every computer
downloads its own copy (about 34 GB of transfer, 6 GB on disk). With the server, one copy is enough:

- switch it on in the console, page **Stato**, card "Database delle password trapelate sul server"
  (or `PK_LEAK_DATABASE=true` in `.env` before the first start: the console's switch, once used, decides);
- the server downloads it by itself in the background (a few hours; it resumes after a restart), then looks
  every week whether the lists changed and, if so, builds the new one aside and swaps it in: the clients keep
  working meanwhile. `PK_LEAK_UPDATE_DAYS` changes the interval (0: only "Aggiorna ora");
- space: about 6 GB in the data volume, plus about 7 GB more while an update is being built. The console shows
  the free space; with too little, the download stops with a message and is tried again later;
- the Passwordkept clients signed in to the server use it instead of their own copy, with nothing to set: they
  send only the first 5 characters of a hash of each password (one range of about a million) and compare the
  answer on the computer, as with Have I Been Pwned. No password and no full hash reaches the server.
- switching it off, the console asks whether to keep the file (switching on again resumes from it) or delete it.

## Without questions

```
sudo ./install.sh --yes --name pk.example.com --port 8443 --cert-mode letsencrypt \
     --dns-provider cloudflare --email admin@example.com --accept-tos      # CF_DNS_API_TOKEN=... in the environment
sudo ./install.sh --yes --name pk.example.com --cert-mode own --cert-file full.crt --key-file key.pem
```

Other options: `--dns-wait 65m`, `--acme-server letsencrypt-staging`, `--bitwarden-apps false`, `--image`, `--version`.

## Moving an installation made by hand

An installation started with `docker-compose.yml` from the sources (project folder such as `/opt/passwordkept`) is
taken over with its data and secrets, and a lego folder already used for its certificate is adopted, without asking
for a new certificate:

```
sudo ./install.sh --migrate-from /opt/passwordkept --acme-dir /opt/passwordkept-acme \
     --acme-env /root/acme-cpanel.env --dns-provider cpanel --name pk.example.com --port 8443
```

The old containers are stopped (their volumes stay and are used by the new installation); the old folder can be
deleted once everything works.

## Privacy notes for administrators

The organisation that runs the server is the data controller for what it keeps; the author of Passwordkept receives
nothing from it.

- **Activity log.** For each member the server records when an item is opened, its password shown or copied, or a
  login filled, with the IP address and the device. It is kept for 365 days; set `PK_EVENT_RETENTION_DAYS` to keep it
  for less. Members must be told about it (GDPR art. 13). In Italy, a log of employees' activity also falls under
  art. 4 of the Statuto dei Lavoratori (L. 300/1970) and art. 114 of the Codice privacy: check with your DPO or lawyer
  whether an agreement with the unions or an authorisation is needed before turning it on for employees.
- **Request log.** Off by default (`PK_LOG_REQUESTS`); when on, it writes method, path, answer, time and app, never
  the content or the IP address.
- **What leaves the server.** A check for new versions on GitHub (api.github.com: the address of the server and its
  version) and, when the check for leaked passwords is on, the download of the Pwned Passwords ranges from Have I Been
  Pwned (only 5-character hash prefixes). No telemetry is sent to the author.

## Names

Bitwarden is a trademark or registered trademark of Bitwarden, Inc. Passwordkept is an independent project, not
affiliated with or endorsed by Bitwarden, Inc. The Bitwarden apps work with this server because it speaks the same
interface; their logos are not used.
