#!/bin/bash
# Passwordkept - password manager
# Original project by Thomas Stocco
# SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
#
# Compatibility with the official Bitwarden CLI (bw), open source like the Bitwarden apps.
# Starts the server on https://localhost:8743 with a throw-away certificate, then:
# personal vault (folder, item, edit with history, trash, restore, delete) and company sharing
# (confirmation of a member done by bw, item moved into a collection, read by the member with bw,
# reserved collection never sent to bw), item keys kept by bw for what it makes or changes, and the message of a
# feature the server does not offer (Send).
# Needs bw and openssl. Exit code 0 when everything passed.
set -uo pipefail
cd "$(dirname "$0")/.."
command -v bw >/dev/null || { echo "bw not installed (brew install bitwarden-cli)"; exit 2; }
T=$(mktemp -d); PORT=8743; URL="https://localhost:$PORT"; ADMIN=compat-admin-token
trap 'kill $SERVER 2>/dev/null; rm -rf "$T"' EXIT
FAILS=0
check() { if [ -n "$2" ] && [ "$2" = "$3" ]; then echo "OK   $1"; else echo "FAIL $1: expected [$3], got [$2]"; FAILS=$((FAILS+1)); fi; }

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost >/dev/null 2>&1
dotnet build src/Vault.Server -v q >/dev/null && dotnet build tests/Vault.BwCompat -v q >/dev/null || { echo "build failed"; exit 2; }
env PK_DATA="$T/data" PK_ADMIN_TOKEN=$ADMIN PK_PUBLIC_URL="$URL" ASPNETCORE_URLS="$URL" \
  Kestrel__Certificates__Default__Path="$T/cert.pem" Kestrel__Certificates__Default__KeyPath="$T/key.pem" \
  dotnet src/Vault.Server/bin/Debug/net10.0/Vault.Server.dll > "$T/server.log" 2>&1 &
SERVER=$!
for i in $(seq 1 40); do curl -sk "$URL/alive" >/dev/null && break; sleep 0.5; done
HELP() { PK_TRUST_CERT="$T/cert.pem" dotnet tests/Vault.BwCompat/bin/Debug/net10.0/Vault.BwCompat.dll "$@"; }
export NODE_EXTRA_CA_CERTS="$T/cert.pem"
BW() { local who=$1; shift; BITWARDENCLI_APPDATA_DIR="$T/bw-$who" bw "$@"; }
J() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

PWA='Password principale di Anna 2026!'; PWM='Password principale di Marco 2026!'
check "sign-up by invitation" "$(HELP register "$URL" $ADMIN anna@esempio.it "$PWA" 2>&1 | tail -1)" "registered"
BW anna config server "$URL" >/dev/null
SA=$(BW anna login anna@esempio.it "$PWA" --raw 2>"$T/login.err")
check "login (bw $(bw --version))" "$([ -n "$SA" ] && echo ok || { cat "$T/login.err"; echo failed; })" "ok"
A() { BW anna "$@" --session "$SA"; }

FID=$(echo '{"name":"Banche"}' | A encode | A create folder | J "d['id']")
ID=$(A get template item | python3 -c "
import json,sys
t=json.load(sys.stdin); t['name']='Banca Esempio'; t['folderId']='$FID'
t['login']={'username':'CL-0000001','password':'Pàss€ ☃ 🔑','uris':[{'match':None,'uri':'https://banca.example.com'}],'totp':None}
print(json.dumps(t))" | A encode | A create item | J "d['id']")
A sync >/dev/null
check "item created and read back" "$(A get password "$ID")" "Pàss€ ☃ 🔑"
check "item in its folder" "$(A get item "$ID" | J "d['folderId']")" "$FID"
# Two-step sign-in: the secret kept by the server, the code made by bw (as the Bitwarden extension does) is the right one.
OTPID=$(A get template item | python3 -c "
import json,sys
t=json.load(sys.stdin); t['name']='Microsoft 365'
t['login']={'username':'anna@esempio.it','password':'x','uris':[],'totp':'otpauth://totp/Microsoft:anna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Microsoft'}
print(json.dumps(t))" | A encode | A create item | J "d['id']")
A sync >/dev/null
TOTP_NOW() { python3 -c "
import hmac,hashlib,struct,time,base64
k=base64.b32decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'); h=hmac.new(k,struct.pack('>Q',int(time.time())//30),hashlib.sha1).digest()
o=h[-1]&15; print('%06d'%((struct.unpack('>I',h[o:o+4])[0]&0x7fffffff)%1000000))"; }
GOT=$(A get totp "$OTPID" 2>&1); WANT=$(TOTP_NOW)
[ "$GOT" != "$WANT" ] && { sleep 2; GOT=$(A get totp "$OTPID" 2>&1); WANT=$(TOTP_NOW); }
check "OTP code from bw" "$GOT" "$WANT"
A delete item "$OTPID" --permanent >/dev/null
EDIT=$(A get item "$ID" | python3 -c "import json,sys; i=json.load(sys.stdin); i['login']['password']='nuova password lunga'; print(json.dumps(i))" | A encode | A edit item "$ID")
check "edit" "$(echo "$EDIT" | J "d['login']['password']")" "nuova password lunga"
check "old password in history" "$(echo "$EDIT" | J "d['passwordHistory'][0]['password']")" "Pàss€ ☃ 🔑"
A delete item "$ID" >/dev/null; check "to the trash" "$(A list items --trash | J 'len(d)')" "1"
A restore item "$ID" >/dev/null; check "restored" "$(A list items | J 'len(d)')" "1"
A delete item "$ID" --permanent >/dev/null; A sync >/dev/null; check "deleted for good" "$(A list items | J 'len(d)')" "0"
# A feature this server does not offer: bw shows the server's own message.
check "Send not available, said by the server" "$(A send -n Prova "testo" 2>&1 | tail -1)" "Not available on this Passwordkept server: Send."

read ORG CLI BAN < <(HELP org "$URL" anna@esempio.it "$PWA" marco@esempio.it)
HELP register "$URL" $ADMIN marco@esempio.it "$PWM" >/dev/null
A sync >/dev/null
MID=$(A list org-members --organizationid "$ORG" | J "[m['id'] for m in d if m['email']=='marco@esempio.it'][0]")
check "member waiting for confirmation" "$(A list org-members --organizationid "$ORG" | J "[m['status'] for m in d if m['email']=='marco@esempio.it'][0]")" "1"
A confirm org-member "$MID" --organizationid "$ORG" >/dev/null
check "member confirmed by bw" "$(A list org-members --organizationid "$ORG" | J "[m['status'] for m in d if m['email']=='marco@esempio.it'][0]")" "2"
PID=$(A get template item | python3 -c "
import json,sys
t=json.load(sys.stdin); t['name']='PEC clienti'; t['login']={'username':'pec@azienda.example','password':'condivisa ☃','uris':[],'totp':None}
print(json.dumps(t))" | A encode | A create item | J "d['id']")
check "item moved into the collection" "$(echo "[\"$CLI\"]" | A encode | A move "$PID" "$ORG" | J "d['collectionIds'][0]")" "$CLI"
check "collections of an item set by bw" "$(echo "[\"$CLI\"]" | A encode | A edit item-collections "$PID" --organizationid "$ORG" | J "d['collectionIds']")" "['$CLI']"

BW marco config server "$URL" >/dev/null
SM=$(BW marco login marco@esempio.it "$PWM" --raw 2>/dev/null)
M() { BW marco "$@" --session "$SM"; }
M sync >/dev/null
check "member reads the shared item" "$(M list items | J "[i['login']['password'] for i in d if i['name']=='PEC clienti'][0]")" "condivisa ☃"
check "reserved collection not sent to bw" "$(M list collections | J "sorted(c['name'] for c in d)")" "['Clienti']"
check "reserved item not sent to bw" "$(M list items | J "len([i for i in d if i['name']=='Banca riservata'])")" "0"

# Passwordkept for computer and the Bitwarden apps on the same data.
check "Passwordkept reads what bw wrote" "$(HELP pk-get "$URL" marco@esempio.it "$PWM" "PEC clienti")" "condivisa ☃"
check "Passwordkept reads a reserved item" "$(HELP pk-get "$URL" marco@esempio.it "$PWM" "Banca riservata")" "segreto-riservato"
check "Passwordkept saves" "$(HELP pk-add "$URL" anna@esempio.it "$PWA" | tail -1)" "saved"
A sync >/dev/null
PK=$(A list items --search "Da Passwordkept" | J "[i for i in d if i['name']=='Da Passwordkept'][0]['id']")
check "bw reads the password Passwordkept wrote" "$(A get password "$PK")" "pk ☃ 🔑"
check "bw reads both addresses" "$(A get item "$PK" | J "len(d['login']['uris'])")" "2"
check "bw reads the hidden field as hidden" "$(A get item "$PK" | J "[f['type'] for f in d['fields'] if f['name']=='PIN'][0]")" "1"
check "bw reads the one-time code" "$(A get item "$PK" | J "d['login']['totp'][:10]")" "otpauth://"
check "bw reads the passkey Passwordkept made" "$(A get item "$PK" | J "(lambda f: f['rpId']+' '+f['keyCurve']+' '+f['credentialId'][:4]+' '+str(len(d.get('fields') or [])))(d['login']['fido2Credentials'][0])")" "pk.esempio.it P-256 b64. 1"
M sync >/dev/null
check "colleague's bw reads the shared item Passwordkept wrote" "$(M list items | J "[i['login']['password'] for i in d if i['name']=='Da Passwordkept azienda'][0]")" "pk condivisa ☃"
# Every item Passwordkept writes has a key of its own (Bitwarden's cipher key): bw reads them all.
check "Passwordkept writes every item with a key of its own" "$(HELP pk-keys "$URL" anna@esempio.it "$PWA" "Da Passwordkept,Da Passwordkept azienda,PEC clienti,Da condividere")" "all keyed"
check "colleague's bw reads the bw item Passwordkept changed" "$(M list items | J "[i['notes'] for i in d if i['name']=='PEC clienti'][0]")" "cambiata da Passwordkept"
check "colleague's bw reads its password" "$(M list items | J "[i['login']['password'] for i in d if i['name']=='PEC clienti'][0]")" "condivisa ☃"
check "colleague's bw reads the personal item Passwordkept moved into the collection" "$(M list items | J "[i['login']['password'] for i in d if i['name']=='Da condividere'][0]")" "pk spostata ☃"
A sync >/dev/null
check "bw reads the moved item with its key" "$(A list items | J "[i['login']['username'] for i in d if i['name']=='Da condividere'][0]")" "pk-condiviso"

# The server tells the Bitwarden apps to keep item keys (featureStates): an item bw makes, and one with a key that bw changes,
# keep a key of their own, and Passwordkept still reads them.
check "server asks the apps to keep item keys" "$(curl -sk "$URL/api/config" | J "d['featureStates'].get('cipher-key-encryption')")" "True"
A get template item | python3 -c "
import json,sys
t=json.load(sys.stdin); t['name']='Fatto da bw'; t['login']={'username':'bw','password':'fatta da bw ☃','uris':[],'totp':None}
print(json.dumps(t))" | A encode | A create item >/dev/null
EDK=$(A get item "$PK" | python3 -c "import json,sys; i=json.load(sys.stdin); i['notes']='cambiata da bw'; print(json.dumps(i))" | A encode | A edit item "$PK" | J "d['notes']")
check "bw changes an item Passwordkept wrote" "$EDK" "cambiata da bw"
check "bw keeps item keys (made and changed by bw)" "$(HELP pk-keys "$URL" anna@esempio.it "$PWA" "Fatto da bw,Da Passwordkept")" "all keyed"
check "Passwordkept reads the item bw made" "$(HELP pk-get "$URL" anna@esempio.it "$PWA" "Fatto da bw")" "fatta da bw ☃"
check "Passwordkept reads the item bw changed" "$(HELP pk-get "$URL" anna@esempio.it "$PWA" "Da Passwordkept")" "pk ☃ 🔑"

# Items written without a key of their own (as Passwordkept 0.3 wrote them) get one after the reading: bw reads them still.
check "Passwordkept gives old items their key once" "$(HELP pk-convert "$URL" anna@esempio.it "$PWA" | tail -1)" "2"
check "the old items have a key of their own now" "$(HELP pk-keys "$URL" anna@esempio.it "$PWA" "Vecchio personale,Vecchio condiviso")" "all keyed"
A sync >/dev/null
check "bw reads the converted personal item" "$(A list items | J "[i['login']['password'] for i in d if i['name']=='Vecchio personale'][0]")" "vecchia ☃"
M sync >/dev/null
check "colleague's bw reads the converted shared item" "$(M list items | J "[i['login']['password'] for i in d if i['name']=='Vecchio condiviso'][0]")" "vecchia condivisa ☃"

if grep -q "UNKNOWN" "$T/server.log"; then echo "Calls the server does not know:"; grep "UNKNOWN" "$T/server.log"; fi
[ $FAILS -eq 0 ] && echo "ALL OK" || echo "$FAILS FAILED"
exit $FAILS
