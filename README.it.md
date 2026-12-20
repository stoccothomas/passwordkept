# Passwordkept

**Un gestore di password che tiene le password in un file KeePass sul tuo computer. Ti dice anche quali sono trapelate.**

[English](README.md)

Passwordkept è il fratello di [Passwordlisted](https://github.com/stoccothomas/passwordlisted). Passwordlisted controlla se una password è nelle liste di password trapelate; Passwordkept custodisce le tue password e fa lo stesso controllo su tutte, senza internet.

## In breve

- **File KeePass.** L'archivio è un normale file KeePass (`.kdbx`, KDBX 4 e 3.1): apri quello che hai già e continua a usare KeePassXC, KeePassDX, Strongbox o KeePass sullo stesso file. Quello che scrivono le altre app resta com'è.
- **Account** con cartelle, preferiti, ricerca, campi in più (nascosti o no), allegati, le versioni precedenti di ogni account con il ripristino e il cestino.
- **Controllo di sicurezza senza internet.** Password trapelate, password la cui forma semplice è trapelata (`Password2024!` e `P@ssw0rd` diventano `Password`), deboli e riusate, in un solo elenco. Usa il database Pwned Passwords di [Have I Been Pwned](https://haveibeenpwned.com/Passwords), scaricato una volta: è lo stesso file di Passwordlisted, se l'hai già viene usato. Nessuna password esce dal computer.
- **Generatore**: tre password nuove alla volta, una per situazione (parole a caso da ricordare, tutti i tipi di carattere, solo lettere e numeri), ognuna cercata nelle liste trapelate prima di comparire.
- **Cartelle sincronizzate.** Se il file viene cambiato da un altro computer (Dropbox, OneDrive, una cartella di rete) o da un altro programma mentre è aperto, le modifiche vengono unite come fa KeePass: non si perde niente.
- **Si blocca da solo** dopo qualche minuto senza uso e quando la finestra va a icona; una password copiata sparisce dagli appunti dopo 30 secondi.
- Windows, macOS e Linux. Interfaccia in 25 lingue.

La compatibilità con KeePass è verificata nei test con i file di prova di KeePassXC, con pykeepass e con **KeePassXC 2.8**: i dettagli sono nel [README inglese](README.md#compatibility-with-keepass).

## Server aziendale

Passwordkept Server gira su un computer Linux dell'azienda con Docker. Si installa con un solo comando, compresi il
certificato HTTPS, il suo rinnovo e le copie notturne:

```
curl -fsSL https://raw.githubusercontent.com/stoccothomas/passwordkept/main/packaging/server/install.sh | sudo bash
```

Il comando chiede il nome del server, la porta e come ottenere il certificato. Dettagli e opzioni (in inglese):
[packaging/server/README.md](packaging/server/README.md). Poi si gestisce con `sudo pk-server` (stato, aggiornamento,
copie, ripristino).

Un solo server per ogni database: alcuni limiti (tentativi di accesso, codici di invito, l'unica organizzazione) li
tiene il server in funzione, quindi non avviarne due copie sugli stessi dati.

## Garanzia e assistenza

Passwordkept è un progetto personale di Thomas Stocco, dato gratuitamente e così com'è, senza alcuna garanzia (sezioni 15 e 16 della GPL). Nessuno ne dà assistenza ufficiale. Tieni una copia del tuo file in un posto sicuro. Le segnalazioni di errori sono benvenute come issue su GitHub.

## Licenza

GNU GPL v3 o successiva, con un termine aggiuntivo di attribuzione (sezioni 7b e 7c): vedi `LICENSE` e `LICENSE-ADDITIONAL-TERMS.md`. In breve: usalo, studialo, modificalo, condividilo, purché il codice resti aperto e la dicitura *"Original project by Thomas Stocco"* resti visibile. I componenti usati e le loro licenze sono in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Bitwarden è un marchio o un marchio registrato di Bitwarden, Inc. KeePass, KeePassXC e Have I Been Pwned sono nomi dei rispettivi titolari. Passwordkept è un progetto indipendente: non è affiliato a nessuno di loro né da loro approvato.

Documentazione completa in inglese: [README.md](README.md).
