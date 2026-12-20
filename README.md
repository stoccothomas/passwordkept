# Passwordkept

**A password manager that keeps your passwords in a KeePass file, on your computer, and tells you which ones have leaked.**

[Italiano](README.it.md)

Passwordkept is the sibling of [Passwordlisted](https://github.com/stoccothomas/passwordlisted): Passwordlisted checks whether a password is in the lists of leaked passwords; Passwordkept keeps your passwords and runs the same check on all of them, offline.

## Features

- **KeePass files.** The archive is a standard KeePass file (`.kdbx`, KDBX 4 and 3.1): open the one you already have, and keep using KeePassXC, KeePassDX, Strongbox or KeePass on the same file. Whatever another app writes (auto-type, plugin data, custom icons) is kept as it is.
- **Duplicates**: the same account entered twice (same site, also as `us04web.zoom.us` and `zoom.us`, same user name and password) is found and merged into one. Services where each customer has an address of their own (SharePoint, Atlassian and others) are kept apart; more domains can be added in Settings, from the duplicate itself, or for the whole company in the server console.
- **Accounts** with folders, favourites, search, extra fields (hidden or not), attachments, the previous versions of every account with restore, and a recycle bin.
- **Security check, offline.** Leaked passwords, passwords whose simple form has leaked (`Password2024!` and `P@ssw0rd` become `Password`), weak ones and reused ones, all in one list. It uses the Pwned Passwords database of [Have I Been Pwned](https://haveibeenpwned.com/Passwords), downloaded once (the same file as Passwordlisted: if you have it, it is used); no password ever leaves the computer.
- **Password generator**: three new passwords at once, one per situation (random words to remember, every kind of character, letters and digits only), each one looked up in the leaked lists before you see it.
- **Synced folders.** If the file is changed by another computer (Dropbox, OneDrive, a network share) or another program while it is open, the changes are joined in, as KeePass does: nothing is lost, and for an account changed on both sides the newer version wins and the other goes into its history.
- **Locks itself** after a few minutes without use and when the window is minimized; a copied password is removed from the clipboard after 30 seconds.
- Windows, macOS and Linux. Interface in 25 languages.

## Compatibility with KeePass

| | Read | Written |
|---|---|---|
| KDBX 4.0 and 4.1 | yes | yes |
| KDBX 3.1 | yes | yes (stays 3.1; becomes 4.0 if you choose Argon2 or ChaCha20) |
| AES-256, ChaCha20, Twofish | yes | yes |
| Argon2id, Argon2d, AES-KDF | yes | yes (Argon2id for new archives) |
| Key files (XML 1.0 and 2.0, binary, hex, any file) | yes | |
| KeePass 1 (`.kdb`) | no | no |

Checked in the tests against the files of the KeePassXC test suite, against [pykeepass](https://github.com/libkeepass/pykeepass) both ways, and against **KeePassXC 2.8 itself** through `keepassxc-cli`: archives created and changed by KeePassXC are read; archives written by Passwordkept, in every cipher, are opened and changed by KeePassXC and read back.

## Security

- A new archive uses Argon2id with 64 MiB of memory, with the number of passes chosen so that opening takes about a second on your computer, and AES-256. Everything inside is encrypted, names and websites included.
- The master password is never stored. Neither is any password in the settings file.
- While an archive is open its contents are in the memory of the program, as in every password manager; .NET cannot wipe text from memory on request, so lock the archive when you leave the computer (it locks itself after 5 minutes by default).
- Network use: the leaked-password database when you ask, the check for a new version (it can be turned off), and once a week the [Public Suffix List](https://publicsuffix.org/), the same file for everyone, to tell whether two addresses are the same site. Nothing about you or your passwords is sent.

## Download

From [Releases](https://github.com/stoccothomas/passwordkept/releases): Windows `.exe`, macOS (Apple Silicon and Intel) `.zip`, Linux `.tar.gz`. Nothing else to install. On macOS the app is not notarized: the first time, right-click it and choose Open.

## Company server

Passwordkept Server runs on a Linux computer of the company with Docker. One command installs it, with its HTTPS
certificate, renewal and nightly backups:

```
curl -fsSL https://raw.githubusercontent.com/stoccothomas/passwordkept/main/packaging/server/install.sh | sudo bash
```

Users the administrator allows (console, Users page) keep an encrypted copy on their computer: when the server does not answer, Passwordkept opens from it with the master password and everything can be changed, except the reserved collections, which stay on the server only. When the server is back the changes are sent; for an item changed on both sides the newer change wins and the other password goes into its history.

One server process per database: some limits (sign-in attempts, invitation codes, the single organization) are kept by the running server, so do not run two copies on the same data.

Details, options and `pk-server` (status, update, backup, restore): [packaging/server/README.md](packaging/server/README.md).

## Build and test

.NET 10 SDK. The generator and the leak check come from Passwordlisted (`external/passwordlisted`).

```
dotnet build Passwordkept.slnx
./test-all.sh                 # unit tests, then the whole app driven without a window
./packaging/package.sh        # packages in dist/ (on a Mac)
```

The KeePassXC tests run where KeePassXC is installed; the leaked-password steps of the app test where the Passwordlisted database is found.

## Warranty and support

Passwordkept is a personal project by Thomas Stocco, given free of charge and as is, without any warranty (sections 15 and 16 of the GPL). Nobody gives official support for it. Keep a copy of your file in a safe place. Bug reports are welcome as GitHub issues.

## Licence

GNU GPL v3 or later, with an additional attribution term (sections 7b and 7c): see `LICENSE` and `LICENSE-ADDITIONAL-TERMS.md`. In short: use it, study it, change it, share it, as long as the code stays open and *"Original project by Thomas Stocco"* stays visible.

Data and components: leaked passwords from [Pwned Passwords](https://haveibeenpwned.com/Passwords) by Have I Been Pwned (CC BY 4.0); word lists of the generator as listed in [Passwordlisted](https://github.com/stoccothomas/passwordlisted/blob/main/src/Passwordlisted.App/Words/README.md) (EFF, diceware, srLex); [Avalonia](https://avaloniaui.net/) (MIT), [Bouncy Castle](https://www.bouncycastle.org/) (MIT, Twofish and Salsa20), [Konscious Argon2](https://github.com/kmaragon/Konscious.Security.Cryptography) (MIT), [Public Suffix List](https://publicsuffix.org/) by Mozilla (MPL 2.0: site names of passkeys, duplicates). The full list of components and their licences is in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), also shipped with every download and shown by the program (Settings, Licence).

Bitwarden is a trademark or registered trademark of Bitwarden, Inc. KeePass, KeePassXC and Have I Been Pwned are names of their respective owners. Passwordkept is an independent project, not affiliated with or endorsed by any of them.
