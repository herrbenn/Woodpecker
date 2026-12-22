# Woodpecker

Lesender Active-Directory-Security-Quickcheck als einzelne Binary.
Schreibt nie ins AD, fordert keine Kerberos-Tickets für Roasting an, probiert keine Kennwörter.

Stand: **Meilenstein 5** – Datenerfassung inkl. Security Descriptors, 142 Checks, HTML-Report `Woodpecker_<domäne>_<datum>.html`
(eine Datei, offline, druckbar), JSON-Export mit identischen Daten und Kurzfazit auf der Konsole.
In Child-Domänen werden Enterprise/Schema Admins der Root-Domäne über den Global Catalog gelesen.
Zielplattform: Windows x64. Architektur und Unsicherheiten: [ARCHITECTURE.md](ARCHITECTURE.md).

## Download

Fertige `Woodpecker.exe` (Windows 10 / Server 2016 oder neuer, keine Installation nötig) unter
[Releases](https://github.com/herrbenn/Woodpecker/releases). Direktlink auf die jeweils neueste Version:
`https://github.com/herrbenn/Woodpecker/releases/latest/download/Woodpecker.exe`.
Prüfsumme in `SHA256SUMS.txt` am selben Release; vergleichen mit
`Get-FileHash .\Woodpecker.exe -Algorithm SHA256`.

| ID | Check |
|---|---|
| PRIV-001 | Mitglieder privilegierter Gruppen (rekursiv, inkl. primaryGroupID) |
| PRIV-002 | Privilegierte Konten ohne Protected Users / ohne „nicht delegierbar“ |
| PRIV-003 | Privilegierte Konten mit nie ablaufendem oder altem Kennwort |
| PRIV-004 | Verwaiste adminCount=1-Objekte |
| PRIV-005 | Alter des krbtgt-Kennworts (inkl. RODC-krbtgt) |
| PRIV-006 | Ungewöhnliche primäre Gruppe (versteckte Mitgliedschaft, getarnte DCs) |
| PRIV-007 | Kennwort privilegierter gMSA für nicht privilegierte Principals abrufbar |
| PRIV-011 | Zu viele aktive Konten in privilegierten Gruppen (Schwellwerte konfigurierbar) |
| PRIV-008 | Eingebautes Administratorkonto wird regelmäßig verwendet |
| PRIV-009 | Kürzlich angelegte (< 30 Tage) privilegierte Konten |
| PRIV-010 | Deaktivierte Konten in privilegierten Gruppen |
| PRIV-012 | Gefährliche Berechtigungen nicht privilegierter Principals auf DNS-Zonen |
| PRIV-013 | Admin-Kontextmenü (DisplaySpecifier) zeigt außerhalb von SYSVOL |
| PRIV-014 | Privilegierte Konten mit E-Mail-Adresse |
| PRIV-015 | OUs erlauben nicht privilegierten Principals das Anlegen von dMSAs (BadSuccessor) |
| PRIV-016 | Mitglieder der Gruppe DnsAdmins |
| KRB-001 | Privilegierte Benutzerkonten mit SPN |
| KRB-002 | Nicht privilegierte Benutzerkonten mit SPN |
| KRB-003 | Konten ohne Kerberos-Vorauthentifizierung |
| KRB-004 | Uneingeschränkte Delegation (außer DCs) |
| KRB-005 | Eingeschränkte Delegation / Protocol Transition |
| KRB-006 | Ressourcenbasierte eingeschränkte Delegation (RBCD) |
| KRB-008 | Delegation auf krbtgt (msDS-AllowedToDelegateTo enthält krbtgt/…) |
| KRB-007 | Nur DES/RC4, USE_DES_KEY_ONLY |
| HYG-001 | Konten mit PASSWD_NOTREQD |
| HYG-002 | Umkehrbare Kennwortverschlüsselung |
| HYG-003 | Nicht privilegierte Konten mit nie ablaufendem Kennwort |
| HYG-004 | Inaktive Benutzer |
| HYG-005 | Inaktive Computer |
| HYG-006 | Nicht mehr unterstützte Betriebssysteme |
| HYG-007 | sIDHistory |
| HYG-008 | Gastkonto aktiviert |
| HYG-009 | Kennwort-Hinweise im Beschreibungsfeld |
| HYG-010 | Kennwort-Attribute gesetzt (userPassword, unixUserPassword, msSFU30Password) |
| HYG-011 | Smartcard-pflichtige Konten mit altem Kennwort-Hash |
| HYG-013 | Aktivierte Benutzer mit nie geändertem Initialkennwort (pwdLastSet = 0, älter als 30 Tage) |
| HYG-012 | Entra-SSO-Konto AZUREADSSOACC$ mit Kennwort älter als 30 Tage oder ohne AES |
| HYG-014 | Computerkonten ohne Kennwortwechsel (>45 / >90 Tage) |
| HYG-015 | Replikationskonflikt-Objekte (CNF) und Duplikate |
| HYG-016 | Konten ohne AES-Kerberos-Schlüssel |
| HYG-017 | SID-History-Überwachungsgruppe (<NetBIOS>$$$) vorhanden |
| HYG-018 | dNSHostName passt nicht zum Computerkonto |
| HYG-019 | UPN-Präfix gleicht dem Anmeldenamen eines anderen Kontos |
| HYG-020 | sIDHistory aus unbekannten Domänen |
| HYG-021 | Computerkonten von nicht privilegierten Benutzern aufgenommen |
| HYG-022 | Doppelt vergebene SPNs |
| HYG-023 | Kennwortalter zurückgesetzt ohne neues Kennwort |
| DOM-001 | Standard-Kennwortrichtlinie |
| DOM-002 | Fine-Grained Password Policies |
| DOM-003 | ms-DS-MachineAccountQuota |
| DOM-004 | Funktionsebenen |
| DOM-005 | AD-Papierkorb |
| DOM-006 | LAPS-Abdeckung (Legacy + Windows LAPS) |
| DOM-007 | Vertrauensstellungen |
| DOM-020 | TGT-Delegation über Forest-/externe Trusts aktiviert |
| DOM-008 | Prä-Windows 2000 kompatibler Zugriff (Everyone/Anonym/Authenticated Users) |
| DOM-009 | Anonyme LDAP-Abfragen (dSHeuristics) |
| DOM-010 | Letzte AD-Sicherung (dSASignature) |
| DOM-011 | Domain Controller mit veraltetem Computerkennwort |
| DOM-013 | Neue Computer/Benutzer landen in den Standardcontainern (redircmp/redirusr nicht ausgeführt) |
| DOM-014 | Organisationseinheiten ohne Schutz vor versehentlichem Löschen |
| DOM-012 | Operator-Gruppen vom AdminSDHolder-Schutz ausgenommen (dSHeuristics, 16. Zeichen) |
| DOM-019 | Weitere gefährliche dSHeuristics-Einstellungen (NSPI, UPN/SPN-Prüfung, CVE-2021-42291, List-Object) |
| DOM-021 | Inaktive Domain Controller |
| DOM-022 | Nur ein Domain Controller |
| DOM-023 | Inkonsistente Domain-Controller-Objekte |
| DOM-024 | Nicht sichere dynamische DNS-Updates auf Domänen-/_msdcs-Zone |
| DOM-025 | Nicht sichere dynamische DNS-Updates auf weiteren Zonen |
| DOM-026 | Authenticated Users dürfen Einträge in DNS-Zonen anlegen |
| DOM-015 | RODC darf Kennwörter privilegierter Konten zwischenspeichern |
| DOM-016 | Kennwörter privilegierter Konten liegen bereits auf einem RODC |
| DOM-017 | RODC-Verweigerungsliste deckt privilegierte Konten nicht ab |
| DOM-018 | krbtgt-Konto eines RODC privilegiert oder aktiviert |
| DOM-027 | Kennwortrotation für Smartcard-Konten (msDS-ExpirePasswordsOnSmartCardOnlyAccounts) |
| DOM-028 | SYSVOL-Replikation noch per NTFRS |
| DOM-029 | Java-Schemaerweiterung (RFC 2713) |
| DOM-030 | Berechtigungen für nicht auflösbare SIDs (Domäne, AdminSDHolder, GPOs) |
| DOM-031 | Vertrauensstellung ohne AES-Verschlüsselung |
| DOM-032 | Trust-Kennwort wird nicht erneuert |
| DOM-033 | Vertrauensstellung zu einer NT4-Domäne (Downlevel) |
| DOM-034 | Schema-Klassen erlauben beliebige Unterobjekte unter Computern/Benutzern |
| DOM-035 | Domain-Controller-Adressen ohne passendes Subnetz |
| DOM-036 | Keine Kennwortrichtlinie mit 20 Zeichen für Dienstkonten |
| DOM-037 | LDAP-Anmeldung ohne Kennwort wird nicht abgelehnt (DenyUnauthenticatedBind) |
| ACL-001 | DCSync-Rechte für nicht standardmäßige Principals |
| ACL-002 | Gefährliche Rechte auf dem Domänenobjekt |
| ACL-003 | Gefährliche Rechte auf AdminSDHolder |
| ACL-004 | Gefährliche Rechte auf privilegierten Gruppen, Konten, DCs |
| ACL-005 | Besitzer privilegierter Objekte |
| ACL-006 | Breite Gruppen haben Änderungsrechte auf Organisationseinheiten |
| ACL-007 | Gefährliche erweiterte Rechte (Tombstones, SID-History, Kennwortablauf) |
| PKI-001 | ESC1: Vorlage mit frei wählbarem Antragsteller + Client-Authentifizierung |
| PKI-002 | ESC2: Vorlage für beliebige Zwecke (Any Purpose / ohne EKU) |
| PKI-003 | ESC3: Registrierungs-Agent-Vorlage |
| PKI-004 | ESC4: Vorlagen durch nicht privilegierte Principals änderbar |
| PKI-005 | ESC5: Gefährliche Rechte auf CA-Objekt, NTAuthCertificates, Vorlagen-Container |
| PKI-006 | ESC9: Anmelde-Vorlage ohne Sicherheitserweiterung |
| PKI-007 | ESC15 (EKUwu): Schema-v1-Vorlage mit frei wählbarem Antragsteller |
| PKI-008 | ESC13: Ausstellungsrichtlinie einer Vorlage ist mit einer AD-Gruppe verknüpft |
| PKI-009 | CA-Zertifikat mit zu kurzem RSA-Schlüssel (<2048 Bit; Root <3072 Bit mit Laufzeit nach 2030) |
| PKI-010 | CA-Zertifikat mit schwachem Signatur-Hash (MD2/MD4/MD5/SHA-0/SHA-1) |
| PKI-011 | CA-Zertifikat mit schwachem RSA-Exponenten (<65537) oder DSA-Schlüssel |
| PKI-012 | Zertifikatregistrierung über unverschlüsseltes HTTP |
| GPO-001 | Kennwörter in Gruppenrichtlinien-Einstellungen (GPP cpassword, MS14-025) |
| GPO-002 | Änderungsrechte auf GPOs, die für Domäne oder Domain Controller gelten |
| GPO-003 | Mögliche Klartext-Kennwörter in Skripten auf SYSVOL/NETLOGON |
| GPO-005 | Gefährliche Benutzerrechte (Debug, Backup, Treiber laden, Delegierung, lokale/RDP-Anmeldung) in GPOs von Domäne/DCs für unerwartete Principals |
| GPO-004 | Unsichere Sicherheitsoptionen in GPOs von Domäne/DCs (NTLMv1/LM-Hash, SMB-/LDAP-Signing, anonyme Auflistung, Zerologon) |
| GPO-006 | LLMNR nicht per Gruppenrichtlinie deaktiviert |
| GPO-007 | WSUS-Server per Gruppenrichtlinie über HTTP konfiguriert |
| GPO-008 | PowerShell-Skriptblockprotokollierung nicht per Gruppenrichtlinie aktiviert |
| GPO-009 | Kerberos-Armoring (FAST) auf den Domain Controllern nicht aktiviert |
| GPO-010 | UNC Hardened Paths für SYSVOL/NETLOGON abgeschwächt |
| GPO-011 | Microsoft Defender Antivirus per Gruppenrichtlinie deaktiviert |
| GPO-012 | Unsichere Gastanmeldungen (SMB) per Gruppenrichtlinie erlaubt |
| GPO-013 | Erwartete Überwachungsrichtlinie auf Domain Controllern fehlt |
| GPO-014 | Domain Controller lehnen Kennwortänderungen von Computerkonten ab |
| GPO-015 | Auflistung von Netzwerksitzungen (NetSessionEnum) nicht eingeschränkt |
| GPO-016 | GPO fügt Jeder/Authentifizierte Benutzer/Domänen-Benutzer zu lokalen Gruppen hinzu |
| GPO-017 | GPO vergibt gefährliche Benutzerrechte an breite Gruppen |
| GPO-018 | Skript-Dateiendungen werden nicht im Editor geöffnet (GPP Ordneroptionen) |
| GPO-019 | SeTrustedCredManAccessPrivilege per Gruppenrichtlinie vergeben |
| GPO-020 | Defender-ASR-Regeln nicht per Gruppenrichtlinie gesetzt |
| GPO-021 | WSUS über HTTP darf den Proxy des Benutzers verwenden |
| GPO-022 | Skripte oder Dateien von Servern außerhalb der Gesamtstruktur |
| GPO-023 | Skript-Programme (wscript, mshta, …) ohne ausgehende Firewall-Blockierregel |
| GPO-024 | Remotedesktop ohne Zeitlimits oder mit Druckerumleitung |
| GPO-025 | Kerberos-Armoring (FAST) auf den Clients nicht aktiviert |
| GPO-026 | LDAP Channel Binding auf den Domain Controllern nicht per GPO aktiviert |
| GPO-027 | Keine Anmeldesperre für Domänen-Admins auf Arbeitsplätzen und Servern |
| GPO-028 | Skripte und Programme in SYSVOL durch normale Benutzer änderbar |
| PRIV-017 | Dienstkonten mit Administratorrechten ohne SPN (Erkennung über den Namen) |
| PRIV-018 | Privilegierte Konten werden mit Entra ID synchronisiert |
| ACL-008 | Delegiertes Leserecht auf LAPS-Kennwörter |
| ACL-009 | gMSA-Kennwort für breite Gruppen abrufbar |
| ACL-010 | Wer darf weitere GPOs ändern und an OUs oder Standorten verknüpfen |
| DOM-038 | Druckwarteschlange läuft auf Domain Controllern |
| DOM-039 | Veraltete TLS-/SSL-Protokolle auf Domain Controllern |
| DOM-040 | SMBv1 auf Domain Controllern aktiv |
| DOM-041 | NetBIOS über TCP/IP auf Domain Controllern aktiv |
| DOM-042 | Updatestand der Domain Controller |
| DOM-043 | DNS-Zonenübertragung erlaubt |

GPO-Checks lesen SYSVOL (`\\<DC>\SYSVOL\<domäne>\Policies` und `\scripts`) per SMB mit dem Windows-Anmeldekonto, nur lesend.
Bei `--simple-bind` von einem Rechner außerhalb der Domäne ist SYSVOL meist nicht erreichbar; die Checks sind dann „nicht anwendbar“.

## Benutzung

```text
Woodpecker                              # Domäne + DC automatisch, Kerberos als aktueller Benutzer
Woodpecker --save-snapshot -o C:\Temp   # zusätzlich Woodpecker_<domäne>_<datum>.snapshot.json
Woodpecker --server dc02.corp.example   # bestimmten DC verwenden
Woodpecker --ldaps                      # LDAPS statt LDAP 389 + Kerberos-Sealing
Woodpecker --simple-bind --user auditor@corp.example   # Kennwort wird interaktiv abgefragt
Woodpecker --from-snapshot Woodpecker_corp.example_2026-12-17.snapshot.json   # offline
```

DOM-038..043 lesen direkt von jedem DC (nur lesend): Remote-Registry über `reg.exe`, die Spooler-Pipe und
das Datum von `ADMIN$\System32\ntoskrnl.exe`. Dafür braucht das Windows-Anmeldekonto Adminrechte auf den DCs,
sonst sind diese Checks „nicht anwendbar“. GPO-028 liest die Dateirechte in SYSVOL über PowerShell (`Get-Acl`).
EDR-Software kann diese Aufrufe melden.

Rechte: ein normales Domänenkonto genügt für fast alles. FGPPs (Password Settings Objects)
sind standardmäßig nur für Domain Admins lesbar; DOM-002 weist darauf hin, wenn der Scan ohne diese Rechte lief.

Child-Domäne: Enterprise Admins und Schema Admins liegen in der Root-Domäne. Woodpecker baut dafür eine
zweite Verbindung zum selben DC auf Port 3268 (mit `--ldaps` 3269) auf. Voraussetzung: Der DC ist
Global Catalog und die Anmeldung läuft über Kerberos. Andernfalls erscheint ein Hinweis im Report;
dann mit `--server` einen GC-DC angeben.

**Snapshot-Dateien und Reports enthalten Kundendaten** (Kontonamen, SIDs, Rechte).
Vertraulich behandeln und nach Übergabe löschen.

## Bauen

Voraussetzung: Rust ≥ 1.85 (`rustup`).

### Windows, MSVC (empfohlen für Releases)

Braucht „Visual Studio Build Tools“ mit C++-Workload.

```powershell
rustup default stable-x86_64-pc-windows-msvc
$env:RUSTFLAGS = "-C target-feature=+crt-static"   # keine VC-Runtime-DLL nötig
cargo build --release
# Ergebnis: target\release\Woodpecker.exe
```

### Windows, GNU (ohne Visual Studio)

Braucht MinGW-w64 im PATH (`dlltool`, `gcc`), z. B. `winget install BrechtSanders.WinLibs.POSIX.UCRT`.

```powershell
rustup default stable-x86_64-pc-windows-gnu
cargo build --release
```

Das Ergebnis hängt nur von System-DLLs ab (UCRT ist ab Windows 10 / Server 2016 Bestandteil des OS).

### Cross-Compile Linux → Windows

```bash
sudo apt install mingw-w64
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
# Ergebnis: target/x86_64-pc-windows-gnu/release/Woodpecker.exe
```

Der Kerberos-Teil (SSPI) wird dabei für Windows gebaut; auf dem Linux-Buildhost ist kein krb5 nötig.


## Tests

```bash
cargo test                                  # Parser, Collector (Fake-Directory), Konfiguration
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
```

Kein Test braucht ein echtes AD.

## Release

1. Version in `Cargo.toml` erhöhen (steht im Report und im Snapshot).
2. `cargo test`, beide `cargo clippy`-Aufrufe oben: alles grün.
3. `cargo build --release` (Windows: MSVC mit `crt-static` oder GNU, siehe oben).
4. Rauchtest offline: `Woodpecker --from-snapshot <älterer Snapshot>` muss einen Report erzeugen
   (prüft, dass alte Snapshots lesbar bleiben).
5. Rauchtest live in einer Testdomäne, möglichst auch in einer Child-Domäne.
6. Prüfsumme für die Übergabe: `Get-FileHash target\release\Woodpecker.exe -Algorithm SHA256`.
7. Tag `vX.Y.Z` setzen und GitHub-Release mit `Woodpecker.exe` und `SHA256SUMS.txt` anlegen
   (`gh release create vX.Y.Z target\release\Woodpecker.exe SHA256SUMS.txt`). Der Dateiname der
   exe muss gleich bleiben, sonst bricht der `latest/download`-Link.
