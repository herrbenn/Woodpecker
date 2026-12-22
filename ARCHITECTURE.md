# Woodpecker – Architektur

## Grundprinzipien

1. **Nur lesen.** Der `Directory`-Trait hat nur `search`. Es gibt keinen Aufruf von add/modify/delete/modifydn.
2. **Einmal sammeln, offline auswerten.** Der Collector erzeugt einen `Snapshot`. Checks lesen nur den Snapshot.
3. **Testbar ohne AD.** Parser und Collector laufen in Tests gegen ein In-Memory-`FakeDirectory`.

## Datenfluss

```text
CLI/config.toml ─► Settings
                     │
discovery ──► connect (389, anonymer rootDSE) ──► bind (Kerberos | Simple/LDAPS)
                     │
collector ── Directory::search (paged) ──► RawEntry ──► parse ──► Snapshot ──► (optional) snapshot.json
                                                                     │
                                              checks (M2+, reine Funktionen) ──► Findings
                                                                     │
                                              report (M2/M3) ──► .json / .html / Konsole
```

## Module

| Modul | Aufgabe |
|---|---|
| `cli` | clap-Argumente |
| `config` | `config.toml` (neben der Binary oder `--config`), Merge mit CLI, Schwellenwerte |
| `ldap::discovery` | Domäne aus `--domain` / `USERDNSDOMAIN` / krb5.conf; DC-Kandidaten aus `--server` / `LOGONSERVER` / Domänenname |
| `ldap::conn` | ldap3-Verbindung, Bind, paged Search, SD-Flags-Control, Who-am-I |
| `ldap::entry` | `RawEntry`: bibliotheksunabhängig, Attributnamen case-insensitive, alle Werte als Bytes, Range-Parsing |
| `ldap::rootdse` | Naming Contexts, DC-FQDN, Functional Levels |
| `collector` | Sammelabfragen, Range Retrieval (> 1500 Mitglieder), Warnungen statt Abbruch bei optionalen Teilen |
| `collector::parse` | `RawEntry` → Modell, reine Funktionen |
| `model` | `Snapshot`, `Account`, `Group`, `Trust`, `PasswordPolicy`, `Sid`, Zeit- und Flag-Konstanten |
| `checks` (M2) | `trait Check`, Registry, `Finding` |
| `report` (M2/M3) | JSON, HTML, Konsole |
| `security` (M4) | Security-Descriptor-/ACE-Parser, Extended-Rights-GUIDs |

### Geplante Check-Schnittstelle (M2)

```rust
pub trait Check: Sync {
    fn id(&self) -> &'static str;            // z. B. "PRIV-001"
    fn title(&self) -> &'static str;
    fn category(&self) -> Category;          // Privilegiert, Kerberos, Hygiene, Domäne, ACL
    fn run(&self, ctx: &Context) -> Vec<Finding>;
}
// Context = &Snapshot + vorberechnete Indizes (SID→Objekt, DN→Objekt,
// rekursive Gruppenmitgliedschaft, Menge privilegierter Principals) + Thresholds.
pub fn registry() -> Vec<Box<dyn Check>>;   // neue Checks: eine Datei + eine Zeile hier
```

`Finding` enthält ID, Titel, Kategorie, Schweregrad, Befund, betroffene Objekte, Begründung, Empfehlung, Referenz.

### Phase 2 (nur vorgesehen)

- **SYSVOL/GPP**: neuer Collector `collector::sysvol` (SMB-Lesezugriff) befüllt neues Snapshot-Feld `sysvol: Option<SysvolData>` (`#[serde(default)]`, alte Snapshots bleiben lesbar).
- **GPO-Rechte/Links**: zusätzliche Sammelabfrage `(objectClass=groupPolicyContainer)` + `gPLink` an OUs; SD-Parser aus M4 wiederverwenden.
- **AD CS**: Abfrage `CN=Public Key Services,CN=Services,<config>` (Templates, Enrollment Services); Checks ESC1–ESC8 als normale `Check`-Implementierungen.

## Datenmodell (Snapshot-JSON, Formatversion 1)

- Zeiten: Unix-Sekunden UTC. Altersberechnungen nutzen `collected_at`, nicht „jetzt“ → reproduzierbar offline.
- SIDs als String (`S-1-5-21-…`), Binärdaten (Security Descriptors) als Hex.
- `warnings`: nicht fatale Probleme (fehlende Rechte, nicht vorhandene Container).

## Abhängigkeiten

| Crate | Grund |
|---|---|
| `ldap3` (sync, tls-native, gssapi) | Einziger ausgereifter LDAP-Client in Rust; paged Search, Raw-Controls, SASL GSSAPI mit Sealing und Channel Binding |
| `serde`, `serde_json` | Snapshot und JSON-Report |
| `thiserror` | Fehlertyp der Bibliothek |
| `anyhow` | Fehlerkontext nur in `main` |
| `clap` (derive, minimale Features) | CLI mit Hilfe-Text; Alternative `lexopt` spart wenig, kostet Komfort |
| `toml` (nur parse) | `config.toml` |
| `rpassword` | Kennwortabfrage ohne Echo (Windows-Konsole + Unix) |

Bewusst **nicht** verwendet: chrono/time (eigene 40 Zeilen Datumscode), DNS-Resolver (Domänenname löst auf DCs auf; DC-FQDN kommt aus rootDSE), Template-Engine (HTML per `write!` mit Escaping), base64/hex (eigene Hilfsfunktion).

## Authentifizierung

**Windows (Standard):** ldap3-Feature `gssapi` → `cross-krb5` → SSPI-Paket „Kerberos“ mit dem Ticket der aktuellen Anmeldesitzung. Geprüft im Quelltext (ldap3 0.12.1, cross-krb5 0.4): `AcquireCredentialsHandleW("Kerberos")`, `ISC_REQ_CONFIDENTIALITY | ISC_REQ_MUTUAL_AUTH`.
- Port 389: SASL-Sicherheitsschicht „privacy“ (Verschlüsselung) → erfüllt „LDAP server signing requirements = Require signing“.
- LDAPS: Channel-Binding-Token `tls-server-end-point` → erfüllt „LDAP server channel binding token requirements = Always“.
- SPN: `ldap/<dnsHostName aus rootDSE>`. Deshalb verbindet das Tool zuerst anonym, liest rootDSE und bindet dann mit dem echten DC-FQDN (eine IP oder ein Alias würde Kerberos brechen).
- Kein NTLM-Fallback. Falls nötig: `--simple-bind`.

**Linux:** keine Zielplattform (Woodpecker ist Windows-only). Linux dient höchstens als Buildhost für den Cross-Compile nach Windows.

**Fallback Simple Bind:** nur über LDAPS (erzwungen), Benutzer per `--user`/Prompt, Kennwort immer per Prompt ohne Echo, nie in CLI, Config oder Log. Leeres Kennwort wird abgelehnt (wäre sonst ein anonymer Bind).

**Alternative, falls ldap3/gssapi irgendwo scheitert:** `windows`-Crate direkt mit SSPI „Negotiate“ + eigener SASL-GSS-SPNEGO-Bind. Mehr Code, aber mit NTLM-Fallback. Derzeit nicht nötig.

## Meilensteine

| | Inhalt | Status |
|---|---|---|
| M1 | CLI, Config, Discovery, Verbindung, Kerberos/Simple Bind, rootDSE, Sammeln von Domäne, Konten, Gruppen (inkl. Range), FSPs, Trusts, FGPPs, Papierkorb, LAPS-Schema; Snapshot speichern/laden | erledigt |
| M2 | Check-Trait, Registry, Kontext-Indizes (rekursive Mitgliedschaft inkl. primaryGroupID), Checks PRIV-001…005, KRB-001…003, HYG-001, JSON-Report, Kategorie-Scores, Konsolenfazit | erledigt |
| M3 | Restliche Nicht-ACL-Checks (Delegation, Enc-Types, Hygiene, Domänenkonfiguration, LAPS-Abdeckung, Trusts), Scoring, HTML-Report | erledigt |
| M4 | SD-Flags-Sammelabfrage (adminCount=1, Gruppen, Domain-Root, AdminSDHolder), SD/ACE-Parser, DCSync, gefährliche Rechte, Owner-Check, RBCD-Auswertung | erledigt |
| M5 | Härtung: Enterprise/Schema Admins aus Root-Domäne (Child-Domänen), Release-Doku (Linux entfällt, Windows-only) | erledigt |

## Unsicherheiten (AD-Interna)

Sicher (MS-ADTS/MS-DTYP/MS-KILE): UAC-Flags, sAMAccountType-Werte, groupType, pwdProperties, trustAttributes, SID-Format, FILETIME, SD-Flags-OID, Range-Retrieval-Format, rootDSE-Attribute.

Ziemlich sicher, bitte im ersten Kundenlauf gegenprüfen:
- AD-Papierkorb: `msDS-EnabledFeatureBL` am Objekt `CN=Recycle Bin Feature,CN=Optional Features,…` ist bei aktiviertem Papierkorb gefüllt.
- `msLAPS-PasswordExpirationTime` hat wie `ms-Mcs-AdmPwdExpirationTime` FILETIME-Format (Integer8).
- Functional-Level-Wert 10 = Windows Server 2025 (8 und 9 sind unbelegt).
- objectClass des dMSA (Server 2025): `msDS-DelegatedManagedServiceAccount`.
- `maxPwdAge = 0` bedeutet in der GPO „läuft nie ab“; im Modell wird 0 als `Seconds(0)` gespeichert, die Interpretation erfolgt im Check (M3).

ANSSI-Referenzen in den Checks (bitte gegen die aktuelle ANSSI-Liste prüfen): `vuln1_privileged_members`,
`vuln1_krbtgt`, `vuln1_spn_priv`, `vuln1_kerberos_properties_preauth_priv`, `vuln2_kerberos_properties_preauth`.
Weitere ANSSI-IDs habe ich bewusst weggelassen, weil ich mir bei der genauen Bezeichnung nicht sicher bin.

Schweregrad-Regeln M2 (eigene Festlegung, anpassbar): Operator-Gruppen/Schema Admins nicht leer → Mittel;
> 5 aktive Domain Admins → Mittel, > 10 → Hoch; krbtgt > 365 Tage → Mittel, > 730 Tage → Hoch;
AS-REP oder PASSWD_NOTREQD bei privilegiertem Konto → eine Stufe höher. Score je Kategorie:
100 − (Kritisch 40, Hoch 20, Mittel 10, Niedrig 3, Info 0) je Befund, minimal 0.

Bekannte Lücke M1: In einer Child-Domäne liegen Enterprise Admins/Schema Admins in der Root-Domäne. Lösung in M5 über Global Catalog (Port 3268, `member` universaler Gruppen wird repliziert).

Umsetzung und Unsicherheiten M5:
- Nur in einer Child-Domäne baut `app` nach dem Sammeln eine zweite Verbindung zum selben DC auf Port 3268/3269 auf. Gelesen werden objectSid der Root-Domäne (`forest.root_domain_sid`) und die Gruppen mit RID 519/518, die an `snapshot.groups` angehängt werden. Damit lösen PRIV-001 (Mitglieder), PRIV-004 (verwaistes adminCount) und die Tier-0-Erkennung der ACL-Checks diese Gruppen auf. Mitglieder aus der Root-Domäne erscheinen als nicht auflösbare DNs.
- Annahme: Der DC ist Global Catalog (in kleinen Gesamtstrukturen üblich). Sonst schlägt die Verbindung fehl, und es erscheint ein Hinweis mit `--server`. Kein SRV-Lookup nach `_gc._tcp`.
- Nur mit Kerberos: Beim Simple Bind wird das Kennwort nach dem ersten Bind verworfen und nicht erneut abgefragt.
- Unsicher: Kerberos-Bind am GC-Port mit SPN `ldap/<dc-fqdn>` (ldap3 nutzt fest den Dienst „ldap“). Das sollte funktionieren, weil beide SPNs auf dem DC-Computerkonto liegen; in einer echten Child-Domäne prüfen.
- adminCount liegt nicht im Partial Attribute Set des GC; die Root-Gruppen haben im Snapshot daher adminCount = false (für die Checks unerheblich). Security Descriptors der Root-Gruppen werden nicht gelesen.
- Unter Windows (GNU-Toolchain, Rust 1.100) sind `cargo test`, beide Clippy-Varianten und der Release-Build grün.

Unsicherheiten M3:
- Supportende-Daten der Betriebssysteme (HYG-006) sind fest im Code hinterlegt und müssen bei neuen Versionen gepflegt werden. ESU-Verträge sind aus dem AD nicht erkennbar.
- Trust-Richtung (DOM-007): SID-Filterung schützt die vertrauende Seite. Daher werden nur Trusts mit OUTBOUND-Anteil (diese Domäne vertraut dem Partner) bewertet. Die Semantik von trustDirection aus Sicht des lokalen TDO ist gegen eine Testumgebung zu verifizieren.
- LAPS-Abdeckung (DOM-006) basiert auf den Ablaufzeit-Attributen. Sind diese für das Prüfkonto nicht lesbar, erscheinen Computer fälschlich ohne LAPS. Konten ohne Windows in operatingSystem (NAS, Linux, vCenter, leer) zählen nicht mit, außer sie haben ein LAPS-Ablaufdatum; ihre Anzahl steht in der Zusammenfassung.
- DOM-002 ohne gefundene PSO: Lief der Scan als Mitglied der Domain Admins dieser Domäne, gilt „keine FGPP vorhanden“, sonst „nicht sichtbar“. Unsicher: Läuft das Tool ohne erhöhte Rechte direkt auf einem DC, kann die Admin-Mitgliedschaft im Token fehlen.
- RBCD (KRB-006) meldet bisher nur das Vorhandensein von msDS-AllowedToActOnBehalfOfOtherIdentity. Die berechtigten Prinzipale löst der SD-Parser in M4 auf.

Umsetzung und Unsicherheiten M4:
- Erfasst werden Owner und DACL (SD-Flags 0x5) von Domain-Root und AdminSDHolder (je eine Base-Abfrage) sowie in einer Sammelabfrage aller Objekte mit adminCount=1, aller DCs/RODCs, von Group Policy Creator Owners und DnsAdmins. Mitglieder nur dieser beiden Gruppen haben kein adminCount; ihre Konten werden nicht geprüft.
- ACL-002 bis 004, GPO-002 und PRIV-012 fassen gleiche Rechte desselben Principals zu einer Zeile mit allen Objektnamen zusammen (SDProp kopiert dieselben ACEs auf jedes geschützte Objekt). Die Zusammenfassung zählt weiter jede einzelne Berechtigung.
- Ausgewertet werden nur wirksame Allow-ACEs (nicht INHERIT_ONLY). Deny-ACEs werden ignoriert. Ein gemeldetes Recht kann also durch ein Deny aufgehoben sein (selten, dann False Positive).
- Property-Sets (z. B. „Public Information“) und Rechte über die Gruppenmitgliedschaft des Prinzipals in nicht privilegierten Gruppen werden nicht aufgelöst. Gemeldet wird der direkt eingetragene Principal.
- Als privilegiert (Tier 0) gelten SYSTEM, Enterprise DCs, SELF, CREATOR OWNER, Administrators, Domain Admins, DCs, RODCs, Key Admins, alle Mitglieder und verschachtelten Gruppen der privilegierten Gruppen, alle DC-Konten sowie SIDs mit RID 498/518/519/527 aus Domänen dieses Forests (eigene Domäne, Root-SID aus dem GC, Trust-Partner mit WITHIN_FOREST). Enterprise Admins vertrauter fremder Forests gelten nicht als Tier 0. Eine NULL-DACL wird als „Everyone: Vollzugriff“ (Kritisch) gemeldet.
- Die verwendeten GUIDs (DS-Replication-Get-Changes(-All), User-Force-Change-Password, member, servicePrincipalName, msDS-KeyCredentialLink, msDS-AllowedToActOnBehalfOfOtherIdentity, gPLink) sind in allen Gesamtstrukturen gleich; Quelle MS-ADA/MS-ADTS. Gegen eine echte Umgebung gegenprüfen.
- Snapshots aus M1–M3 enthalten keine Security Descriptors; die ACL-Checks sind dann „nicht anwendbar“ und die Kategorie wird nicht bewertet.

Erweiterung nach M5 (`checks/hardening.rs`, 5 Checks, nur LDAP):
- HYG-009 liest zusätzlich `description` der Konten. Gemeldet wird nur das gefundene Schlüsselwort, nie der Text (der Bericht soll kein Kennwort enthalten). Schlüsselwortliste ist bewusst grob; Fehlalarme möglich (z. B. „Passwort-Reset-Dienst“).
- DOM-009: 7. Zeichen von dSHeuristics (fLDAPBlockAnonOps) = „2“ erlaubt anonyme LDAP-Operationen. Quelle MS-ADTS 6.1.1.2.4.1.2; gegen eine Testumgebung prüfen. Snapshots vor dieser Version zeigen „bestanden“, weil das Attribut nicht erfasst wurde.
- DOM-019: weitere dSHeuristics-Zeichen (1-basiert, MS-ADTS dSHeuristics): 8 fAllowAnonNSPI ≠ „0“ = Hoch; 21 DoNotVerifyUPNAndOrSPNUniqueness ≠ „0“ = Mittel; 28 AttributeAuthorizationOnLDAPAdd und 29 BlockOwnerImplicitRights (CVE-2021-42291, KB5008383): „2“ = Mittel (Schutz aus), „0“ = Niedrig (nur Audit), „1“/„3“ = ok; 3 fDoListObject = „1“ = Niedrig. Eine Zeile je Einstellung, Gesamtstufe = schlimmste. Position 7 (DOM-009) und 16 (DOM-012) bewusst nicht doppelt. Unsicher: nicht gesetzte Zeichen 28/29 werden nicht gemeldet (Patchstand der DCs unbekannt, Standard je nach Update-Stand Audit oder Erzwingung); die Semantik der Werte 0/1/2 stammt aus KB5008383, MS-ADTS nennt 0–3 ohne Einzelbedeutung. fDoListObject ist eine bewusste Konfiguration und daher nur ein Hinweis.
- PRIV-006 erwartet: Benutzer 513 oder 514, Computer/(g/d)MSA 515, DC 516, RODC 521. Vertrauenskonten werden nicht bewertet.
- PRIV-007: msDS-GroupMSAMembership (SD) privilegierter gMSA; jeder Nicht-Tier-0-Principal mit Allow-ACE gilt als Leser. Unsicher: ob das Attribut für normale Benutzer lesbar ist – falls nicht, meldet der Check „nicht anwendbar“ statt „bestanden“. Nicht privilegierte gMSA werden bewusst nicht bewertet (Delegation an Server ist dort der Normalfall).
- HYG-010: Woodpecker fragt userPassword/unixUserPassword/msSFU30Password ab, speichert aber nur die Namen gesetzter Attribute, nie die Werte (Test `password_attribute_names_only`). Unsicher: Ob userPassword bei aktivem fUserPwdSupport (dSHeuristics) überhaupt lesbar zurückkommt.
- PRIV-011: zählt aktivierte Benutzerkonten (kein gMSA/Computer), die über `privileged_accounts()` (rekursiv, inkl. primaryGroupID, dedupliziert) in privilegierten Gruppen sind. Mittel ab > `privileged_accounts_warn` (50), Hoch ab > `privileged_accounts_high` (100); beide in `[thresholds]` konfigurierbar. Absolute Werte, keine Relation zur Benutzerzahl. Unsicher: Die Gruppenliste enthält auch Operator-Gruppen; große Umgebungen mit Delegationsmodell über Gruppen können legitim darüber liegen (Schwellwert anheben).
- KRB-008: jedes Konto (auch deaktiviert, wird im Detail vermerkt), dessen msDS-AllowedToDelegateTo auf den Ticket-Dienst zeigt: Dienstklasse `krbtgt` oder `krbtgt_<n>`, `kadmin/changepw` oder ein SPN von krbtgt (RID 502) bzw. eines RODC-krbtgt (Vergleich ohne Groß-/Kleinschreibung). Immer Kritisch. Unsicher: andere KDC-Aliase werden nicht erkannt.
- DOM-020: Trusts (nicht Intra-Forest, nicht MIT, nicht deaktiviert) mit trustAttributes-Bit 0x800 (CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION, MS-ADTS 6.1.6.7.9). Hoch bei Trust mit INBOUND-Anteil (der Partner vertraut uns: TGTs eigener Benutzer und DCs können auf seine Server gelangen), Mittel bei rein ausgehendem Trust. Ohne gesetztes Bit gilt die Windows-Voreinstellung (aus, seit KB4490425). Das Bit 0x200 (NO_TGT_DELEGATION) wird nur als Hinweis ausgegeben. Unsicher: Richtungszuordnung des Risikos ist aus der Dokumentation abgeleitet, nicht gegen eine Testumgebung geprüft.
- PRIV-008: RID-500-Konto mit lastLogonTimestamp jünger als 35 Tage (fest). lastLogonTimestamp hinkt bis ~14 Tage nach; einzelne Notfall-Anmeldungen lösen den Check ebenfalls aus.
- HYG-011: aktivierte Konten mit SMARTCARD_REQUIRED und pwdLastSet älter als 365 Tage (fest). Unsicher: Ist auf Domänenebene msDS-ExpirePasswordsOnSmartCardOnlyAccounts aktiv, rollt AD den Hash selbst – dann sollte pwdLastSet ohnehin aktuell sein; das Attribut wird nicht separat gelesen.
- PRIV-009: aktivierte Konten in privilegierten Gruppen mit whenCreated jünger als 30 Tage (fest), Niedrig. Erkennt nur das Anlegedatum, nicht den Zeitpunkt der Gruppenaufnahme; ein altes Konto, das neu in Domain Admins kam, fällt nicht auf (dafür fehlen Replikationsmetadaten der Mitgliedschaft).
- PRIV-010: deaktivierte Konten in privilegierten Gruppen (rekursiv), Niedrig.
- HYG-013: aktivierte Benutzer mit pwdLastSet = 0 und whenCreated älter als 30 Tage (fest); Niedrig, mit privilegierten Konten Mittel. Konten ohne whenCreated werden nicht bewertet.
- DOM-013: `wellKnownObjects` des Domänenkopfs (GUIDs AA3128… Computer, A9D1CA… Benutzer). Befund (Niedrig), wenn das Ziel noch `CN=Computers`/`CN=Users` ist. Nicht anwendbar, wenn das Attribut nicht lesbar war.
- DOM-014: ein Subtree-Suchlauf über alle `organizationalUnit` mit Owner+DACL. „Geschützt“ = Deny-ACE für Everyone mit Delete oder Delete Subtree, nicht nur vererbbar (`SecurityDescriptor::protects_from_deletion`). OUs mit unlesbarem SD zählen nicht als ungeschützt. Der Bericht listet höchstens 50 OUs, die Zusammenfassung nennt die Gesamtzahl. Unsicher: Eigene Deny-ACEs für andere Principals (statt Everyone) werden nicht als Schutz gewertet.
- DOM-012: 16. Zeichen von dSHeuristics als Hex-Maske (1 Account, 2 Server, 4 Print, 8 Backup Operators); jedes gesetzte Bit ist ein Befund (Mittel). Fehlt das Attribut oder ist es kürzer, gilt der Standard „0“.
- HYG-012: Konto `AZUREADSSOACC$` (Name ohne Beachtung der Schreibweise), Kennwortalter über 30 Tage = Niedrig, über 180 Tage oder nie gesetzt = Mittel, über 365 Tage = Hoch (wie PingCastle T-AzureADSSO). LAPS- und Inaktivitätsprüfung (DOM-006, HYG-005) lassen das Konto aus. Fest eingebaut. Ohne dieses Konto „bestanden“ (kein Entra-SSO).
- DOM-011: aktivierte DCs mit pwdLastSet älter als 45 Tage (Standard-Wechsel alle 30 Tage). Fest eingebaut, nicht konfigurierbar.
- HYG-014: aktivierte Nicht-DC-Computer, die nach HYG-005-Logik aktiv sind und deren pwdLastSet ≥45 Tage (Niedrig) bzw. ≥90 Tage (Mittel) vor lastLogonTimestamp liegt (wie PingCastle S-PwdLastSet-45/-90); ≥3 Jahre bei ≥3 Jahre altem Objekt wird als möglicher Cluster-Name markiert. Schwellen fest als Konstanten. Unsicher: Nicht-Windows-Systeme (Samba, Appliances) und Rechner mit DisablePasswordChange sind legitime Treffer; lastLogonTimestamp hat bis zu 14 Tage Verzögerung.
- HYG-015: Konten und Gruppen, deren DN `\0ACNF:` enthält oder deren sAMAccountName mit `$duplicate-` beginnt (Niedrig). Doppelte sAMAccountName können in AD nicht vorkommen und werden nicht gesondert geprüft. Unsicher: Konfliktobjekte außerhalb von Konten/Gruppen werden nicht gelesen.
- HYG-016: aktivierte Benutzer/Computer mit pwdLastSet vor whenCreated der Gruppe mit RID 521 (Read-only Domain Controllers), die mit dem ersten 2008-DC entsteht; Niedrig, Mittel bei privilegierten Konten; nicht anwendbar bei Domänenebene <2 oder ohne diesen Zeitpunkt (Snapshots vor 0.3.1). Der zweite PingCastle-Zweig (SPN-Konten ohne AES-Bit) wird bewusst nicht doppelt gemeldet, siehe Verschlüsselungstypen-Check.
- HYG-017: Gruppe `<NetBIOS>$$$` vorhanden (Niedrig); ohne NetBIOS-Namen nicht anwendbar.
- DOM-021: aktivierte DCs ohne lastLogonTimestamp seit über 45 Tagen (fest, Mittel); Entra-ID-Kerberos-Objekte (AzureADKerberos, krbtgt_AzureAD) ausgenommen.
- DOM-022: genau ein DC-Konto (Niedrig); Entra-Platzhalter zählen nicht, RODCs zählen mit.
- DOM-023: DC-Konten mit unplausiblen UAC-Flags (RWDC ohne TRUSTED_FOR_DELEGATION, SERVER_TRUST zusammen mit PARTIAL_SECRETS, RODC ohne WORKSTATION_TRUST) oder außerhalb von OU=Domain Controllers (Mittel). primaryGroupID bleibt bei PRIV-006. Unsicher: PingCastles exakte Soll-UAC-Werte (0x82000 / 0x5001000) wurden nicht gegen den Quelltext geprüft, daher nur die genannten Teilmengen; Konfigurationspartition (Server-/NTDS-Settings-Objekte) wird nicht abgeglichen. KRB-009 bleibt unbelegt (kein passender Katalogeintrag mit vorhandenen Daten).
- DOM-010: Alter aus msDS-ReplAttributeMetaData (Eintrag dSASignature, ftimeLastOriginatingChange) am Domänenobjekt, Schwellwert `backup_max_age_days` (Standard 7). Unsicher: dwVersion 1 wird als „vermutlich nie gesichert“ gedeutet; Backup-Software, die die AD-Backup-API nicht nutzt (reine VM-Snapshots), wird nicht erkannt. Gegen eine Testumgebung mit Windows Server Backup prüfen.
- DOM-008 erkennt Everyone/ANONYMOUS LOGON/Authenticated Users nur, wenn sie als Foreign Security Principal im Container CN=ForeignSecurityPrincipals sichtbar sind (Standard).

RODC-Kennwortreplikation (`checks/rodc.rs`, DOM-015..018, Kategorie Domänenkonfiguration):
- Erfasst wird eine zusätzliche Subtree-Suche nach RODC-Computerobjekten (userAccountControl-Bit 0x04000000) mit msDS-RevealOnDemandGroup, msDS-NeverRevealGroup, msDS-RevealedUsers (DN-Binary, nur die DNs, mit Range-Retrieval) und msDS-KrbTgtLink. `Snapshot.rodcs`: `None` = nicht gelesen (alter Snapshot oder Suche verweigert, Warnung), `Some([])` = kein RODC. Ohne RODC sind alle vier Checks „nicht anwendbar“.
- Tier 0 = privilegierte Gruppen (Context) oder SDProp-geschützt; RODC-Computerkonten sind ausgenommen. Listeneinträge werden rekursiv (inkl. primaryGroupID) zu Konten aufgelöst; die Verweigerungsliste hat Vorrang.
- DOM-015 (Kritisch): Tier-0-Konten in Erlaubnisliste minus Verweigerungsliste. Ein Eintrag „Domain Users“ trifft über die Primärgruppe auch Administratoren.
- DOM-016 (Kritisch): Tier-0-Konten in msDS-RevealedUsers, ohne den RODC selbst und sein krbtgt_N. Unsicher: Format „B:n:hex:DN“ und Lesbarkeit für normale Benutzer nicht gegen echtes AD geprüft; unlesbar ist von leer nicht unterscheidbar (Unterschätzung).
- DOM-017 (Mittel bei leerer Verweigerungsliste, sonst Niedrig): leere Liste, oder Tier-0-Konten weder in Verweigerungs- noch Erlaubnisliste (Letztere gehören zu DOM-015). Unsicher: DnsAdmins, Print Operators, Replicator, Key Admins sind im Standard nicht in der Verweigerungsliste und erzeugen ein Niedrig; „leer“ kann auch „nicht lesbar“ sein.
- DOM-018 (Hoch bei privilegiert, Mittel bei aktiviert): Konto aus msDS-KrbTgtLink. Eigene Auslegung (kein PingCastle-Abgleich); Annahme „krbtgt_N ist standardmäßig deaktiviert“ mit `Get-ADUser` prüfen. Das Kennwortalter deckt PRIV-005 ab.
- Unsicher: Foreign Security Principals (Authenticated Users, Everyone) und Gruppen fremder Domänen in den Listen werden nicht aufgelöst (Unterschätzung). SIDHistory und Tokenfilterung werden nicht modelliert. Attributnamen und Semantik stammen aus dem Wissensstand, nicht aus einer Laborprüfung.

GPO/SYSVOL (`collector/sysvol.rs`, `checks/gpo.rs`, Kategorie „Gruppenrichtlinien (GPO/SYSVOL)“):
- Zugriff über den Windows-SMB-Client (`std::fs` auf `\\<DC>\SYSVOL\<domäne>\Policies`), keine zusätzliche Abhängigkeit. DC- und Domänenname werden vorher mit `host_in_domain` streng geprüft, weil sie in einen UNC-Pfad wandern. Authentifizierung ist immer die Windows-Anmeldesitzung, nie die Simple-Bind-Daten.
- Gelesen werden nur die GPP-Dateien Groups/Services/ScheduledTasks/DataSources/Drives/Printers.xml (max. 10 MB, Tiefe 8, keine Symlinks/Junctions). Gespeichert werden GPO-GUID, relativer Pfad, Anzahl der cpassword-Einträge und Kontonamen – **nie** der cpassword-Wert; entschlüsselt wird nichts.
- Sicher: cpassword ist mit dem von Microsoft veröffentlichten AES-Schlüssel verschlüsselt (MS-GPPREF 2.2.1.1.4). Unsicher: GPO-Anzeigenamen werden nicht aufgelöst (nur GUID; `Get-GPO -Guid` hilft). XML wird per Textsuche ausgewertet, nicht geparst – maschinell geschriebene GPP-Dateien nutzen immer doppelte Anführungszeichen.
- GPO-002: groupPolicyContainer aus `CN=Policies,CN=System` (Owner + DACL) und gPLink von Domänenkopf und `OU=Domain Controllers` (Links mit Flag 1 = deaktiviert zählen nicht). Bewertung über `acl::rights_outcome` mit `Target::Gpo`: jede Schreibberechtigung, auch auf einzelne Attribute, und ein Nicht-Tier-0-Besitzer gelten als Übernahme. Unsicher: Nur die AD-Seite wird geprüft; die NTFS-Rechte des GPO-Ordners in SYSVOL können abweichen (GPMC hält sie normalerweise synchron). GPOs an anderen OUs, in denen DCs stehen, und Site-verknüpfte GPOs werden nicht erkannt.
- GPO-001 zeigt den GPO-Namen, wenn die GPO-Objekte gelesen werden konnten.
- GPO-004: Der SYSVOL-Scan liest `GptTmpl.inf` (UTF-16LE oder UTF-8), Abschnitt `[Registry Values]`, und speichert nur eine feste Whitelist von DWORD-Werten (LmCompatibilityLevel, NoLMHash, RestrictAnonymous(SAM), EveryoneIncludesAnonymous, SMB-Server-Signing, LdapServerIntegrity, FullSecureChannelProtection, RequireSignOrSeal). Bewertet werden nur GPOs mit aktivem Link auf Domänenkopf oder `OU=Domain Controllers`. Gemeldet wird nur ein *ausdrücklich* unsicherer Wert; fehlende Einstellungen (Betriebssystem-Standard) bleiben unbewertet. Unsicher: Rangfolge/Erzwingung der Links wird nicht ausgewertet – ein unsicherer Wert in einem GPO, das ein anderes GPO mit höherer Priorität überschreibt, ergibt einen Fehlalarm. Werte, die nur per Registry-Preferences oder `registry.pol` gesetzt sind, fehlen.
- GPO-005: Der SYSVOL-Scan liest in `GptTmpl.inf` den Abschnitt `[Privilege Rights]` für zehn Rechte (Debug, TCB, Backup, Restore, Besitz übernehmen, Treiber laden, Delegierung aktivieren, Sync Agent, lokale und RDP-Anmeldung). Erwartet sind Administratoren, SYSTEM, Enterprise DCs, Domain/Enterprise Admins (RID 512/519) und – außer bei Debug/TCB/Besitz/Delegierung – die vier Operator-Gruppen; SeSyncAgentPrivilege darf niemandem gehören. Alles andere ist ein Befund (Hoch, bei Anmelderechten Mittel). Gleiche Einschränkungen wie GPO-004 (Linkrangfolge nicht ausgewertet). Unsicher: Namen statt SIDs in der Datei werden unverändert als „unerwartet“ gemeldet; ein GPO, das ein Recht nur leer setzt, wird nicht gemeldet.
- DOM-031..DOM-034, HYG-018/019, PRIV-014: Trusts ohne AES (nicht innerhalb der Gesamtstruktur), Trust-Objekt länger als 40 Tage unverändert, trustType 1, Schema-Klassen unter `container` mit possSuperiors computer/user, dNSHostName ungleich Kontoname, UPN-Präfix gleich fremdem sAMAccountName, `mail` an privilegierten Konten (gespeichert wird nur ja/nein). Unsicher: DOM-032 nutzt whenChanged als Ersatz für das Alter des Trust-Kennworts; DOM-034 sieht nur direkte Unterklassen; DOM-031 wertet unset als „kein AES“.
- PRIV-015 (BadSuccessor): nur mit DC ab Build 26100. Auf jeder OU zählen Nicht-Tier-0-Besitzer, GenericAll, WriteDacl, WriteOwner und CreateChild (ohne Objekttyp oder auf die dMSA-Klasse; deren schemaIDGUID wird aus dem Schema gelesen). Unsicher: Deny-ACEs werden nicht abgezogen, Container außerhalb von OUs nicht geprüft, der Patchstand der DCs ist per LDAP nicht erkennbar.
- DOM-035: Subnetze aus `CN=Subnets,CN=Sites`; die DC-Adressen löst die Live-Erfassung über den Resolver des ausführenden Rechners auf. IPv6 wird nur bewertet, wenn mindestens ein IPv6-Subnetz existiert.
- ACL-006/007: nur direkt gesetzte (nicht geerbte) Allow-ACEs auf OUs, 007 zusätzlich auf dem Domänenobjekt. Deny-ACEs werden nicht abgezogen, Rechte auf einzelne Attribute zählen bei 006 nicht. Unexpire-Password für Authenticated Users gilt als Standard.
- DOM-036 sieht PSOs nur mit Domain-Admin-Rechten, deshalb nur „Info“. GPO-004 bewertet zusätzlich LimitBlankPasswordUse, Wiederherstellungskonsole und LDAPClientIntegrity; DOM-030 prüft auch OUs.
- GPO-023..025: wie GPO-020 über alle GPOs, nur Computereinstellungen aus Registry.pol (Schlüssel mit den ADMX-Dateien von Windows abgeglichen); Benutzereinstellungen und GPP werden nicht erkannt. GPO-023 akzeptiert jede aktive ausgehende Blockierregel für das Programm, ohne Ports oder Zieladressen zu bewerten; gespeichert wird nur der Programmname. Snapshots bis 0.3.1: nicht anwendbar.
- GPO-026 (Mittel, vgl. PingCastle A-DCLdapsChannelBinding): LdapEnforceChannelBinding aus GptTmpl.inf der verknüpften GPOs; die OU Domain Controllers hat Vorrang vor der Domäne, 1 und 2 gelten als ok. PingCastle misst dagegen am DC. Unsicher: lokal oder per GPP-Registry gesetzte Werte werden nicht erkannt (dann Fehlalarm). Nicht umgesetzt: A-DCLdapsProtocolAdvanced (TLS 1.0/1.1 an Port 636), weil Schannel auf dem Scan-Rechner alte Protokolle selbst sperren kann und das Ergebnis dann falsch „bestanden“ wäre.
- DOM-037 (Info, wie PingCastle A-RootDseAnonBinding): DenyUnauthenticatedBind=1 in msDS-Other-Settings. Das Betriebssystem der DCs wird nicht berücksichtigt (wirkt erst ab Windows Server 2019).
- HYG-012 meldet zusätzlich fehlendes AES in msDS-SupportedEncryptionTypes (PingCastle S-AesNotEnabled), bei frischem Kennwort als Niedrig. ACL-001 nennt bei Konten mit DCSync-Rechten die Inaktivität nach HYG-004-Schwelle und bei MSOL_-Konten den Sync-Server aus der Beschreibung („… computer NAME …“); fehlt dessen Computerkonto, steht das dabei (Server in anderer Domäne oder Arbeitsgruppe möglich).
- PKI-009..011 bewerten auch Zertifikate, die GPOs in die Speicher Root und CA verteilen (Registry.pol, SystemCertificates), auch ohne Enterprise-CA und auch aus unverknüpften GPOs. Abgelaufene bleiben wie bisher außen vor; PingCastle A-SHA1RootCert meldet sie.
- GPO-020/021, PKI-012, PRIV-016, HYG-022: ASR zählt Regeln aus allen GPOs (OU-Verknüpfungen werden nicht erfasst), Intune-Konfiguration ist unsichtbar; PKI-012 sieht nur die in AD eingetragenen Dienste (msPKI-Enrollment-Servers), nicht /certsrv. Die ASR-GUIDs sind mit der Microsoft-Referenz abgeglichen.
- GPO-022: Servernamen aus scripts.ini, psscripts.ini, Files.xml und scriptPath (gespeichert wird nur der Server). Kurznamen und private IPv4-Adressen gelten als intern. HYG-023: aus msDS-ReplAttributeMetaData aller aktivierten Benutzer, Abweichung über 24 h; kann bei großen Domänen die Erfassung verlangsamen. Beide noch nicht gegen eine echte Domäne geprüft.
- GPO-013..GPO-018: gelesen werden `GptTmpl.inf` ([Event Audit], [Group Membership], [Privilege Rights], ausgewählte [Registry Values]), `audit.csv`, `Groups.xml` (nur Mitgliedschaften) und `FolderOptions.xml`; gespeichert wird nur eine feste Auswahl. Bewertet werden GPOs mit Link auf Domänenkopf oder `OU=Domain Controllers`. Schweregrade: 013 Mittel, 014 Hoch, 015 und 018 Niedrig, 016 und 017 Hoch bis Kritisch. Unsicher: Vereinigung aller verknüpften GPOs ohne Rangfolge/Erzwingung; 015 und 018 sind Abwesenheitsprüfungen und übersehen Einstellungen, die anders (andere OU, Skript) gesetzt sind.
- GPO-Prüfungen melden nur dann „bestanden“, wenn SYSVOL vollständig gelesen wurde (nichts unlesbar, zu tief oder über 10 MB); sonst „nicht anwendbar“.
- GPO-003: Skripte (.bat/.cmd/.ps1/.psm1/.vbs/.kix) unter `Policies` und `scripts` (= NETLOGON) werden zeilenweise auf `-AsPlainText`, `net use … /user:` und `password=`/`pwd=`/`-password ` geprüft; Kommentarzeilen werden übersprungen. Gespeichert werden nur Pfad und Musterbezeichnung, nie die Zeile. Heuristik: Fehlalarme möglich (z. B. `password=` mit Variable), Treffer in UTF-16-Dateien werden nicht erkannt. Deshalb nur „Mittel“ mit Hinweis auf manuelle Prüfung.
- DOM-027: Domänenattribut msDS-ExpirePasswordsOnSmartCardOnlyAccounts (fehlend = nicht aktiv); relevant ab Domänenfunktionsebene 2016 (7) und nur, wenn aktivierte Konten mit SMARTCARD_REQUIRED existieren, Schweregrad Niedrig. Ergänzt HYG-011 (dort der tatsächlich veraltete Hash), ersetzt es nicht. Unsicher: Die Attribut-Semantik stammt aus PingCastle/Microsoft-Doku, nicht aus einer Testumgebung geprüft.
- DOM-028: Existiert CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System unter der Domäne, wird SYSVOL per NTFRS repliziert (Entscheidung wie PingCastle A-NTFRSOnSysvol, Schweregrad Mittel). Nur bei mindestens 2 DCs bewertet. Bei vorhandenem Objekt entscheidet zusätzlich msDFSR-Flags an CN=DFSR-GlobalSettings,CN=System: 32 (Redirected) = Niedrig, 48 (Eliminated, Objekt nur übrig geblieben) = Info, sonst Mittel. Das ist der globale Zielzustand; einzelne DCs können zurückliegen (dfsrmig /getmigrationstate).
- DOM-029: Schema-Objekte (OneLevel unter dem Schema-NC), deren lDAPDisplayName mit „java“ beginnt (RFC 2713), Schweregrad Niedrig. Unsicher: Befüllte Objekte (z. B. javaSerializedData an Konten) werden nicht gezählt; die reine Schema-Präsenz ist der Befund. Prüfung auf Präfix „java“, kein fester Namenssatz.
- DOM-030: ALLOW-ACEs auf Domänenobjekt, AdminSDHolder und GPOs, deren SID in dieser Domäne liegt (RID ab 1000) und zu keinem gesammelten Konto/keiner Gruppe gehört (Auflösung über `Principals`), Schweregrad Niedrig. OUs und Container haben keine erfassten SDs und fehlen. Fremddomänen-SIDs werden nicht gemeldet (nicht auflösbar ohne Trust-Abfrage). Unsicher: Konten, die der Prüfer nicht lesen durfte, erscheinen als nicht auflösbar.
- PRIV-013: adminContextMenu-Werte („Reihenfolge,Text,Befehl“) aller DisplaySpecifiers (alle Sprachen, ein Subtree-Lesezugriff); gespeichert werden nur Werte mit UNC-Pfad. Gemeldet, wenn der Befehl nicht unter \\<Domäne|Gesamtstruktur|NetBIOS>\sysvol liegt, Schweregrad Mittel. Unsicher: Legitime Fremdsoftware oder DFS-Pfade lösen einen Fehlalarm aus; lokale Pfade werden nicht bewertet.
- GPO-006..GPO-012 (Registry.pol): Der SYSVOL-Scan liest `Policies\{GUID}\Machine\Registry.pol` (PReg: Kopf „PReg“ + Version 1, Einträge `[Schlüssel;Wert;Typ;Größe;Daten]` in UTF-16LE; Grenzprüfungen, kaputte Dateien zählen als `unreadable`, `**del.`/`**Delete…`-Anweisungen werden übersprungen). Gespeichert wird nur eine Whitelist (`POL_KEYS` in `collector/sysvol.rs`) als `Sysvol::policy_settings` (GPO, Schlüssel/Wert klein geschrieben, DWORD oder Text) plus Zähler `pol_files`; alles andere wird verworfen. Es zählen nur GPOs, die an Domäne oder `OU=Domain Controllers` verknüpft sind (gleiche Quelle wie GPO-002: `domain_links`/`dc_ou_links`). Ist `pol_files` = 0 (SYSVOL nicht lesbar, älterer Snapshot), sind die Checks „nicht anwendbar“, damit Abwesenheits-Checks nicht fälschlich anschlagen.
  - GPO-006 (Niedrig, Abwesenheit): keine verknüpfte GPO setzt `Software\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast = 0`. Unsicher: Reihenfolge/Vorrang, Erzwingung und Sicherheitsfilterung werden nicht ausgewertet; LLMNR kann auch lokal oder per Sicherheitsvorlage abgeschaltet sein. Daher nur „Niedrig“.
  - GPO-007 (Mittel): `WindowsUpdate\WUServer`/`WUStatusServer` beginnt mit `http://`.
  - GPO-008 (Niedrig, Abwesenheit): keine verknüpfte GPO setzt `PowerShell\ScriptBlockLogging\EnableScriptBlockLogging = 1`. Modulprotokollierung wird nicht geprüft. Unsicher: Setzen Agenten/Preferences den Wert direkt in die Registry, wird das nicht erkannt.
  - GPO-009 (Niedrig, Abwesenheit): nur bei Domänenfunktionsebene >= 2012 (Wert 5); keine verknüpfte GPO setzt `Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters\EnableCbacAndArmor >= 1` (Richtlinie „KDC-Unterstützung für Ansprüche, zusammengesetzte Authentifizierung und Kerberos-Absicherung“, laut MS-ADMX-Dokumentation). Die Client-Seite (`…\System\Kerberos\Parameters`) und der Erzwingungsgrad werden nicht geprüft; ein Wertname für den Erzwingungsgrad konnte nicht verifiziert werden.
  - GPO-010 (Mittel, nur Abschwächung): Einträge unter `NetworkProvider\HardenedPaths` für SYSVOL/NETLOGON (oder `\\*`-Platzhalter), deren Text nicht `RequireMutualAuthentication=1` **und** `RequireIntegrity=1` enthält (Leerzeichen/Groß-/Kleinschreibung egal). Das Fehlen eines Eintrags ist kein Fund: Ab Windows 10/Server 2016 gilt die Härtung standardmäßig; ältere Clients ohne MS15-011 werden nicht erkannt.
  - GPO-011 (Mittel): `Windows Defender\DisableAntiSpyware = 1` oder `…\Real-Time Protection\DisableRealtimeMonitoring = 1`. Unsicher: Gewollt, wenn ein anderer Virenscanner Defender ersetzt; `DisableAntiSpyware` wird von neueren Defender-Versionen teils ignoriert (Manipulationsschutz).
  - GPO-012 (Mittel): `LanmanWorkstation\AllowInsecureGuestAuth = 1`.
  - Nicht aus Registry.pol lesbar: Sicherheitsoptionen (LM-Hash, SMB-Signierung) stehen in GptTmpl.inf; PingCastle-Regeln S-WSUS-NoPinning/-UserProxy und S-TerminalServicesGPO wurden nicht umgesetzt (Registry-Werte nicht verifiziert).
- Offen für weitere GPO-Checks: Anmelderechte und Gruppenmitgliedschaften aus GptTmpl.inf.

AD CS (`model/pki.rs`, `checks/pki.rs`, Kategorie „Zertifikatsdienste (AD CS)“):
- Erfasst per LDAP aus `CN=Public Key Services,CN=Services,<Konfiguration>`: pKIEnrollmentService (Name, DNS, veröffentlichte Vorlagen, SD), pKICertificateTemplate (Flags, EKUs, Anwendungsrichtlinien, SD), SDs von NTAuthCertificates und dem Vorlagen-Container. Drei bis vier Abfragen, nur wenn eine CA existiert.
- Checks: ESC1, ESC2, ESC3, ESC4, ESC5 (nur die genannten Objekte), ESC9, ESC13, ESC15. Bewertet werden nur veröffentlichte Vorlagen und nur Allow-ACEs; „nicht privilegiert“ = nicht Tier 0 nach `acl::Principals`. Schreibrecht = auch WriteProperty auf ein einzelnes Attribut (bewusst streng).
- ESC13: zusätzlich `CN=OID,…` (msPKI-Enterprise-Oid mit msDS-OIDToGroupLink) und msPKI-Certificate-Policy der Vorlagen. Kritisch, wenn die verknüpfte Gruppe Tier 0 ist – das erkennt Woodpecker nur, wenn die Gruppe im Snapshot steht (privilegierte Gruppen); sonst „Hoch“. Unsicher: ob Gruppen-Links auch über andere Objektklassen als msPKI-Enterprise-Oid vorkommen.
- CA-Zertifikatsstärke (PKI-009 bis PKI-011, `checks/pki_certs.rs`, `model/x509.rs`): cACertificate aus `CN=Enrollment Services`, `CN=Certification Authorities` und `CN=AIA` wird mit einem kleinen eigenen DER-Leser (keine neue Abhängigkeit) auf abgeleitete Fakten reduziert (Subject-CN, Schlüsselart/-bits, RSA-Exponent, Signatur-OID und -Hash, notAfter, Root = Issuer gleich Subject); das Rohzertifikat wird nie gespeichert. Gleiche Zertifikate in mehreren Containern werden nur einmal erfasst. `Pki.ca_certs` ist `None` bei älteren Snapshots/ohne Leserechte (Checks dann „nicht anwendbar“). Abgelaufene Zertifikate werden übersprungen (gemessen an `collected_at`).
  - PKI-009: RSA <1024 Bit Kritisch, <2048 Hoch; nur Root-CAs mit <3072 Bit und notAfter nach 2030-01-01 Niedrig. PKI-010: MD2/MD4/MD5/SHA-0 Hoch, SHA-1 Mittel (Root und untergeordnet gleich bewertet, die Rolle steht im Detail). PKI-011: RSA-Exponent <65537 oder DSA-Schlüssel, Mittel.
  - Unsicher: PingCastles genaue Schwellen für A-CertWeakRsaComponent/A-CertWeakDSA wurden nicht gegen den Quelltext geprüft; Schwellen sind konservativ gewählt. Bei Root-Zertifikaten wird die Selbstsignatur von Windows nicht validiert, ein SHA-1-Root ist daher praktisch weniger kritisch als eine SHA-1-Zwischen-CA. EC-Schlüssel werden nicht bewertet (Kurve nicht ausgelesen). Signatur-OIDs außerhalb der Tabelle gelten als „unbekannt“ und werden nicht gemeldet.
  - PKI-012 (ROCA, A-CertROCA) ist bewusst nicht umgesetzt: der Fingerabdrucktest braucht die Primzahl-/Generator-Tabellen des Papers, die hier nicht verifiziert werden konnten; ein falscher Test wäre schlimmer als keiner.
- Nicht abgedeckt, weil Registry/RPC/HTTP der CA nötig: ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2), ESC7 (CA-Manager-Rechte), ESC8 (Web-Enrollment/NTLM-Relay), ESC10/ESC11.
- Sicher (MS-CRTD): Flag-Werte ENROLLEE_SUPPLIES_SUBJECT 0x1, PEND_ALL_REQUESTS 0x2, NO_SECURITY_EXTENSION 0x80000; Rechte-GUIDs Certificate-Enrollment 0e10c968-…, Certificate-AutoEnrollment a05b8cc2-….
- Prüfen: ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME (0x10000) wird wie Subject behandelt. ESC9 ist mit Durchsetzung der starken Zertifikatzuordnung (seit Feb. 2025 Standard) weitgehend entschärft; deshalb nur „Mittel“. Referenz-URLs (SpecterOps-PDF, Certipy-Blog, TrustedSec) bei Gelegenheit gegenprüfen.
- DNS-Zonen (DOM-024/025/026, PRIV-012; `checks/dns.rs`, `collector/dns.rs`): dnsZone-Objekte (Subtree-Suche) aus `DC=DomainDnsZones,<Domäne>`, `DC=ForestDnsZones,<Gesamtstruktur-Root>` und `CN=MicrosoftDNS,CN=System,<Domäne>` mit `dNSProperty` und Owner+DACL. Nur der Wert von DSPROPERTY_ZONE_ALLOW_UPDATE (Id 2, MS-DNSP 2.3.2.1; 1 = nicht sicher und sicher, 2 = nur sicher) wird gespeichert (`Snapshot::dns_zones`, `serde(default)`). Fehlende Partitionen werden still übersprungen; ist keine lesbar, gibt es eine Warnung und die Checks sind NotApplicable. Pseudo-Zonen (`..*`, RootDNSServers) werden ignoriert.
  - DOM-024 (Hoch): allow_update = 1 auf Domänenzone, Root-Zone oder `_msdcs.<Root>`; DOM-025 (Mittel): dasselbe auf allen anderen Zonen. Unsicher: Fehlt die Property oder ist DataLength 0, gilt der Server-Standard; das wird nicht als Fund gewertet. Dieselbe Zone kann in mehreren Partitionen (Legacy + Domain) stehen und dann mehrfach erscheinen. Datenlänge/Id-Layout nach Spezifikation, aber nicht gegen einen echten DC getestet.
  - DOM-026 (Mittel): Allow-ACE mit CREATE_CHILD/GenericAll für Authenticated Users oder Everyone auf einer Zone (auch objekttypbezogen, auch geerbt). Die Zone mit dem DNS-Namen der Domäne ist ausgenommen, weil Clients sich dort selbst eintragen; _msdcs und Reverse-Zonen werden gemeldet. Unsicher: Das ist bei sicheren Updates der Windows-Standard; der Fund ist daher ein Hinweis auf ADIDNS-Angriffsfläche, kein Fehler im Sinne einer Abweichung vom Standard.
  - PRIV-012 (Hoch): `rights_outcome` mit `Target::DnsZone` für Nicht-Tier-0-Principals: GenericAll, WriteDacl, WriteOwner, GenericWrite, WriteProperty, CreateChild, DeleteChild, Delete, Besitzer. CREATE_CHILD von Authenticated Users/Everyone wird ausgenommen (DOM-026). DnsAdmins zählt als Tier 0. Deny-ACEs werden nicht ausgewertet.

## Direkt von den DCs gelesen (DOM-038..043, GPO-028)

`unsafe` ist verboten, deshalb `reg.exe query` und PowerShell `Get-Acl` (immer mit System32-Pfad) statt
Windows-API. Nicht gegen ein echtes AD getestet. Unsicherheiten:
- DOM-039/040: ohne Registry-Wert gilt der Windows-Standard der jeweiligen Build-Nummer.
- DOM-042: Datum von ntoskrnl.exe = Stand des installierten Updates, nicht Installationsdatum.
- PRIV-017 erkennt Dienstkonten am Namen, PRIV-018 hybride Konten an ms-DS-ConsistencyGuid.
- GPO-027 prüft die Verknüpfung, nicht ob sie alle Computer erreicht; nur die Sperre für Domänen-Admins.
- GPO-028 prüft Skripte, Programme und den Ordner scripts, nicht jede Datei.
