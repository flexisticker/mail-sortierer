# Postwart (früher Mail-Sortierer) – Projektgedächtnis

Eigenes Projekt von Michael (Flexisticker), **getrennt von Vedly** (`flexisticker/flex-studio`). Kommunikation Deutsch, Du-Form.
**Keine Passwörter, Tokens oder Schlüssel in Code, Doku oder diese Datei.**
**Regel 2FA: höchstens 10 Fehlversuche, dann Sperre (Kundenvorgabe 21.11.2026, gilt für alle Projekte).**

**Regel (Kundenvorgabe 30.11.2026, gilt für alle Projekte): Sicherheits-Checkliste bei jeder Änderung mitdenken** – neue Routen/Funktionen
vor dem Ausliefern gegen diese 20 Punkte prüfen: Auth nicht nur in Middleware/Frontend (Pfad-Tricks), keine internen Dateien ausliefern
(.git, .env, data, .map), Datei-/Upload-Ordner nur mit Auth, Preise/Rollen/IDs nie vom Client übernehmen, Login/Codes mit Fehlversuch-Sperre,
keine offenen DB-/Admin-Ports, Fremdskripte mit fester Version + CSP/kein innerHTML mit Fremddaten, kostenpflichtige Aufrufe (KI, fal, Mail, SMS)
nur mit Auth + Limit, Fremdtext in KI-Prompts als Daten behandeln (KI-Ausgabe nie ungeprüft in Shell/Pfade/HTML), starke Zufalls-Tokens
(crypto) + HttpOnly/SameSite-Cookies + zeitkonstanter Vergleich, Race Conditions (gleichzeitige Anfragen), keine unbestätigten E-Mails
verknüpfen, keine verwaisten DNS-Ziele, SSRF (Nutzer-URLs nicht auf LAN/localhost), Path Traversal/ZIP-Slip, Links nie aus Host-Header,
keine Stacktraces/Interna an den Client, Clickjacking-Schutz (frame-ancestors), keine offenen Redirects, gleiche Fehlermeldung egal ob
Benutzer existiert. Dazu: keine Shell mit Nutzertext, CSRF-Schutz, keine Secrets im Repo.
**Punkt 21 (03.12.2026):** Keine Geheimnisse im Browser-Code oder in API-Antworten – auch nicht über Build-Variablen
(`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*` werden beim Build fest ins JavaScript geschrieben, egal ob der Wert in Vercel/Unraid/.env steht).
Schlüssel bleiben auf dem Server; der Browser bekommt höchstens `hasKey`/„gespeichert“. Prüfung als fester CI-Schritt: `tools/geheim-check.sh`
(Schlüssel-Muster im Repo, Umgebungsvariablen im Browser-Code, bei Build-Projekten Bauen mit Lockvögeln + Suche im fertigen Bundle).

## Ziel & Entscheidungen (17.11.2026)

- Outlook-Postfach (Alfahosting, **IMAP**) aufräumen mit **lokaler KI** – Kundendaten dürfen das Haus nicht verlassen.
  Ollama läuft auf Michaels Unraid mit **GTX 1060** → Standardmodell `qwen2.5:7b` (3-GB-Karte: `qwen2.5:3b`).
- Nie löschen, nur verschieben (Ausnahme seit 1.7.0: Aufräumen von Spam/Verdacht, nur wenn eingestellt); unsicher = bleibt im Posteingang. Start im **Probelauf**.
- Lernen aus Korrekturen (Outlook-Verschiebungen werden erkannt) – Modell wird nicht trainiert, sondern Regeln + Beispiele (Few-Shot).
- **Schritt 2 = gebaut in 1.1.0** (Details unten unter Stand). Ursprünglicher Plan: Eingangsrechnungen aus Mails + Scanner-Ordner (Unraid-Freigabe), lokale KI prüft
  „Rechnung? geschäftlich?“, E-Rechnungen (ZUGFeRD/XRechnung) exakt aus XML, Doppel-Erkennung (Mail + Scan),
  Freigabe-Liste → erst nach Klick **an Lexware Office** (`POST /v1/files`, type voucher → „Belege zu prüfen“),
  eigener Lexware-API-Schlüssel nur mit Rechten „Dateien/Belegbilder hochladen + lesen“. Original-Mail bleibt im Postfach.
  **Vedly-Anbindung (Schritt C, besprochen, nicht gebaut):** Kontakte automatisch aus Vedly, Lieferantenrechnung erscheint im Vedly-Einkauf
  bei der passenden Bestellung (Betrag/Wareneingang prüfen), „Zur Buchhaltung“ dann über Vedlys Lexware-Anbindung. Sortierer bleibt der Eingang.

## Architektur

- Node 22 (ESM), Express 5, `node:sqlite`, `imapflow`, `mailparser`. Oberfläche serverseitig (kein Framework), `public/app.js` ohne Inline-Skripte (CSP).
- `src/db.js` Tabellen: kv, users, sessions, **mails** (Schlüssel Message-ID; status planned|moved|kept|undone|error|gone, folder/uid/uidvalidity = wo zuletzt gesehen),
  **rules** (sender|domain → target, state suggest|active|off, hits, conflicts, origin outlook|ui|hand|gemischt), **examples**, **contacts**, log.
- `src/config.js`: Vorgaben, Kategorien mit **festen IDs** (kunden, anfragen, akquise, lieferanten, rechnungen, versand, software, immobilien, system, newsletter, ausmisten,
  `special` klaeren/status – wählt die KI nie, `system` spam/verdacht) + 'inbox'. Immobilien-Unterordner sind **abgeleitet** (`virtual`, ID `im_<obj>_<sub>`, `path`), werden nie gespeichert.
  Listen: `kiCategories` (KI), `editableCategories` (Ordner-Formular), `targetCategories` (Korrektur-Ziele), `activeCategories` (anlegen/Map). Hauptordner-Ort `folderBase` root|inbox|top → `baseParts`.
  Ordnernamen ohne `/ \ . & ? …` (`cleanFolderName`). Pfade als Array → imapflow setzt Trennzeichen/Namensraum (z. B. `INBOX.`).
- `src/worker.js` Durchlauf: (1) `watchFolders` – neue UIDs in Sortiert-Ordnern > lastUid (kv `watch`): bekannte Mail mit anderem Ziel = Korrektur,
  unbekannte = von Hand einsortiert (Beispiel). Erstes Mal nur Ausgangsstand. (2) `processInbox` – unbekannte UIDs, neueste zuerst, Batch Tag/Nacht;
  bekannte Message-ID, die vorher verschoben war und jetzt im Posteingang liegt = Korrektur „inbox“. (3) scharf: vorgemerkte verschieben.
  Ollama-Fehler brechen den Durchlauf ab (nächster Lauf holt nach). Max. 15 Min. je Lauf.
- `src/learn.js`: `learnSender` (1. Korrektur = Vorschlag, ab `ruleAfter` gleich = gilt, 2. Widerspruch = aus/gemischt; von Hand angelegte bleiben),
  `examplesFor` (gleicher Absender › Domain (nicht Freemail) › Wortüberlappung), Domain-Regeln gelten auch für Subdomains.
- `src/classify.js`: eigene Adresse → aktive Regel → Kontakt Kunde (fest) / Lieferant (Hinweis) → Ollama `/api/chat` mit JSON-Schema, temperature 0,
  Beispiele als user/assistant-Paare. Unter `minConfidence` (Ausmisten `minConfidenceTrash`) → Posteingang mit Vorschlag im Grund.
- Sicherheit (ab 2.0): mehrere Nutzer, scrypt 2^16, Sitzung nur SHA-256, Cookie HttpOnly/SameSite=Lax (+Secure über HTTPS), CSRF-Feld + Origin-Prüfung,
  5 Fehlversuche → 15 Min., **TOTP-Pflicht** (10 falsche Codes je Konto → 24 Std. Sperre, siehe 2.9.0), IMAP-/SMTP-Passwörter + 2FA-Geheimnis AES-256-GCM (`secrets.js`, Schlüssel `DATA_DIR/.schluessel`).
  Von außen über NPM (HTTPS dort), `trust proxy` = loopback + uniquelocal, Angriffsschutz `shield-core.js` (Kopie aus Vedly).
- Zweige wie bei Vedly: Entwicklung `claude/…`, **`main` = Produktivstand (`:latest`)** – jede Auslieferung auch nach `main` pushen.
  Paket auf ghcr.io ist **öffentlich** (Unraid hat für neue Pakete keine gültige Anmeldung).
- **Version** = `package.json` (`npm version x.y.z --no-git-tag-version`), dazu oben in `src/changelog.js` eintragen (Seite „Was ist neu“ `/neu`, Text sehen alle Nutzer → verständlich). Versionsnummer + „Update verfügbar“ stehen oben im Kopf (`html.js`).
- Docker: `ghcr.io/flexisticker/mail-sortierer`, Action `.github/workflows/docker.yml` (gitleaks + npm audit vor dem Build). Unraid-Vorlage `unraid/`, Host-Port 8110.

## Testen

- IMAP: GreenMail standalone (Maven Central `com.icegreen:greenmail-standalone`), `-Dgreenmail.setup.test.smtp -Dgreenmail.setup.test.imap
  -Dgreenmail.users=michael:geheim@flexisticker.test -Dgreenmail.users.login=email` (IMAP 3143 ohne TLS, Trennzeichen „.“, belegt Port 8080!).
- Ollama: kleiner Mock (Stichwörter → Kategorie, folgt Beispielen mit gleichem Absender). Server: `DATA_DIR=<tmp> PORT=8199 node src/index.js`.
- **`npm test`** (`tests/*.test.mjs`, node:test, leerer Temp-Datenordner) – läuft im Job `security` vor dem Build. Neue Rechen-/Prüflogik dort mit Test absichern.
- GreenMail-Eigenheit: `DELETE` eines Ordners, den noch eine (alte) Sitzung geöffnet hat, trennt die Verbindung (NPE in GreenMail) – darum löscht der Ordner-Umzug erst ganz am Ende.
- Alle POSTs brauchen das `csrf`-Feld aus einer Seite + Cookie.

## Stand

- **1.0.0 (17.11.2026):** Probelauf/scharf, Ordner anlegen + abonnieren, Korrekturen aus Outlook (anderer Ordner, zurück in den Posteingang,
  von Hand einsortiert), „Richtig wäre“/„passt“/Rückgängig in der Oberfläche, Regeln (auch von Hand, Domain), Kontaktliste (CSV/Liste),
  Einstellungen mit IMAP-/KI-Test, Protokoll, Handy-Ansicht. Getestet gegen GreenMail + Ollama-Mock (Playwright 1280/390 px, hell/dunkel).
  **Nicht getestet:** echtes Alfahosting-IMAP (Namensraum `INBOX.`?), echtes Ollama/GTX 1060 (Laufzeit, Qualität der Einordnung), großes Postfach.
- **1.1.0 (17.11.2026):** Mehrere Postfächer (Tabelle `accounts`, Passwort `imap:<id>`, `mode` probe|live je Postfach; Umzug von 1.0:
  `migrateAccounts` macht aus `config.imap` Postfach 1, `mails` bekommt `account_id`, UNIQUE(account_id, msgid); kv `watch`/`inboxBaseline` je Postfach).
  **Rechnungen** (`src/invoice.js`, Tabelle `invoices`): Sammel-Postfach `config.invoices.accountId` (Michael: rechnung@flexisticker.de),
  Ablage `Rechnungen/JJJJ/JJJJ-MM` nach Rechnungsdatum, `\Flagged` = offen. Mail im Sammel-Postfach wird selbst verschoben (`same_message`),
  aus anderen Postfächern APPEND der ganzen Mail (Original → Sortiert/Rechnungen). Auslesen: XML-Anhang bzw. in PDF eingebettete XML
  (`embeddedXml`, FlateDecode-Streams) → `parseEInvoice` (CII + UBL), sonst `unpdf`-Text + KI (`kiExtract`, JSON-Schema mit privat/geschäftlich).
  Doppelt: `file_hash` oder `dedupeKey` (Nummer + Betrag). Belege als Datei unter `DATA_DIR/belege/JJJJ/`. Scanner: `config.invoices.scanDir`
  (`/scan`), nur wenn Sammel-Postfach scharf, Datei älter als 60 s, Mail mit PDF wird per APPEND angelegt (`buildScanMail`), Datei → `erledigt/JJJJ-MM|doppelt|fehler`.
  Aktionen: Lexware `POST /v1/files` (multipart, `type=voucher`, max. 5 MB, Schlüssel `lexwareKey`), Privat → `Rechnungen/Privat/JJJJ`,
  Keine Rechnung → `Rechnungen/Keine Rechnung`, Wieder öffnen, Angaben ändern (anderer Monat = Mail wandert mit). Entscheidungen je Lieferant kv `invoiceDecisions`.
  Unraid-Port **8110** (8099/8100 belegt), Pfad `/mnt/user/scan` → `/scan`, Symbol `/icon.png`.
  Getestet: GreenMail mit 2 Postfächern, PDF/ZUGFeRD (pdf-lib attach)/XRechnung-XML/CC-Doppel/Scan, Lexware-Nachbau, Umzug einer 1.0-Datenbank, 1280/390 px.
  **Nicht getestet:** echtes Lexware (`/v1/files` mit XML-Datei?), echte Scanner-PDFs ohne Textebene (dann Angaben von Hand), echte ZUGFeRD-PDFs
  mit Objektströmen (Einbettung evtl. nicht gefunden → KI liest PDF-Text).
- **1.1.1:** Liste springt nach Korrektur nicht mehr nach oben (Anker = Zeile davor, `anker`-Feld, `withAnchor`).
- **1.2.0 (17.11.2026):** Wünsche Michael: eigene Ordner, Firma/privat bei Rechnungen, Schutz vor bösen Mails, Phishing-Erkennung, Spam-Sperrlisten,
  Rechnungen nach Monat mit „Worum geht’s“ und „Ab zu Lexware“ (nie automatisch). Flexisticker + 3dbymicha laufen über **eine** Lexware-Buchhaltung.
  - Kategorien: feste + eigene (`c_<hex>`, Einstellungen → Ordner) + System `spam`, `verdacht` (nie von der KI gewählt, `kiCategories`).
  - `src/security.js`: `scanAttachment` (Endungen, Magic Bytes MZ/%PDF/OLE, ZIP-Verzeichnis lesen ohne Entpacken, verschlüsselte ZIPs, Makros),
    `pdfRisk` (/JavaScript, /Launch, /SubmitForm, /RichMedia, /XFA, eingebettete Dateien außer factur-x/zugferd/xrechnung; auch in Objektströmen),
    `phishCheck` (Punkte: DMARC 40, Lookalike 40, Marken-Anzeigename 35, Link-Text≠Ziel 30, IP-Link 30, Druck+Zugangsdaten 25, SPF 20 …;
    bekannte Absender −30, vertraute = 0 außer gefährliche Anhänge), `lookalike` (Levenshtein, Verwechsler 0/1/I/rn, Marke + Lockwort in Domain-Tokens),
    `blocklistCheck` (DNSBL parallel, 4 s, Fehlercodes 127.255.255.x = Abfrage gesperrt → Warnung). Marken-Liste `BRANDS` + Einstellung `security.brands`.
  - `worker.js assess()`: Prüfung vor Regeln/KI → `verdacht` (gefährlich oder ≥ `phishThreshold` 60) bzw. `spam`; KI-Feld `verdacht` ≥ 80 gibt +25.
    Spalten `mails.risk/risk_reasons`. Vertrauen: Regel-Art `trust` (`trustSender`), entsteht bei „ist harmlos“ oder Korrektur aus verdacht/spam heraus.
    `readMessages` liefert `_headers/_html/_text/_attachments` (nur im Speicher), Archive/Office bis 15 MB werden komplett geladen (nur Bytes).
  - Rechnungen: `detectCompany` (Firmen aus `invoices.companies`, Mail-/Web-Adressen werden vorher entfernt – sonst wäre rechnung@flexisticker.de immer „Flexisticker“),
    KI-Feld `zuordnung` firma|privat|unklar + `inhalt` → `suggestion` business|private|check, Spalten `brand`, `content`, `risk`, Status `blocked`
    (gefährlicher Beleg: Mail → verdacht, keine Ablage, „Trotzdem freigeben“ nur für Lexware, Vorschau bleibt 403). PDF-Text mit `isEvalSupported: false` + 20 s Zeitlimit.
    Seite Rechnungen: Gruppen je Monat (Summe, Aufteilung Firma/privat/zu prüfen), Monats-Knopf schickt nur geschäftliche mit Beleg (nicht ❓/privat), Rückfrage mit Liste.
  - Getestet (GreenMail + Mocks): PayPal-Phishing (220 P.), `.pdf.exe`, PDF mit JS (pdf-lib addJavaScript), ZIP mit `.js`, X-Spam-Flag, eigener Ordner,
    3dbymicha-Rechnung, „nur Michael Zatti“ → Prüfen, „ist harmlos“ → vertraut, echte DHL-Mail 0 Punkte, 1280/390 px.
    **Nicht getestet:** echte DNSBL-Abfragen (Sandbox ohne DNS; Spamhaus blockt öffentliche Resolver), echte Alfahosting-Header (Authentication-Results/X-Spam-*),
    echte Phishing-Mails, Ollama-Qualität bei „zuordnung“.
- **1.3.0 (17.11.2026):** Wunsch Michael: „bei allen Mails, die ich prüfe und ändere, soll die KI lernen“.
  Rechnungen: Tabelle `inv_examples` (+ Spalte `invoices.text_snippet`), `invLearn(inv, business|private|noinvoice|edit)` bei Lexware/Privat/Keine Rechnung
  und bei „Angaben ändern“ (wenn sich etwas ändert). kv `supplierAlias` (`m:<absender>`, `d:<domain>` ohne Freemail) → Lieferantenname + Firma bzw. privat
  werden bei neuen Belegen des Absenders übernommen (`aliasFor` in `analyze`), `kiExtract` bekommt bis zu 3 Beispiele desselben Absenders/der Domain.
  Scans haben keinen Absender → lernen nur über die Lieferanten-Entscheidung. Gelernt-Seite: Abschnitt „Rechnungen – gelernt“ mit „vergessen“.
  Mails: Knopf „Seite geprüft – alles passt (n)“ → `confirm()` für alle nicht geänderten Zeilen der Seite (Regel-Treffer + Beispiele).
  Getestet (GreenMail + Mocks): Korrektur FS-3001 → neue Rechnung FS-3002 mit nur „Michael Zatti“ kommt als „Filament Shop / 3dbymicha“, KI bekam 1 Beispiel.
- **1.4.0 (17.11.2026):** „Zu Lexware prüfen ab Jahr“ (`invoices.fromYear`, 0 = alle; Michael: **2025 ist erledigt → 2026 einstellen**).
  Ältere Jahre: weiter Ablage `Rechnungen/JJJJ/JJJJ-MM`, aber Status `archived` („Jahr abgeschlossen“), kein Fähnchen, kein Lexware-Knopf (`yearClosed`).
  Beim Speichern `applyYearSetting()`: offene älterer Jahre → archived (Fähnchen weg), archivierte aus nun geprüften Jahren → wieder offen.
  Datum in „Angaben ändern“ verschiebt den Status mit.
- **1.4.1:** Michael musste sich ständig neu anmelden – Ursache Cookie `SameSite=Strict` (kommt beim Aufruf über einen Link, z. B. Unraid „WebUI“, nicht mit).
  Jetzt `SameSite=Lax` (CSRF-Feld + Origin-Prüfung schützen weiter), Haken „Angemeldet bleiben (30 Tage)“ (Standard an; Spalte `sessions.remember`,
  ohne Haken 12 Std. gleitend + Sitzungs-Cookie), Cookie wird bei Nutzung erneuert (`renewed`).
- **1.5.0 (17.11.2026):** Mail-Sortierer wird **mit Vedly angeboten** (Michael: „mit in die Lizenzverwaltung“, „nichts vorausgefüllt“).
  - **Neutrale Vorgaben:** Ollama leer (Windows `http://localhost:11434`), Inhaber/Firmen/Betrieb leer, KI-Texte ohne Flexisticker (`bizText`, `business.name/description`),
    Abschnitt „Dein Betrieb“ in den Einstellungen (Name, Beschreibung, Inhaber, Firmen/Marken). Eigeninstallation: `index.js` setzt einmalig (kv `neutralDefaultsMigrated`)
    Michaels bisherige Werte, falls nie gespeichert.
  - **Lizenz** `src/license.js` (Port von Vedly `server/license.js`, nur online): `installId`, Bestand vor 1.5.0 = `licenseExempt` (Michael), sonst 30 Tage Test;
    Aktivierung mit Vedly-Schlüssel bei der Zentrale (`product: 'mailsort'`), Erneuerung 7 Tage, Lease; ohne Lizenz `licensedFull()` = false → alle Postfächer
    nur Probelauf, keine Scans, kein Lexware. Öffentlicher Schlüssel `src/license-keys.js` (gleich Vedly). Zentrale-Adresse kv `licenseServer` (Test), Standard lizenz.vedly.de.
    Gegenstück: **Vedly-Zentrale 1.8.0** (Repo flex-studio, Modul `mailsort`, Aktivierungen je Produkt, Download-Knopf).
  - **Windows:** `windows/build.ps1`, `windows/Mail-Sortierer.iss` (UTF-8 mit BOM!), `windows/test.ps1`, `notfall-zugang.cmd` → `src/reset-admin.js`.
    Dienst-ID `Mail-Sortierer` (WinSW), Programm `C:\Program Files\Mail-Sortierer`, Daten `C:\ProgramData\Mail-Sortierer` (nur SYSTEM + Admins), Port 8110,
    Setup-Seite „Scanner-Ordner“ (Aufgabe `scan`, Standard `C:\Scans`) → Umgebung `SCAN_DIR` (Vorgabe für `invoices.scanDir` + scanEnabled), Netzwerkfreigaben
    mit Benutzer/Passwort (`scanUser`, Geheimnis `scanPassword`, `net use` in `ensureShare`), Knopf „Speichern & Ordner prüfen“ (`checkScanDir`).
    Action-Jobs `windows` + `windows-publish` → `ghcr.io/flexisticker/mail-sortierer:windows` (main) bzw. `windows-<zweig>`.
- **1.5.1:** „Sicherheitsprüfung fehlgeschlagen“ beim Anmelden: Login-Formular wurde abgeschickt, während noch eine gültige Sitzung bestand
  (wiederhergestellter Tab, seit „Angemeldet bleiben“ häufig) → CSRF-Feld fehlte. `/anmelden` und `/einrichten` sind jetzt von der Sitzungs-CSRF-Prüfung
  ausgenommen (Origin-Prüfung bleibt); andere veraltete Formulare leiten mit Hinweis zur Seite zurück statt 403-Text.
- **1.6.0:** DNS-Server für die Sperrlisten einstellbar (`security.dnsServer`, leer = automatisch; IP, IP:Port, [IPv6]:Port, max. 3; eigener `dns.Resolver` in security.js),
  Anzeige des automatisch genutzten DNS (`dns.getServers()`), Knopf „Speichern & Sperrlisten testen“ (`testBlocklists`: offizielle Testeinträge 127.0.0.2,
  dbltest.com, surbl-org-permanent-test-point.com → funktioniert/gesperrt/keine Antwort). Hinweis: Spamhaus braucht einen selbst auflösenden DNS (Pi-hole+Unbound);
  die UDM leitet meist nur weiter. Getestet mit nachgebautem DNS-Server, **nicht** mit echtem Spamhaus (Sandbox ohne DNS).
- **1.7.0:** Wunsch Michael: Spam- und Verdacht-Mails löschen. `src/cleanup.js`: `config.cleanup {spam, verdacht (Tage, 0 = nie, Standard), mode trash|delete}`,
  nur scharfe Postfächer mit Lizenz, im Durchlauf nach `processInbox`. Frist zählt ab Erstsichtung im Ordner (kv `cleanupSeen[acc][pfad] {uv, first{uid: ms}}`),
  Mails mit Fähnchen bleiben, max. 500 je Ordner und Lauf. Papierkorb = Sonderordner `\Trash`, sonst Name (Trash/Papierkorb/Gelöschte Elemente …), keiner → Warnung, nichts passiert.
  „… jetzt leeren“ (Einstellungen → Sicherheit) = kv `cleanupNow` + `runOnce`. Datensätze `status 'deleted'` („Aufgeräumt“), Papierkorb-Fall mit `folder` = Papierkorb
  (dann geht „ist harmlos“/Korrektur noch, `correct()` sucht per Message-ID), endgültig = ohne folder. Getestet gegen GreenMail (Frist, Fähnchen, Papierkorb, endgültig, Datensatz), Einstellungen 1280/390.
- **1.7.1:** Wunsch Michael: Rechnungen ohne Beleg nicht prüfen. Status **`nodoc`** („Ohne Beleg“): Mail-Rechnung ohne PDF/XML wird weiter im Monatsordner abgelegt,
  aber ohne Fähnchen, nicht in „Offen“, nicht in Monatssummen, keine Knöpfe. `applyNoDoc()` (invoice.js, vor jedem Durchlauf) stellt bestehende offene/fehlerhafte
  Einträge ohne Datei um und nimmt das Fähnchen weg. Filter „Ohne Beleg (n)“ auf der Seite Rechnungen. Getestet: Umstellung + Seite (Datenbank-Test), Mail-Weg nicht gegen GreenMail.
- **1.8.0:** Wunsch Michael: Auftragsbestätigungen nicht prüfen, eigener Ordner. Status **`order`**, Ablage `Rechnungen/Auftragsbestätigungen/JJJJ`
  (`invoices.orderName`, Einstellungen → Rechnungen), ohne Fähnchen, nicht in „Offen“/Summen, keine Doppel-Sperre per Nummer+Betrag (`dedupe` null, findDuplicate ignoriert `order`).
  Erkennung `isOrderConfirmation()`: Betreff/Dateiname bzw. Anfang des PDF-Texts (`ORDER_RE`, nicht wenn „Rechnung/Invoice …“ dabei), sonst KI-Feld `belegart` (neu im Schema);
  E-Rechnungen nie. `applyOrders()` vor jedem Durchlauf sortiert bestehende offene Einträge per Stichwort um. Knopf „Auftragsbestätigung“ (`markOrder`, lernt als Beispiel `order`),
  „Wieder öffnen“ merkt die ID in kv `orderKeepOpen` (wird dann nicht wieder automatisch umsortiert). Getestet gegen GreenMail + Ollama-Mock (Betreff, nur KI, normale Rechnung).
- **2.0.0 (18.11.2026):** Wunsch Michael: Familie soll mitnutzen (eigene Oberfläche, gemeinsame KI), von außen erreichbar, 2FA-Pflicht, Fallen wie in Vedly,
  regelmäßige Sicherheitsprüfung, Webmail (lesen + schreiben, HTML-Editor, Signaturen), nur gelesene sortieren, gefährliche markieren, Funktionen je Nutzer abschaltbar.
  Entscheidungen (Vorschläge angenommen): Familie darf Ordner anlegen, gefährliche Mails bei Familie nur markieren, beliebig viele Nutzer, Verwalter sieht keine fremden Mails,
  Verwaltung von außen nur mit erneuter Code-Eingabe, KI/Angriffsschutz nur aus dem Heimnetz.
  - **Mehrnutzer** (`db.js`): `sysdb` = Haupt-Datenbank (users, sessions, kv für Lizenz/Angriffsschutz/`config.ollama`, `updateCheck`) **und** Daten des ersten Kontos (`users.data = ''`).
    Weitere Nutzer: `DATA_DIR/nutzer/<id>/daten.sqlite` + `belege/`. `withUser(user, fn)` setzt den Kontext (AsyncLocalStorage); **`db` ist ein Proxy** auf die DB des aktuellen Nutzers,
    `dataDir()` dessen Ordner, `sysGet/sysSet/sysLog` immer Haupt-DB. **Regel: keine `db.prepare` auf Modulebene** (bindet sonst an die falsche DB) – immer in Funktionen.
    Web: nach der Anmeldung `withUser(user, next)`; Worker: `startScheduler` läuft alle aktiven Nutzer nacheinander durch, `running` je Nutzer. Ollama: globale Warteschlange (`serial` in ollama.js).
    `getConfig()`: `ollama` immer aus sys-config (nur Verwalter darf speichern), `features` aus `users.features` (`featuresOf`, Bereiche invoices/lexware/scan/cleanup/folders/webmail;
    Verwalter alles, neue Nutzer `SIMPLE_FEATURES`), abgeschaltete Bereiche werden in getConfig erzwungen (accountId 0 usw.), saveConfig überschreibt die gespeicherten Werte dann nicht.
  - **Anmeldung** (`auth.js`, `totp.js`, `web-login.js`): Stufen `pw` → `enroll`/`mfa` → `full` (sessions.stage, 15 Min. bis full). TOTP RFC 6238 eigen (geprüft mit RFC-Testvektoren),
    `totp_last` gegen Wiederverwendung, 5 falsche Codes = Sitzung weg, Notfallcodes (10, SHA-256). Sitzungen ohne 2FA (Bestand) müssen beim nächsten Aufruf einrichten.
    Verwalter: `adminResetPassword` (Einmal-Passwort, must_change), `adminReset2fa`, `adminLogoutAll`, sperren, löschen (`dropUserData`). `reset-admin.js` setzt auch 2FA zurück.
  - **Verwaltung** (`web-admin.js`): `/verwaltung` (Nutzer), `/verwaltung/ki`, `/verwaltung/schutz`, `/verwaltung/check`; Zugang Verwalter + (Heimnetz `isHome` oder `stepupValid` 10 Min.,
    `/verwaltung/bestaetigen`); KI/Schutz ändern nur Heimnetz (`homeOnly`). Direkt nach der Anmeldung gilt die Bestätigung schon (stepup_at = Anmeldezeit).
  - **Angriffsschutz** (`shield-core.js` = Kopie aus Vedly, `shield.js`): Fallen + robots-Köder `/intern/sicherung`, unsichtbarer Link `/intern/kontakt`, Honeypot + Zeitstempel im Login (`loginTrap`,
    minMs 1200), Fehlanmeldung = Strafpunkt, nach Login `trust`. Zustand sys-kv `shield`, Einstellungen `shieldConfig` (keine Mails). `scripts/shield-check.mjs` (OK_PATHS bei neuen Seiten ergänzen!).
    Sicherheits-Check `selfCheck()` (Schutz, 2FA aller Nutzer, HTTPS/echte IP über `noteVisitor`, Update über `updates.js` = ghcr-Label `de.flexisticker.version` von `:latest`, Lizenz).
  - **Action**: wöchentlich Mo (schedule, baut nichts), Trivy auf node:22-slim (per Digest), Angriffsschutz-Prüfung im Job secrets; Build-Jobs `if: event != schedule`.
  - **Sortieren je Nutzer** (`config.sorting {onlySeen, danger move|mark}`): onlySeen → nur `\Seen` einsortieren, ungelesene einmal `securityCheck` (kv `unseenChecked`), gefährlich → `markDanger`
    (`\Flagged` + `$Phishing`). mark-Modus: Datensatz `kept` mit decision verdacht, „ist harmlos“ entfernt die Markierung.
  - **Webmail lesen** (`webmail.js`, `web-mail.js`): Verbindung je Nutzer+Postfach 3 Min. offen, Aufrufe nacheinander. `/post/:acc` Liste (50, Suche IMAP), `/lesen`, `/inhalt` (eigenes Dokument im
    `<iframe sandbox>` mit CSP sandbox, `img-src data:` bzw. + `https:` nach „Bilder laden“, cid-Bilder als data: eingesetzt, externe Bilder/CSS-url() ohne Freigabe entfernt – CSP allein reichte nicht),
    `/anhang` (gefährliche 403, nur PDF/Bilder inline), `.eml`, Aktionen (gelesen, Fähnchen, verschieben – Sortiert-Ordner lernt beim nächsten Durchlauf über watchFolders –, Spam, Papierkorb;
    ohne Papierkorb wird „Papierkorb“ angelegt). Bilder-Freigabe je Absender Tabelle `image_ok`. Seite `full` (ohne Breitenbegrenzung).
  - **Webmail schreiben** (`compose.js`, `web-compose.js`, `public/editor.js`): SMTP je Postfach (accounts.smtp_*, Passwort gleich IMAP oder `smtp:<id>`), nodemailer 10.6 mit `envelope + raw`
    (MailComposer, Bcc nur im Entwurf), data:-Bilder → cid-Anhänge (attachDataUrls wirkt bei MailComposer nicht!), `cleanOutgoing` (sanitize-html), `htmlToText`, Kopie in Gesendet (`\Sent` bzw. Name,
    sonst „Gesendet“ anlegen), `\Answered`/`$Forwarded`, Entwürfe (`\Draft`, alter Entwurf wird gelöscht). Formular multipart (busboy, 25 MB, 20 Dateien) – **CSRF dort in der Route**
    (`csrfLater`), multipart auf anderen Pfaden = 415. Editor: contenteditable + execCommand, Einfügen bereinigt, Bilder verkleinert (1600 px), Seiten mit Editor CSP `style-src 'unsafe-inline'`.
    Signaturen Tabelle `signatures`, Standard je Postfach `sig_new`/`sig_reply`, Wechsel im Editor über `<template id="sig-N">`.
  - Getestet: RFC-TOTP, Login-Ablauf mit 2FA/Einmal-Passwort/Reset (Playwright), Angriffsschutz (Falle → Sperre, Heimnetz nie), zwei Nutzer gegen GreenMail (getrennte Daten, onlySeen, markieren),
    Webmail gegen GreenMail (Skript/Formular entfernt, cid-Bild, Tracker erst nach Klick, .exe gesperrt, Löschen → Papierkorb), Senden über GreenMail-SMTP (Signatur mit Logo als cid, Anhang, Antwort mit
    In-Reply-To + \Answered, Weiterleiten mit Original-PDF, Entwurf → senden), Umzug einer 1.8-Datenbank (Daten, Ollama, Passwörter bleiben), von außen (Secure-Cookie, KI nur Heimnetz), 390 px.
    **Nicht getestet:** echtes Alfahosting (IMAP-Schlagwort `$Phishing`, SMTP 465), echtes Handy mit Authenticator-App, Weg über NPM, große Postfächer im Webmail, Outlook-Darstellung der gesendeten Mails.
- **2.1.0 (18.11.2026): Name Postwart** (Wunsch Michael). Sichtbare Texte, Setup (`Postwart-Setup-<Version>.exe`, Startmenü/Desktop, Dienst-Anzeigename),
  Unraid-Vorlage, 2FA-Aussteller, X-Mailer umbenannt. **Technisch bleibt:** Repository/Image `flexisticker/mail-sortierer`, Datenbankname, Dienst-ID/exe `Mail-Sortierer`,
  Windows-Ordner, Firewall-Regel, Lizenz-Produkt `mailsort`. Alte Verknüpfungen entfernt `[InstallDelete]`.
  **Schlüssel getrennt** (`secrets.js`): Reihenfolge Variable `POSTWART_SCHLUESSEL` (base64, 32 Byte) › Windows-DPAPI (`.schluessel.dpapi`, LocalMachine über powershell.exe;
  vorhandene `.schluessel` wird übernommen und gelöscht) › Datei `.schluessel`. `prepareKey()` beim Start: sys-kv `keyCheck` (verschlüsselt „postwart“) prüft den Schlüssel;
  Variable neu + alter Schlüssel passt → alle Geheimnisse (kv `secrets` aller Nutzer-DBs + `users.totp_secret`) umschlüsseln, Dateien löschen; nichts passt → **Start abgebrochen**;
  ohne Variable und ohne Datei bei vorhandenem keyCheck wird **nie** ein neuer Schlüssel erzeugt. Verwaltung → Sicherheits-Check zeigt die Quelle und (nur Heimnetz)
  „Schlüssel anzeigen“ mit Unraid-Anleitung. `windows/test.ps1` Schritt 1b prüft DPAPI. Getestet (Node-Skript): Umzug Datei → Variable, falsche/fehlende Variable, frische Installation.
  **Nicht getestet:** echtes DPAPI (nur im CI), Unraid-Variable am echten Server.
- **2.2.0 (18.11.2026): Mail-Programm als Startseite** (Wunsch Michael: „per Browser erreichbar, auch für mich, das Bisherige nur noch Verwaltung“).
  `/` leitet auf `/post` (ohne Mail-Freigabe auf `manageHome`), alte Übersicht jetzt **`/uebersicht`**. Kopfleiste (`html.js navItems`) nur Mail · Rechnungen · Verwaltung,
  zweite Zeile `subNav` in allen Verwaltungs-Pfaden (`MANAGE_PATHS` /uebersicht /mails /gelernt /protokoll, `ADMIN_PATHS` /einstellungen /signaturen /verwaltung);
  Verwalter-Seiten heißen jetzt „System“. Neue Freigabe **`manage`** (`FEATURES`, Familie Standard aus): ohne sie sind die Sortier-Seiten 403 (`needFeature`),
  Probelauf/Scharf je Postfach steht deshalb auch unter Einstellungen → Postfächer (`/aktion/modus` mit `zurueck=einstellungen`).
  Mail-Programm (`web-mail.js`): `/post/:acc?ordner&uid&q&seite` = Ordner | Liste | Mail (`readPane`), `/post/:acc/lesen` leitet nur noch um.
  Kopf `X-Postwart-Teil: lesen` → nur die Mail als `<template data-title>` (app.js setzt sie rechts ein, `pushState`, ↑/↓, popstate = neu laden);
  Aktionen mit `weiter` (nächste Mail, füllt app.js bei nachgeladenen Mails) und `liste`. Breite ≤ 1000 px: nacheinander (`.has-read`, `.only-narrow` Zurück-Knopf).
  Verdächtig = rotes `.dmark` „!“ ($Phishing). Getestet (GreenMail, Playwright 1440/820/390 px, zwei Nutzer): Start, Spalten, Laden ohne Neuladen, Pfeiltasten,
  Löschen → nächste Mail, Phishing-Warnung, alte Adresse, zweites Postfach, Familie ohne Sortier-Seiten (403) mit Scharf-Knopf, kein seitliches Scrollen.
  **Nicht getestet:** echtes Alfahosting-Postfach, große Ordner, Safari/iPad.
- **2.3.0 (18.11.2026): Handy/Tablet nur die letzten 14 Tage** (Wunsch Michael). `config.webmail.mobileDays` (Standard 14, 0 = alle, je Nutzer, Einstellungen → Mail-Programm).
  app.js setzt Cookie `pw_mobil=1` bei `(max-width: 1000px), (pointer: coarse)` (iPad zählt auch quer), lädt die Liste beim Wechsel einmal neu; `listMessages({ since })` = IMAP-SEARCH SINCE
  (Eingangsdatum, nach UID sortiert). Suche und `alle=1` („Ältere anzeigen“, bleibt beim Öffnen/Zurück in `listQuery`) gehen über alles. Getestet (GreenMail, Playwright PC/iPhone 13/iPad quer):
  PC alle 17, Handy/iPad 15 + Hinweis, „Ältere anzeigen“ 17, Suche findet alte. **Nicht getestet:** echte Geräte.
- **2.4.0 (18.11.2026): Übersichtlicher + Hell/Dunkel** (Wunsch Michael „klarer nutzbar“). Knopf `.theme-btn` (`data-theme-toggle`, SVG-Symbole) schaltet automatisch → hell → dunkel,
  Cookie `pw_theme`; Middleware in web.js setzt `data-theme` beim Ausliefern ins `<html>` (kein Flackern, kein Inline-Skript). CSS-Variablen: dunkel unter
  `@media (prefers-color-scheme: dark) :root:not([data-theme="light"])` **und** `:root[data-theme="dark"]` (bei neuen Farben beide Stellen pflegen), `color-scheme`.
  Mail-Inhalt, Editor und Signatur-Vorschau bleiben bewusst weiß (Mails sind für weißen Hintergrund gestaltet).
  Einstellungen: Abschnitte tragen `data-group` (allgemein, postfaecher, sortieren, ordner, rechnungen, sicherheit, konto), Seitenmenü `.set-nav`, app.js zeigt nur den Bereich
  (aus dem `#anker` – bestehende Rücksprünge wie `/einstellungen#rechnungen` landen im richtigen Bereich; ohne Skript alles untereinander). **Neue Abschnitte: id + data-group setzen.**
  Ordner als `<details class="cat">` (Name + Beschreibung einzeilig). Fehlende Einrichtung bei Rechnungen als `alert info` statt rot, Seite „Mails“ heißt „Sortierung“.
  Getestet (Playwright, hell/dunkel, 1440/390 px): Umschalten, Neuladen behält Wahl, Bereich aus Anker, Speichern bleibt im Bereich, kein Überlauf auf allen Seiten.
- **2.5.0 (18.11.2026): Anleitung Zwei-Faktor am Handy** (Wunsch Michael, App „Authy“). Einrichtungsseite `/anmelden/einrichten-2fa` mit zwei Wegen (`details.way`):
  **Handy** = Schlüssel kopieren (`#key2fa` + `data-copy`: Clipboard-API, ohne HTTPS Rückfall markieren + `execCommand('copy')`), Schritte für Authy („Enter key manually“), Code zurückkopieren,
  zusätzlich `otpauth://`-Link; **PC** = QR scannen. app.js öffnet je nach Gerät (`(max-width: 1000px), (pointer: coarse)`) den passenden Weg. Hilfe-Block (Uhrzeit, 6 Ziffern, Authy-Telefonnummer).
  Gleiche Anleitung zum Weitergeben `docs/ZWEI-FAKTOR.md`. Getestet (Playwright Pixel 7 + PC): richtiger Weg offen, Kopieren = Schlüssel, Code bestätigt → Notfallcodes. **Nicht getestet:** echtes Authy.
- **2.6.0 (18.11.2026): „Ist harmlos“ ordnet sofort neu ein + Rechnungen-Reiter nur bei Bedarf** (Wünsche Michael).
  `reassessHarmless(acc, folder, uids, sender)` (worker.js): Absender vertrauen (`trustSender`), `\Flagged`/`$Phishing` weg, `readMessages` + `assess` (Regeln/Kontakte/KI; Verdacht/Spam
  werden zu „Posteingang“), scharf: sofort in den Zielordner verschieben (Rechnungen über den Posteingang als `planned` + `runOnce`, INBOX-UID-Gültigkeit per `status`), Probelauf: nur neu vormerken.
  KI nicht erreichbar → bleibt/kommt in den Posteingang. `reassessRecord(id)` für die Sortier-Liste (Knopf „ist harmlos“ schickt `harmlos=1`). Webmail-Aktion `harmlos` nutzt es ebenfalls.
  Reiter „Rechnungen“ oben (`session.showInvoices`, Middleware nach der Anmeldung): Freigabe `invoices` **und** (Sammel-Postfach gewählt oder schon Rechnungen da); Hinweis unter Einstellungen → Rechnungen.
  Getestet (GreenMail + Ollama-Mock): Kundenanfrage mit DMARC-Fehler → Verdacht → „ist harmlos“ im Mail-Programm und in der Sortier-Liste → sofort „Kunden“; Reiter erscheint erst nach Wahl des Sammel-Postfachs.
- **2.7.0 (18.11.2026): Rückfrage „weitere Mails dieses Absenders?“** (Wunsch Michael). Nach „ist harmlos“ (Mail-Programm und Sortier-Liste) prüft `suspectsFrom(sender)`
  (worker.js: Einträge mit `from_addr`, decision verdacht/spam, status moved/kept/planned); gibt es welche → Seite `/harmlos?absender&ziel&zurueck` (Liste, alle vorausgewählt,
  „Ausgewählte neu einordnen“ / „Nein, nur diese eine“). POST nimmt nur IDs, die `suspectsFrom` liefert, `reassessRecords(ids)` = je Postfach+Ordner UIDs prüfen (sonst per Message-ID)
  und `reassessHarmless`. Rücksprung im Mail-Programm zur Ordnerliste (die „nächste Mail“ kann mit verschoben sein). `/harmlos` steht in den OK_PATHS des Angriffsschutz-Prüfskripts.
  Getestet (GreenMail + Ollama-Mock): 4 Verdachts-Mails → 1 harmlos → Rückfrage mit 3 → 2 ausgewählt → Kunden 3, Verdacht 1; Sortier-Liste ohne weitere → keine Rückfrage.
- **Betrieb (18.11.2026 abends):** Postwart läuft bei Michael und ist **von außen erreichbar unter `https://postwart.zatti.info`** (NPM → Unraid 192.168.1.10:8110, Anleitung
  `docs/ZUGRIFF-VON-AUSSEN.md`). Der zwischenzeitliche 502 lag am NPM-Eintrag, nicht an Postwart. Michael: „Alles klappt. Auch von außen.“
- **2.8.0 (19.11.2026): Mehrere Ollama-Server** (Wunsch Michael: zusätzlich Ollama auf dem PC). `config.ollama.extra [{url, model}]` (max. 3, Modell leer = Haupt-Modell, nur Verwalter/Heimnetz).
  `ollama.js`: `serversOf(cfg)`, Zustand je Server im Speicher (busy, downUntil, lastError, count, ms), `acquire` = freier erreichbarer Server (je Server eine Anfrage), sonst warten;
  nicht erreichbar/Zeitüberschreitung → 3 Min. Pause, Modell fehlt (404) → 30 Min., Anfrage läuft dann auf einem anderen Server; sind alle pausiert, wird der Haupt-Server versucht (dessen Fehler bricht den Durchlauf ab wie bisher).
  `chatJson(cfg, msgs, schema, { server })` bzw. `classify(mail, cfg, { server })` für Tests eines bestimmten Servers. Worker `processInbox`: je Zehnerpaket werden neue Mails mit `usableServers()`
  gleichzeitig bewertet (`assess`), das Ablegen/Verschieben bleibt der Reihe nach. KI-Seite: Felder für weitere Server, Windows-Anleitung (OLLAMA_HOST=0.0.0.0, Firewall 11434, UniFi zwischen den Netzen),
  „Speichern & alle testen“ (je Server Modell vorhanden + Testmail, `noteTest`), Zustandstabelle. Getestet (Mock-Ollama 1 s je Mail, 8 Mails): 1 Server 8,6 s, 2 Server 4,5 s (4/4 verteilt), zweiter aus 8,5 s ohne Fehler.
  **Nicht getestet:** echtes Ollama auf Michaels PC (Erreichbarkeit zwischen 192.168.1.x und 192.168.175.x), Rechnungs-Auslesen (läuft weiter nacheinander, nutzt aber jeden freien Server).
- **2.8.1:** Michael hat auf dem PC schon ein anderes Qwen-Modell – kein Download nötig: KI-Test nennt bei fehlendem Modell die auf dem Server vorhandenen (`/api/tags`), Anleitung zeigt `ollama list` statt `ollama pull`.
- **2.9.0 (21.11.2026): 2FA höchstens 10 Fehlversuche** (Kundenvorgabe für alle Projekte). Bisher nur 5 je Sitzung → mit bekanntem Passwort beliebig weiter raten.
  Jetzt Zähler je Konto in `users` (`mfa_fails`, `mfa_fail_at`, `mfa_locked_until`; überlebt Neustart/neue Sitzungen, zählt 24 Std. ab dem letzten Fehlversuch) für
  Einrichtung, Anmelde-Code, Notfallcode und Bestätigungen (Verwaltung, neue Notfallcodes). Beim 10. falschen Code (`MFA_MAX`): Konto 24 Std. gesperrt (`login()` lehnt nach
  richtigem Passwort ab, auch Notfallcodes nicht), alle Sitzungen weg, `sysLog` warn, IP per `setMfaLockHook` → `shield.strike(ip, 'login', { points: 10 })` gesperrt
  (Heimnetz/Ausnahmen/„angemeldet“-IPs bleiben frei – dort greift nur die Kontosperre; shield-core.js unverändert, keine Abweichung zu Vedly). Erfolg setzt zurück.
  Aufheben: Verwaltung „Fehlversuche zurücksetzen“ (`unlockName`, Pill „2FA gesperrt“), Passwort-/2FA-Reset, Entsperren, `reset-admin.js`.
  Getestet (Server + Skript, öffentliche IP per X-Forwarded-For): 5 → neu anmelden, 10 → Sperre + IP 403, nach Neustart weiter gesperrt, Entsperren geht, shield-check grün.
  **Nicht getestet:** im Browser (nur per Skript), Mail-Benachrichtigung gibt es nicht (Postwart verschickt keine Systemmails).
- **2.9.1 (30.11.2026): Sicherheitsprüfung.** Offener Redirect: `safeLocal(v, def, prefix)` in `webutil.js` (nur Pfade mit genau einem `/` am Anfang, kein `\`,
  keine Steuerzeichen, nach `new URL` normalisiert erneut geprüft, z. B. `/.//evil` → Standardziel), `back()` nutzt es immer und fasst führende `//` zusammen;
  `safeBack`/`safeTo`/`invBack` (web.js) und `weiter` (web-admin.js) darüber. SSRF Lexware: `lexwareBase()` (invoice.js) nur `https://api.lexware.io` bzw.
  `https://api.lexoffice.io` (ohne Port/Pfad), für den Lexware-Nachbau weitere Basis-Adressen per `LEXWARE_URL_EXTRA` (Komma-getrennt); Prüfung beim Speichern und bei
  jedem Aufruf, `redirect: 'error'`, Fehlermeldung nur Status + `message` aus Lexwares JSON (kein roher Antworttext). `VERSION` in html.js stand noch auf 2.8.1 → 2.9.1.
  Getestet (Server + Skript mit Anmeldung/2FA): `/harmlos` mit `/.//evil.example`, `//`, `/\`, `/x/..//` → `/`; Lexware-Adresse LAN-IP/http/fremder Host/Port abgelehnt.
- **2.10.0 (08.12.2026): Trennung privat/geschäftlich** (Wunsch Michael). Seite Rechnungen mit Reitern `bereich` = geschaeft (Standard, offene) | privat
  (Standard Status „Alle“, ohne Lexware-Hinweise/-Knopf) | pruefen | alle; privat = `status 'private'` oder Vorschlag `private` (nicht `sent`), prüfen = offen + `check`,
  geschäftlich = Rest. Alte Links `zuordnung=privat|pruefen` landen im Reiter, `zuordnung` sonst nur noch Firmenfilter. Hinweis im Reiter Geschäftlich, wenn etwas zu prüfen ist.
  **Privat nach Monat:** `privateParts()` = `Rechnungen/Privat/JJJJ/JJJJ-MM` (markPrivate, automatisch, Angaben ändern). Bestand in Jahresordnern zieht einmalig um
  (`applyAutoPrivate`, kv `privateMonthsV1`). **Automatisch privat:** `invoices.autoPrivate` all (Standard) | learned (nur „bisher immer privat“ über supplierAlias/invoiceDecisions)
  | off, Einstellungen → Rechnungen. Beim Ablegen (Mail + Scan) direkt in den Privat-Monatsordner, ohne Fähnchen, `hint` „automatisch privat – …“, `decided_at` gesetzt;
  bestehende offene Vorschläge `private` vor jedem Durchlauf (`applyAutoPrivate` nach applyNoDoc). **Korrektur:** Knopf „Geschäftlich“ / „Doch geschäftlich“ = `markBusiness()`
  (zurück in den Monatsordner mit Fähnchen, `suggestion business`, lernt, `invoiceDecisions[lieferant].business` sofort > privat); „Wieder öffnen“ aus Privat → `suggestion check`
  (Reiter Zu prüfen, wird nicht erneut automatisch abgelegt). Getestet (GreenMail + Ollama-Mock + Playwright 1280/iPhone 13): Netflix automatisch privat, Doch geschäftlich →
  nächste Netflix-Rechnung geschäftlich, Privat/Wieder öffnen, Modus learned lässt unbekannten Absender offen, all legt ab, Umzug Jahr → Monat, Reiter + Zahlen, kein Überlauf.
  **Nicht getestet:** echtes Alfahosting, echte Ollama-Qualität bei „zuordnung“ (mit „all“ entscheidet die KI – im Zweifel auf learned stellen).
- **2.11.0 (08.12.2026): Erst nach dem Lesen einsortieren** (Wunsch Michael: Kundenanfragen/Kontaktformular erst nach dem Lesen, antrainierbar). `src/readfirst.js`:
  `waitsForRead({from_addr, decision}, cfg)` = Absender-Einstellung (kv `readFirst`, `m:<adresse>` › `d:<domain>` ohne Freemail, `wait` true/false) › Ordner-Schalter
  `category.afterRead` (Standard nur **Kunden** an; nie inbox/spam/verdacht). Worker: ungelesene Mail (`readMessages` liefert jetzt `seen` + `reply_to`) mit wait → `planned` +
  Spalte `mails.wait_read = 1`, Grund „📖 wartet, bis du sie gelesen hast (…)“, bleibt im Posteingang; jeder scharfe Durchlauf prüft wartende (gelesen per IMAP-SEARCH SEEN oder
  Einstellung nicht mehr wartend → `wait_read 0` → normal verschieben). Gelesene neue Mails gehen sofort. Globales `sorting.onlySeen` bleibt unverändert davor.
  **Kontaktformular:** Mail von eigener Adresse mit fremder Reply-To wird nicht mehr als „eigene Adresse“ im Posteingang gelassen, sondern normal eingeordnet (KI-Hinweis
  „vermutlich Kontaktformular“, Kontaktliste über Reply-To), Prompt-Regel „Kontaktformular = kunden“, Kunden-Beschreibung erwähnt das Formular.
  **Antrainieren:** Sortier-Liste je Zeile „📖 erst nach Lesen“ / „⚡ sofort“ (`POST /mails/lesen-zuerst {absender, wert lesen|sofort, umfang m|d}`; „sofort“ gibt wartende
  Mails des Absenders frei + runOnce), Gelernt → „📖 Erst nach dem Lesen einsortieren“ (Liste, vergessen `POST /gelernt/lesen-zuerst/vergessen`, von Hand eintragen auch Domain),
  Einstellungen → Ordner Haken je Ordner (`read_<id>`), Pill „📖 nach dem Lesen“, Status-Pill „📖 wartet aufs Lesen“.
  Getestet (GreenMail + Ollama-Mock + Playwright 1280/iPhone 13): Anfrage + Formular warten, Newsletter geht; Anfrage gelesen → Kunden; Training Newsletter wartet / Formular-Adresse
  sofort gibt frei; Kunden-Haken aus → wartende gehen; Knöpfe, Gelernt-Liste, Domain-Eintrag, Ordner-Haken, kein Überlauf. **Nicht getestet:** echtes Alfahosting/Outlook
  (Gelesen-Markierung kommt dort per IMAP \Seen an – Vorschaufenster in Outlook markiert evtl. schon nach Sekunden als gelesen), echtes WordPress-Formular (Reply-To gesetzt?).
- **2.12.0 (08.12.2026): Art des Postfachs + eigene Merkmale für Rechnungen** (Idee Michael). Spalte `accounts.kind` private | mixed (Standard, Bestand) | business
  (`ACCOUNT_KINDS`, `accountKind()`), Auswahl im Postfach-Formular, Pill in der Liste. Rechnungs-Einstellungen: `invoices.businessWords/businessSenders/privateWords/privateSenders`
  (je Zeile; Wörter ≤ 3 Zeichen als ganzes Wort mit `\p{L}`, sonst Teilstring; Absender = Adresse oder Domain inkl. Subdomain). `invoiceRule(cfg, {from, text, accKind})` →
  {s, tier sender|words|account, why}; `analyze(…, {accKind})` (Mail-Weg: Quell-Postfach `acc`, Scans ohne). **Vorrang in `suggestionFor`:** eigene Firma im Beleg › Absender-Liste ›
  Gelerntes (invoiceDecisions/supplierAlias) › Stichwörter › Postfach-Art › KI. KI-Firmenvorschlag wird bei Privat-Regel ignoriert. Privat aus Regel = `privateSure` → zählt für
  autoPrivate „learned“. Grund steht als `hint` und in der Liste („Vorschlag: geschäftlich · Stichwort „PLA““). `applyRulesToOpen()` nach Speichern der Merkmale bzw. Ändern der
  Postfach-Art (offene ohne Marke, nicht bei von dir Entschiedenem). Sortieren: `classify` bekommt `mail.accKind` (Worker setzt es je Postfach), privat → keine Ordner kunden/lieferanten
  für die KI (`categoriesFor`) + Prompt-Zeile; gewerblich → Prompt-Zeile. CSS `.grid2`. Getestet (GreenMail mit 2 Postfächern + Mocks + Playwright): privates Postfach → privat abgelegt,
  „PLA“ aus privatem Postfach → geschäftlich, Absender-Domain → geschäftlich, „Kita“ → privat, neues Stichwort stuft offene um, KI-Enum ohne Kunden im privaten Postfach, 1280/390 px.
  **Nicht getestet:** echte Postfächer/Belege, Qualität der Sortier-KI mit eingeschränkten Ordnern.
- **2.13.0 (08.12.2026): Absender zuordnen** (Wunsch Michael: Liste der Rechnungsabsender, die die Automatik nicht sicher privat/geschäftlich zuordnen konnte, mit Zuordnung von Hand).
  `invoice.js`: `senderKeyOf(addr)` (Domain, bei Freemail die Adresse), `unclearSenders()` = Mail-Rechnungen (ohne noinvoice/order/duplicate/blocked) je Absender gruppiert,
  unklar = mind. eine „zu prüfen“ (suggestion check) oder geschäftlich **und** privat gemischt; ausgenommen: schon in businessSenders/privateSenders und kv `invoiceMixedSenders`.
  `assignSender(key, kind)`: business|private → in die Absender-Liste der Merkmale (Gegenliste bereinigt), offene Rechnungen des Absenders sofort umgestellt (hint „Absender … ist bei dir
  als … eingetragen“; privat nicht bei eigener Marke), danach `applyRulesToOpen`; mixed → kv (jede Rechnung einzeln prüfen, verschwindet aus der Liste); ask → aus kv zurück.
  `web.js`: Reiter „🏷 Absender zuordnen (n)“ (`/rechnungen?bereich=absender`, Tabelle mit Name, Domain/Adresse, Beispiele, Anzahl/Summe, zuletzt, bisher), Knöpfe Geschäftlich/Privat/Gemischt,
  Abschnitt „gemischt“ mit „zurücknehmen“, Route `POST /rechnungen/absender {key, wert}` (needFeature invoices, CSRF wie alle Formulare; bei privat + autoPrivate → runOnce).
  Scans haben keinen Absender und stehen nicht in der Liste. Getestet (GreenMail + Mocks + Playwright 1280/iPhone 13): irgendwer.de (zu prüfen) → Privat → Liste + Vorschlag privat,
  amazon.de (gemischt) → Gemischt → aus der Liste, zurücknehmen → wieder drin, kein Überlauf. **Nicht getestet:** echte Rechnungsbestände.
- **2.13.1 (10.12.2026): Auslieferung repariert + Versionierung.** Seit 2.10.0 (08.12.) scheiterte jeder Build im Job `security`: Trivy fand im nackten Basisimage `node:22-slim` eine
  kritische Lücke im mitgelieferten npm (cross-spawn) → Michael hatte noch 2.9.1 (keine „Art des Postfachs“). Jetzt wie bei Vedly: npm/corepack im Dockerfile entfernt, Trivy prüft das **fertige** Image
  (`docker build -t postwart-scan .`). Neu: Version im Kopf (Link `/neu`, rot „Update verfügbar“ aus `updateCheck`), Seite „Was ist neu“, `src/changelog.js` (VERSION fällt ohne `APP_VERSION` darauf zurück).
- **2.14.0 (10.12.2026): Anfragen, Immobilien, Status-Mails, Paperless, Ordner-Ort.** Neue Dateien: `inquiry.js` (Formular-Erkennung, Gesendet-Partner `correspondents`, Werbe-Wörter,
  Objekt-Erkennung Anschrift/Absender/Stichwort → gelernt kv `reSender`), `folders.js` (Umzug kv `folderMove`, je Postfach `done`, nur scharf; Ordner löschen erst nach dem Umzug),
  `status.js` (Gesendet-Scan kv `sentWatch`, `refreshAnswered`, Status-Mail per APPEND mit Kopf `X-Postwart-Status: 1`, `\Flagged`, Tabelle `status_mails`; kv `statusSince` = erster Lauf minus `maxAgeDays`;
  gelesen [+ alle Anfragen beantwortet/erledigt bei `moveWhen=answered`] → Ordner „Alte Status-Mails“), `paperless.js` (nur `virtual`-Kategorie mit `paperless`, nie Postfach-Art gewerblich/Objekt `business`/
  geschäftlicher Absender/Firma im Text oder PDF, nie `risk ≥ warnThreshold`, nur `%PDF-`, `scanAttachment`+`pdfRisk`, neu geschrieben mit pdf-lib (Annots/AA weg, nur Seiten kopiert, danach erneut `pdfRisk`),
  Dateiname selbst erzeugt + `path.resolve`-Prüfung, `.part` → umbenennen, doppelte über SHA-256 `paperless_docs`), `web-events.js` (Seiten `/fragen`, `/anfragen`, Einstellungen Hauptordner/Immobilien/
  Anfragen/Status/Paperless – Paperless nur Verwalter + Heimnetz, Pfad absolut und nicht Datenordner/Wurzel). `classify.js` neu: Feld `ereignis`, Kontaktformular nie Werbung unter `minConfidenceTrash`,
  Gesprächspartner nie Werbung, unsicher → `klaeren` mit `suggestion`. Michaels Installation (`isExempt`) bekommt einmalig die Objekte „Wohnung Irene“ und „HAUS Privat“ (kv `realEstateSeeded`, Merkmale leer).
  Getestet (GreenMail + Ollama-Mock + Playwright 1280/390): Formular → Anfragen, SEO → Angebote an mich, Hausgeld → Wohnung Irene/Abrechnungen + PDF in Paperless, PDF mit JavaScript → Verdacht,
  PDF mit „Flexisticker“ → nicht übergeben, unklar → Zu klären → „Postwart fragt“ → Kunden (Regel fest), Auftrag → Status-Mail, gelesen + erledigt → „Alte Status-Mails“, Umzug Posteingang → Sortiert (alle Mails).
  **Nicht getestet:** echter Mailserver (Gesendet-Ordner-Erkennung „beantwortet“, Ordner löschen), echtes Ollama-Modell (Ereignis-Erkennung), echter Paperless-Import, Windows-Freigabe mit Passwort.
- **2.15.0 (10.12.2026): Ordner-Baum + Absender-Rechnungen.** `web-mail.js` `folderTree`: Baum aus `delimiter`-Pfaden (fehlende Eltern → nächster vorhandener), `<details data-fold>`,
  offen = oberste Ebene oder enthält den gewählten Ordner (`data-keep`); `app.js` merkt den Zustand je Postfach in `localStorage` `pw_fold_<acc>`; zugeklappt `.cnt.sub` = Summe Ungelesene.
  `/rechnungen?absender=<domain|adresse>` (Regex-geprüft, LIKE mit ESCAPE) → Bereich „alle“, alle Zustände. Anlass: Michael fand Freepik-Rechnungen nicht – sie waren „Ohne Beleg“/„Jahr abgeschlossen“,
  die Reiter zeigen nur offene, `unclearSenders` zählte sie aber als „zu prüfen“ (jetzt „nicht zugeordnet“ mit Aufschlüsselung `checkSt`). Je Rechnung Link „Mail öffnen“ (folder+uid).
  Getestet (GreenMail + Playwright): Auf-/Zuklappen + Neuladen, Klick auf Namen öffnet Ordner, Freepik-Testdaten → 3 Zeilen inkl. „Ohne Beleg“, Mail-Links.
- **2.16.0 (10.12.2026): Spaltenbreite ziehbar.** `public/app.js` legt am PC (min-width 1001px, pointer fine) `.col-grip`-Griffe in `.mail-layout`, setzt `--w-side`/`--w-list` (localStorage `pw_cols`, Doppelklick = Standard, Mail-Ansicht behält ≥360px). Ordner-Spalte Standard 270px (230px unter 1250px).
- **2.15.2 (10.12.2026): verständliche Verbindungsfehler.** Anlass: T-Online „Failed to establish connection in required time“. `src/imap.js` `PROVIDERS`/`providerFor`/`connectHint`/`openClient` (Timeout, ENOTFOUND, Auth, Zertifikat, Port/SSL-Widerspruch; Anbieterdaten); genutzt in worker, webmail, Postfach-Test. Test in `tests/kern.test.mjs`.
- **2.15.1 (10.12.2026): Rechnungsdatum-Rückfall.** Anlass: Anwaltsrechnung von 2022 „ohne Datum“ stand als November 2026 offen (Monat fiel auf das Mail-Datum zurück).
  `invoice.js` `findInvoiceDate(text, maxDate)` (TT.MM.JJJJ/JJ, JJJJ-MM-TT, „3. März 2022“; bevorzugt hinter Rechnungsdatum/Belegdatum, dann Datum/vom ohne Liefer-/Fällig-; ungültige und Zukunft > +31 Tage verworfen),
  greift in `analyze`, wenn die KI kein Datum liefert. `fillMissingDates()` im Durchlauf (vor Auto-Privat): Rechnungen ohne Datum mit PDF → Text-Suche, sonst `kiExtract` erneut → `editInvoice(…, { learn: false })`
  (verschiebt Monat, schließt alte Jahre ab); je Rechnung nur ein Versuch (kv `invDateTried`), höchstens 30 je Lauf. Scans ohne Text bleiben ohne Datum → von Hand unter „Angaben ändern“.
  Tests: `findInvoiceDate`-Fälle + Nachdatieren mit echtem PDF → `archived`.

