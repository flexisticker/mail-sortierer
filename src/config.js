// Einstellungen mit Vorgaben. Gespeichert in kv 'config'; Passwort separat verschlüsselt (secrets.js).
import { kvGet, kvSet, sysGet, sysSet, currentUser } from './db.js'
import { listAccounts } from './accounts.js'
import { featuresOf } from './auth.js'

// docker (Unraid/NAS) oder windows (Setup mit Dienst)
export const PLATFORM = process.env.APP_PLATFORM || (process.platform === 'win32' ? 'windows' : 'docker')

// Kategorien = Unterordner des Hauptordners (folderBase). id bleibt fest (Regeln/Beispiele zeigen darauf), Name/Beschreibung änderbar.
// special: die KI wählt sie nie (Zu klären = unsicher, Alte Status-Mails = gelesene Status-Mails von Postwart)
// system: nur die Sicherheitsprüfung füllt sie (security.js)
export const DEFAULT_CATEGORIES = [
  { id: 'kunden', name: 'Kunden', desc: 'Laufender Austausch mit Kunden, die schon bei uns bestellt haben oder gerade bestellen: Aufträge, Freigaben, Rückfragen zu Aufträgen, Druckdaten, Reklamationen.', afterRead: true },
  { id: 'anfragen', name: 'Anfragen', desc: 'Neue Anfragen von echten Interessenten, die bei uns etwas kaufen oder machen lassen wollen: Preisanfragen, „was kostet …“, Mengen, Wunschtermin – auch über das Kontaktformular der eigenen Webseite.' },
  { id: 'akquise', name: 'Angebote an mich', desc: 'Firmen, die UNS etwas verkaufen wollen (Kaltakquise): SEO, Google-Ranking, Backlinks, Webdesign, Werbung, Leads, Kredite, Software, „Kooperation“, „unverbindliches Angebot für Sie“, Agenturen, Produktionsangebote aus dem Ausland.' },
  { id: 'lieferanten', name: 'Lieferanten', desc: 'Mails von Lieferanten und Dienstleistern, bei denen wir bestellen: Angebote auf unsere Anfrage, Bestell- und Auftragsbestätigungen, Lieferinfos, Rückfragen zu unseren Bestellungen.' },
  { id: 'rechnungen', name: 'Rechnungen und Zahlungen', desc: 'Rechnungen, Gutschriften, Mahnungen, Zahlungseingänge, Kontoauszüge, PayPal-/Bank-Zahlungsmeldungen, Abbuchungen und Abo-Rechnungen.' },
  { id: 'versand', name: 'Versand und Shop', desc: 'Sendungsverfolgung und Paketdienste (DHL, DPD, UPS, Sendcloud), Bestellbenachrichtigungen aus Shops und Marktplätzen (eBay, WooCommerce, Amazon) über Verkäufe.' },
  { id: 'software', name: 'Software und Lizenzen', desc: 'Gekaufte Software, Lizenzschlüssel, Seriennummern, Kaufbestätigungen von Programmen und Apps, Download-Links, Abo-Verlängerungen von Software, Konto-Daten zu gekaufter Software.' },
  { id: 'immobilien', name: 'Immobilien', desc: 'Alles zu eigenen Wohnungen und Häusern: Hausverwaltung, Hausgeld, Nebenkosten- und Heizkostenabrechnungen, Eigentümerversammlung, Mieter, Handwerker am Haus, Gebäude- und Wohnungsversicherungen, Grundsteuer, Strom/Gas/Wasser des Objekts.' },
  { id: 'system', name: 'System-Meldungen', desc: 'Automatische Meldungen von Software und Servern: NAS/Server, GitHub, Updates, Sicherungen, Anmelde- und Sicherheitshinweise, Konto-Bestätigungen, Passwort-Mails.' },
  { id: 'newsletter', name: 'Newsletter und Werbung', desc: 'Newsletter und Werbung von Shops und Firmen, bei denen man Kunde ist: Rabattaktionen, Umfragen, Social-Media-Benachrichtigungen, Webinar-Einladungen.' },
  { id: 'ausmisten', name: 'Ausmisten', desc: 'Offensichtlich unwichtige oder unerwünschte Mails: unseriöse Werbung, Gewinnspiele, Mails, die niemand braucht.' },
  { id: 'klaeren', name: 'Zu klären', desc: 'Mails, bei denen Postwart unsicher ist. Sie stehen in der Status-Mail und unter „Fragen“ – deine Antwort lernt Postwart.', special: true },
  { id: 'status', name: 'Alte Status-Mails', desc: 'Gelesene Status-Mails von Postwart (Übersicht der wichtigen Ereignisse).', special: true },
  // Sonderordner – die KI wählt sie nie selbst, nur die Sicherheitsprüfung (security.js)
  { id: 'spam', name: 'Spam', desc: 'Mails von Absendern auf Spam-Sperrlisten oder vom Mailserver als Spam markiert.', system: true },
  { id: 'verdacht', name: 'Achtung Verdacht', desc: 'Verdacht auf Phishing, Betrug oder gefährliche Anhänge. Nichts anklicken, nichts öffnen.', system: true }
]
// Frühere Vorgabe-Beschreibungen: wer sie nie geändert hat, bekommt die neuen
const OLD_DESC = {
  kunden: 'Anfragen, Aufträge, Rückfragen, Freigaben und Reklamationen von Kunden (echte Personen oder Firmen, die bei uns bestellen oder bestellen wollen), auch Anfragen über das Kontaktformular der eigenen Webseite.',
  lieferanten: 'Mails von Lieferanten und Dienstleistern: Angebote, Bestell- und Auftragsbestätigungen, Lieferinfos, Rückfragen zu unseren Bestellungen.',
  newsletter: 'Newsletter, Werbung, Angebote und Rabattaktionen, Umfragen, Social-Media-Benachrichtigungen, Webinar-Einladungen.',
  ausmisten: 'Offensichtlich unwichtige oder unerwünschte Mails: Spam, unseriöse Werbung, Kaltakquise, Gewinnspiele, Mails, die niemand braucht.'
}

// Immobilien: Objekte × Unterordner (Immobilien/<Objekt>/<Unterordner>). Unterordner sind für alle Objekte gleich.
export const DEFAULT_RE_SUBS = [
  { id: 'abrechnungen', name: 'Abrechnungen', desc: 'Hausgeld-, Nebenkosten-, Heizkosten- und Wasserabrechnungen, Wirtschaftsplan, Jahresabrechnung.', words: 'Abrechnung\nHausgeld\nNebenkosten\nHeizkosten\nWirtschaftsplan\nJahresabrechnung', paperless: true },
  { id: 'rechnungen', name: 'Rechnungen', desc: 'Rechnungen von Handwerkern, Material, Dienstleistern für das Objekt.', words: 'Rechnung\nHandwerker\nReparatur', paperless: false },
  { id: 'versicherungen', name: 'Versicherungen', desc: 'Gebäude-, Wohngebäude-, Hausrat-, Haftpflicht-Versicherung des Objekts: Policen, Beitragsrechnungen, Schadensmeldungen.', words: 'Versicherung\nPolice\nVersicherungsschein\nBeitragsrechnung\nSchaden', paperless: true },
  { id: 'vertraege', name: 'Verträge', desc: 'Mietvertrag, Verwaltervertrag, Strom-, Gas-, Wasser-, Internetverträge, Wartungsverträge.', words: 'Vertrag\nMietvertrag\nVertragsbestätigung\nKündigung', paperless: true },
  { id: 'steuern', name: 'Steuern und Ämter', desc: 'Grundsteuer, Bescheide, Finanzamt, Stadt/Gemeinde, Gebühren.', words: 'Grundsteuer\nBescheid\nFinanzamt\nGemeinde\nStadtverwaltung\nGebühren', paperless: true },
  { id: 'schriftverkehr', name: 'Schriftverkehr', desc: 'Alles andere zum Objekt: Verwaltung, Mieter, Eigentümerversammlung, Handwerker-Termine.', words: 'Eigentümerversammlung\nEinladung\nProtokoll', paperless: false }
]
export const FOLDER_BASES = { root: 'unter dem Hauptordner', inbox: 'direkt unter dem Posteingang', top: 'oberste Ebene' }
// Ereignisse, die in der Status-Mail stehen können
export const EVENTS = {
  auftrag: '🟢 Auftrag erteilt',
  anfrage: '🔵 Angebotsanfrage',
  kontaktformular: '🟣 Kontaktformular',
  reklamation: '🟠 Reklamation',
  klaeren: '❓ Bitte entscheiden',
  paperless: '📄 An Paperless übergeben',
  rechnung: '🧾 Neue Rechnung',
  verdacht: '⚠ Verdacht'
}
export const INQUIRY_EVENTS = ['anfrage', 'kontaktformular', 'reklamation', 'auftrag'] // brauchen eine Antwort

export const DEFAULT_CONFIG = {
  imap: { host: '', port: 993, secure: true, user: '', allowSelfSigned: false }, // nur noch für den Umzug von 1.0
  invoices: {
    accountId: 0,            // Sammel-Postfach (z. B. rechnung@firma.de); 0 = Rechnungen nicht sammeln
    root: 'Rechnungen',      // Rechnungen/2026/2026-11
    privateName: 'Privat',   // Rechnungen/Privat/2026/2026-11
    autoPrivate: 'all',      // erkannte private Rechnungen gleich ablegen: off | learned (nur bekannte Absender) | all (auch KI-Einschätzung)
    noInvoiceName: 'Keine Rechnung',
    orderName: 'Auftragsbestätigungen', // Rechnungen/Auftragsbestätigungen/2026
    flagOpen: true,          // offene Rechnungen in Outlook mit Fähnchen
    fromYear: 0,             // Rechnungen erst ab diesem Jahr zu Lexware prüfen (0 = alle); ältere = „Jahr abgeschlossen“
    scanEnabled: !!process.env.SCAN_DIR, // Windows-Setup: im Setup gewählter Scan-Ordner ist gleich eingeschaltet
    scanDir: process.env.SCAN_DIR || (PLATFORM === 'windows' ? '' : '/scan'), // Docker: Freigabe → /scan, Windows: Ordner wählen (z. B. C:\\Scans)
    scanUser: '',            // Windows: Benutzer für eine Netzwerkfreigabe (\\\\NAS\\scan), Passwort verschlüsselt
    lexwareUrl: 'https://api.lexware.io',
    ownerName: '',           // Name des Inhabers, wie er in Rechnungsanschriften steht
    companies: '',           // je Zeile eine Firma/Marke – steht sie in der Rechnung, ist sie geschäftlich
    businessWords: '',       // je Zeile ein Stichwort, das eine Rechnung als geschäftlich kennzeichnet (z. B. Filament, Druckerei)
    businessSenders: '',     // je Zeile Absender-Adresse oder Domain → geschäftlich
    privateWords: '',        // Gegenstück privat (z. B. Netflix, Kita)
    privateSenders: ''
  },
  security: {
    phishThreshold: 60,      // ab dieser Punktzahl → Ordner „Achtung Verdacht“
    warnThreshold: 30,       // ab hier Warnhinweis in der Oberfläche
    blockDangerous: true,    // gefährliche Anhänge immer als Verdacht behandeln
    brands: '',              // zusätzliche Marken (je Zeile „Name = domain.de, domain2.de“), die oft gefälscht werden
    dnsbl: true,             // Spam-Sperrlisten abfragen (nur IP/Domain gehen an den Listenbetreiber, kein Inhalt)
    ipLists: 'zen.spamhaus.org\nbl.spamcop.net',
    domainLists: 'dbl.spamhaus.org\nmulti.surbl.org',
    dnsServer: '',           // DNS-Server für die Sperrlisten, leer = automatisch (wie das System)
    spamHeader: true         // Spam-Kennzeichnung des Mailservers (X-Spam-Flag) übernehmen
  },
  cleanup: { spam: 0, verdacht: 0, mode: 'trash' }, // Tage im Ordner, 0 = nie aufräumen
  sorting: {
    onlySeen: false,         // nur gelesene Mails einsortieren (ungelesene bleiben, werden aber auf Gefahr geprüft)
    danger: 'move'           // gefährliche Mails: move = nach „Achtung Verdacht“, mark = im Posteingang lassen und markieren
  },
  webmail: { mobileDays: 14 }, // Mail-Programm: am Handy/Tablet nur die letzten n Tage zeigen (0 = alle)
  business: { name: '', description: '' }, // Betrieb – nur als Hintergrund für die KI
  ollama: { url: PLATFORM === 'windows' ? 'http://localhost:11434' : '', model: 'qwen2.5:7b', timeoutSec: 120, numCtx: 4096, extra: [] }, // extra: weitere Ollama-Server [{url, model}]
  root: 'Sortiert',
  folderBase: 'root',       // root = unter „Sortiert“, inbox = direkt unter dem Posteingang, top = oberste Ebene
  categories: DEFAULT_CATEGORIES,
  realEstate: { objects: [], subs: DEFAULT_RE_SUBS }, // objects: [{ id, name, addresses, senders, words, business }]
  inquiry: {
    formSenders: '',        // Absender (Adresse/Domain) der eigenen Kontaktformulare
    formWords: 'Kontaktformular\nNeue Nachricht über\nNeue Anfrage über\nWPForms\nContact Form 7\nFormular-Eintrag',
    adWords: 'SEO\nBacklink\nRanking\nGoogle-Bewertungen\nLeads\nLeadgenerierung\nKooperation\nGastbeitrag\nWebdesign\nunverbindliches Angebot\nKaltakquise\nOutsourcing\nRelaunch Ihrer Webseite\nmehr Kunden\nUmsatz steigern'
  },
  status: {
    enabled: true,          // Status-Mail in den Posteingang legen, wenn Wichtiges passiert
    events: ['auftrag', 'anfrage', 'kontaktformular', 'reklamation', 'klaeren', 'paperless'],
    moveWhen: 'answered',   // read = sobald gelesen, answered = wenn alle Anfragen darin beantwortet/erledigt sind
    baseUrl: '',            // Adresse von Postwart für die Links in der Status-Mail (z. B. https://postwart.example.de)
    maxAgeDays: 3           // ältere Mails (Altbestand) erzeugen keine Status-Mail
  },
  paperless: {
    enabled: false,
    dir: process.env.PAPERLESS_DIR || (PLATFORM === 'windows' ? '' : '/paperless'),
    user: '',               // Windows: Benutzer für \\Server\Freigabe (Passwort verschlüsselt: paperlessPassword)
    subdirs: true,          // <Objekt>/<Unterordner> als Unterordner (Paperless: CONSUMER_SUBDIRS_AS_TAGS)
    rewrite: true           // PDF vor der Übergabe neu schreiben (aktive Inhalte fallen weg)
  },
  paused: false,
  intervalMin: 5,           // wie oft nachsehen
  batchDay: 25,             // Mails je Durchlauf tagsüber
  batchNight: 300,          // Mails je Durchlauf nachts (Altbestand)
  nightFrom: 22, nightTo: 6,
  backlog: true,            // Altbestand im Posteingang mitbearbeiten
  backlogMonths: 0,         // 0 = alle, sonst nur Mails der letzten n Monate
  minConfidence: 70,        // darunter bleibt die Mail im Posteingang
  minConfidenceTrash: 85,   // für „Ausmisten“ höhere Sicherheit nötig
  ruleAfter: 2,             // nach so vielen gleichen Korrekturen gilt eine Absender-Regel fest
  maxExamples: 6,           // Beispiele, die die KI je Mail mitbekommt
  ownAddresses: ''          // eigene Adressen (Komma) – Mails davon bleiben im Posteingang
}

function merge (base, over) {
  const out = { ...base }
  for (const [k, v] of Object.entries(over || {})) {
    if (v && typeof v === 'object' && !Array.isArray(v) && base[k] && typeof base[k] === 'object' && !Array.isArray(base[k])) out[k] = merge(base[k], v)
    else if (v !== undefined) out[k] = v
  }
  return out
}

export function getConfig () {
  const saved = kvGet('config', {})
  const c = merge(DEFAULT_CONFIG, saved)
  // Ollama (die gemeinsame KI) stellt nur der Verwalter ein – gilt für alle Nutzer
  c.ollama = merge(DEFAULT_CONFIG.ollama, (sysGet('config', {}) || {}).ollama || {})
  // Bereiche, die der Verwalter für diesen Nutzer freigegeben hat
  const user = currentUser()
  c.features = featuresOf(user)
  if (user && user.role !== 'admin' && !(saved.sorting && saved.sorting.danger)) c.sorting.danger = 'mark'
  if (!c.features.invoices) { c.invoices.accountId = 0; c.invoices.scanEnabled = false }
  if (!c.features.scan) c.invoices.scanEnabled = false
  if (!c.features.cleanup) c.cleanup = { ...c.cleanup, spam: 0, verdacht: 0 }
  // Kategorien: feste (IDs bleiben, Name/Beschreibung änderbar) + eigene Ordner (id c_…)
  const savedCats = Array.isArray(c.categories) ? c.categories : []
  const fixed = DEFAULT_CATEGORIES.map(d => {
    const s = savedCats.find(x => x.id === d.id) || {}
    const desc = s.desc && s.desc !== OLD_DESC[d.id] ? s.desc : d.desc
    const noRead = d.system || d.special
    return { id: d.id, name: cleanFolderName(s.name) || d.name, desc: String(desc).slice(0, 600), off: d.system ? false : !!s.off, system: !!d.system, special: !!d.special, afterRead: noRead ? false : (typeof s.afterRead === 'boolean' ? s.afterRead : !!d.afterRead) }
  })
  const custom = savedCats.filter(x => x && /^c_[a-z0-9]{4,16}$/.test(x.id) && cleanFolderName(x.name))
    .map(x => ({ id: x.id, name: cleanFolderName(x.name), desc: String(x.desc || '').slice(0, 600), off: !!x.off, custom: true, afterRead: !!x.afterRead }))
  if (!FOLDER_BASES[c.folderBase]) c.folderBase = 'root'
  c.realEstate = normRealEstate(c.realEstate)
  const plain = fixed.filter(x => !x.system && !x.special)
  c.categories = [...plain, ...custom, ...fixed.filter(x => x.special), ...fixed.filter(x => x.system), ...realEstateCats(c, fixed.find(x => x.id === 'immobilien'))]
  if (!['read', 'answered'].includes(c.status.moveWhen)) c.status.moveWhen = 'answered'
  if (!Array.isArray(c.status.events)) c.status.events = DEFAULT_CONFIG.status.events
  return c
}

// ---- Immobilien: Objekte und Unterordner ----
const reId = (v) => /^[a-z0-9]{2,16}$/.test(String(v || '')) ? String(v) : ''
export function normRealEstate (re) {
  const r = re || {}
  const subs = (Array.isArray(r.subs) && r.subs.length ? r.subs : DEFAULT_RE_SUBS)
    .filter(s => reId(s.id) && cleanFolderName(s.name)).slice(0, 15)
    .map(s => ({ id: s.id, name: cleanFolderName(s.name), desc: String(s.desc || '').slice(0, 300), words: String(s.words || '').slice(0, 2000), paperless: !!s.paperless }))
  const objects = (Array.isArray(r.objects) ? r.objects : [])
    .filter(o => reId(o.id) && cleanFolderName(o.name)).slice(0, 10)
    .map(o => ({ id: o.id, name: cleanFolderName(o.name), addresses: String(o.addresses || '').slice(0, 2000), senders: String(o.senders || '').slice(0, 2000), words: String(o.words || '').slice(0, 2000), business: !!o.business }))
  return { objects, subs: subs.length ? subs : DEFAULT_RE_SUBS }
}
// Je Objekt × Unterordner eine (abgeleitete) Kategorie – Regeln, Beispiele, Korrekturen arbeiten damit wie mit jedem Ordner
export const reCatId = (objId, subId) => `im_${objId}_${subId}`
function realEstateCats (c, parent) {
  if (!parent || parent.off) return []
  const out = []
  for (const o of c.realEstate.objects) {
    for (const s of c.realEstate.subs) {
      out.push({ id: reCatId(o.id, s.id), name: `${parent.name} › ${o.name} › ${s.name}`, path: [parent.name, o.name, s.name], desc: s.desc, virtual: true, obj: o.id, sub: s.id, paperless: s.paperless && !o.business, business: o.business })
    }
  }
  return out
}
export const hasRealEstateObjects = (c = getConfig()) => c.realEstate.objects.length > 0 && !(categoryById('immobilien', c) || {}).off
// Hauptordner als Pfad-Teile: [„Sortiert“], [„INBOX“] oder [] (oberste Ebene)
export function baseParts (c, base = c.folderBase) {
  if (base === 'inbox') return ['INBOX']
  if (base === 'top') return []
  return [c.root || 'Sortiert']
}

export function saveConfig (patch) {
  const { ollama, ...rest } = patch || {}
  // Die gemeinsame KI darf nur der Verwalter ändern
  const u = currentUser()
  if (ollama && (!u || u.role === 'admin')) { const sys = sysGet('config', {}) || {}; sysSet('config', { ...sys, ollama: merge(sys.ollama || DEFAULT_CONFIG.ollama, ollama) }) }
  // Abgeleitete Werte (Freigaben, Ollama) nicht in die Nutzer-Einstellungen schreiben
  const { features, ollama: _o, ...cur } = getConfig()
  const c = merge(cur, rest)
  const saved = kvGet('config', {}) || {}
  // Werte, die nur wegen fehlender Freigabe abgeschaltet sind, nicht überschreiben
  if (!features.invoices && !(rest.invoices && 'accountId' in rest.invoices)) c.invoices.accountId = (saved.invoices || {}).accountId || 0
  if ((!features.invoices || !features.scan) && !(rest.invoices && 'scanEnabled' in rest.invoices)) c.invoices.scanEnabled = (saved.invoices || {}).scanEnabled ?? DEFAULT_CONFIG.invoices.scanEnabled
  if (!features.cleanup && !rest.cleanup) c.cleanup = saved.cleanup || DEFAULT_CONFIG.cleanup
  // Die Haupt-Datenbank ist zugleich die des ersten Kontos: Ollama-Einstellung dort nicht verlieren
  c.ollama = (sysGet('config', {}) || {}).ollama || DEFAULT_CONFIG.ollama
  c.categories = (c.categories || []).filter(x => !x.virtual) // Immobilien-Unterordner werden immer neu abgeleitet
  kvSet('config', c)
  return getConfig()
}

// Ordnernamen ohne Zeichen, die in IMAP/Outlook Ärger machen
export function cleanFolderName (s) {
  return String(s || '').replace(/[/\\.&%*"<>|:?\x00-\x1f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 60)
}

export const activeCategories = (c = getConfig()) => c.categories.filter(x => !x.off)
// Ordner, zwischen denen die KI wählt (ohne „Achtung Verdacht“)
export const kiCategories = (c = getConfig()) => activeCategories(c).filter(x => !x.system && !x.special && !x.virtual)
// Ordner, die man in der Oberfläche einstellen kann (ohne die abgeleiteten Immobilien-Unterordner)
export const editableCategories = (c = getConfig()) => c.categories.filter(x => !x.virtual)
// Ziele zum Korrigieren: alles außer dem Immobilien-Oberordner, wenn es Objekte gibt
export const targetCategories = (c = getConfig()) => activeCategories(c).filter(x => !(x.id === 'immobilien' && c.realEstate.objects.length))
export const companyList = (c = getConfig()) => String(c.invoices.companies || '').split(/\n|,/).map(x => x.trim()).filter(Boolean).slice(0, 20)
export const categoryById = (id, c = getConfig()) => c.categories.find(x => x.id === id)
export function targetLabel (id, c = getConfig()) {
  if (id === 'inbox') return 'Posteingang'
  const cat = categoryById(id, c)
  return cat ? cat.name : id
}

export function ownAddresses (c = getConfig()) {
  return String(c.ownAddresses || '').split(/[,;\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean)
    .concat(listAccounts().map(a => String(a.user || '').toLowerCase()).filter(u => u.includes('@')))
}

export function isNight (c = getConfig(), d = new Date()) {
  const h = d.getHours()
  return c.nightFrom > c.nightTo ? (h >= c.nightFrom || h < c.nightTo) : (h >= c.nightFrom && h < c.nightTo)
}
