// IMAP-Zugriff (imapflow). Liest nur Kopfzeilen und den Anfang des Textes, verschiebt Mails, legt Ordner an.
import crypto from 'node:crypto'
import { ImapFlow } from 'imapflow'
import { simpleParser } from 'mailparser'
import { accountPassword } from './accounts.js'
import { baseParts } from './config.js'

const READ_BYTES = 96 * 1024   // so viel von jeder Mail wird gelesen (Anhänge nicht)
const SNIPPET = 1500

export function connect (acc) {
  if (!acc || !acc.host || !acc.user) throw new Error('Postfach ist nicht vollständig eingerichtet (Einstellungen → Postfächer).')
  const pass = accountPassword(acc)
  if (!pass) throw new Error(`Passwort für ${acc.user} fehlt (Einstellungen → Postfächer).`)
  return new ImapFlow({
    host: acc.host, port: Number(acc.port) || 993, secure: !!acc.secure,
    auth: { user: acc.user, pass },
    logger: false,
    tls: acc.allow_self_signed ? { rejectUnauthorized: false } : undefined,
    connectionTimeout: 30000, greetingTimeout: 20000, socketTimeout: 5 * 60000
  })
}

// Bekannte Anbieter: richtige IMAP-Daten für verständliche Fehlermeldungen
const PROVIDERS = [
  [/t-online\.de$|magenta/i, 'T-Online', 'secureimap.t-online.de', 993, 'Passwort: das eigene „E-Mail-Passwort“ aus dem Telekom-Kundencenter, nicht das Login-Passwort.'],
  [/gmx\.(de|net|at|ch)$/i, 'GMX', 'imap.gmx.net', 993, 'IMAP muss im GMX-Postfach unter Einstellungen → POP3/IMAP freigeschaltet sein.'],
  [/web\.de$/i, 'WEB.DE', 'imap.web.de', 993, 'IMAP muss im WEB.DE-Postfach unter Einstellungen → POP3/IMAP freigeschaltet sein.'],
  [/gmail\.com$|googlemail\.com$/i, 'Gmail', 'imap.gmail.com', 993, 'Passwort: ein App-Passwort aus dem Google-Konto.'],
  [/(outlook|hotmail|live)\.(com|de)$/i, 'Outlook.com', 'outlook.office365.com', 993, ''],
  [/ionos|1und1|online\.de$/i, 'IONOS', 'imap.ionos.de', 993, ''],
  [/strato/i, 'Strato', 'imap.strato.de', 993, '']
]
export function providerFor (acc) {
  const dom = String((acc && acc.user) || '').toLowerCase().split('@')[1] || ''
  const p = PROVIDERS.find(([re]) => re.test(dom) || re.test(String(acc && acc.host || '')))
  return p ? { name: p[1], host: p[2], port: p[3], note: p[4] } : null
}
/** Verbindungsfehler in verständliches Deutsch mit Abhilfe (Server, Port, SSL) */
export function connectHint (e, acc) {
  const msg = String((e && (e.message || e.code)) || e || '')
  const where = `${acc.host}:${Number(acc.port) || 993}${acc.secure ? ' mit SSL/TLS' : ' ohne SSL/TLS'}`
  const p = providerFor(acc)
  const right = p ? ` Richtig für ${p.name}: Server ${p.host}, Port ${p.port}, Haken „SSL/TLS“ an.${p.note ? ' ' + p.note : ''}` : ' Server, Port und SSL-Haken mit den Angaben deines Anbieters vergleichen (meist Port 993 mit SSL/TLS).'
  if (e && e.authenticationFailed) return `Anmeldung abgelehnt: Benutzer oder Passwort falsch.${p && p.note ? ' ' + p.note : ''}`
  if (/ENOTFOUND|EAI_AGAIN/i.test(msg)) return `Server „${acc.host}“ gibt es nicht (Tippfehler?).${right}`
  if (/Failed to establish connection|ETIMEDOUT|ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|greeting|timeout/i.test(msg)) {
    const sslMismatch = (Number(acc.port) === 993 && !acc.secure) || (Number(acc.port) === 143 && acc.secure)
    return `Keine Verbindung zu ${where} (Server antwortet nicht rechtzeitig).${sslMismatch ? ' Port und SSL-Haken passen nicht zusammen: Port 993 braucht SSL/TLS an, Port 143 aus.' : ''}${right}`
  }
  if (/certificate|self.signed|CERT_/i.test(msg)) return `Das Zertifikat von ${acc.host} passt nicht zum Servernamen.${right}`
  return msg
}
/** Verbinden mit verständlicher Fehlermeldung */
export async function openClient (client, acc) {
  try { await client.connect() } catch (e) {
    const err = new Error(connectHint(e, acc))
    err.authenticationFailed = !!e.authenticationFailed
    err.cause = e
    throw err
  }
}

export async function withClient (acc, fn) {
  const client = connect(acc)
  client.on('error', () => {}) // Fehler kommen über die awaits
  await openClient(client, acc)
  try { return await fn(client) } finally { await client.logout().catch(() => client.close()) }
}

// Pfad als Teile – imapflow setzt Trennzeichen und Namensraum (z. B. „INBOX.“) selbst
// Hauptordner: „Sortiert“, direkt unter dem Posteingang (INBOX) oder oberste Ebene; Immobilien haben Unterordner (cat.path).
export function categoryPath (cfg, cat, base = cfg.folderBase) {
  return [...baseParts(cfg, base), ...(cat.path || [cat.name])]
}

export function pathString (client, parts) {
  if (!Array.isArray(parts)) return parts
  const ns = client.namespace || {}
  const p = parts.join(ns.delimiter || '/')
  if (p.toUpperCase() === 'INBOX') return 'INBOX' // wie imapflow: Posteingang ohne Namensraum
  return ns.prefix && !p.startsWith(ns.prefix) ? ns.prefix + p : p
}

export async function ensureFolders (client, cfg, cats) {
  const existing = new Set((await client.list()).map(b => b.path))
  const created = []
  for (const parts of cats.map(c => categoryPath(cfg, c))) {
    // auch die Ordner darüber (Hauptordner, Immobilien/<Objekt>) anlegen
    for (let i = 1; i <= parts.length; i++) {
      const sub = parts.slice(0, i)
      const p = pathString(client, sub)
      if (p === 'INBOX' || existing.has(p)) continue
      await client.mailboxCreate(sub)
      await client.mailboxSubscribe(p).catch(() => {}) // Outlook zeigt oft nur abonnierte Ordner
      existing.add(p)
      created.push(p)
    }
  }
  return created
}

export async function listFolders (client) {
  return (await client.list()).map(b => b.path)
}

function addrOf (env, key = 'from') {
  const a = (env && env[key] && env[key][0]) || {}
  return { addr: String(a.address || '').toLowerCase(), name: String(a.name || '') }
}

function attachmentNames (node, out = []) {
  if (!node) return out
  const fn = (node.dispositionParameters && node.dispositionParameters.filename) || (node.parameters && node.parameters.name)
  if (fn) out.push(String(fn).slice(0, 120))
  for (const c of node.childNodes || []) attachmentNames(c, out)
  return out
}

function cleanText (s) {
  return String(s || '')
    .replace(/ /g, ' ')
    .replace(/[​-‏‪-‮⁠-⁯﻿]/g, '')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n+/g, '\n')
    .trim()
}

export function synthMsgId (from, date, subject) {
  return '<sortierer-' + crypto.createHash('sha1').update(`${from}|${date}|${subject}`).digest('hex') + '@lokal>'
}

// Mails lesen: UIDs → Kopf, Ausschnitt, Hinweise (Newsletter-Kopfzeilen, Anhänge)
export async function readMessages (client, uids) {
  const out = []
  if (!uids.length) return out
  const msgs = await client.fetchAll(uids, {
    uid: true, envelope: true, bodyStructure: true, internalDate: true, size: true, flags: true,
    headers: ['list-unsubscribe', 'list-id', 'precedence', 'auto-submitted', 'x-auto-response-suppress', 'x-postwart-status'],
    source: { start: 0, maxLength: READ_BYTES }
  }, { uid: true })
  for (const m of msgs) {
    const from = addrOf(m.envelope)
    const subject = String((m.envelope && m.envelope.subject) || '').slice(0, 300)
    const date = (m.envelope && m.envelope.date) || m.internalDate
    const dateIso = date ? new Date(date).toISOString() : ''
    let text = ''
    let parsed = null
    try {
      parsed = await simpleParser(m.source || Buffer.alloc(0), { skipImageLinks: true, skipTextToHtml: true })
      text = parsed.text || (parsed.html ? String(parsed.html).replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ') : '')
    } catch { text = '' }
    const headers = String(m.headers || '').toLowerCase()
    const hints = []
    if (headers.includes('list-unsubscribe')) hints.push('hat Abmelde-Link (List-Unsubscribe)')
    if (headers.includes('list-id')) hints.push('kommt über eine Verteilerliste (List-Id)')
    if (/precedence:\s*(bulk|list|junk)/.test(headers)) hints.push('Massenversand (Precedence bulk)')
    if (/auto-submitted:\s*auto-/.test(headers)) hints.push('automatisch erzeugt (Auto-Submitted)')
    if (/^(no-?reply|do-?not-?reply|noreply|mailer-daemon|notifications?|info@|news(letter)?@)/.test(from.addr)) hints.push('Absender ist eine automatische Adresse')
    const att = attachmentNames(m.bodyStructure).filter(n => !/^(image|outlook-)\S*\.(png|gif|jpe?g)$/i.test(n)) // eingebettete Signaturbilder weglassen
    if (att.length) hints.push('Anhänge: ' + att.slice(0, 6).join(', '))
    const msgid = (m.envelope && m.envelope.messageId) || synthMsgId(from.addr, dateIso, subject)
    // Für die Sicherheitsprüfung: Archive/Office-Dateien vollständig laden (nur als Bytes, nie geöffnet), max. 15 MB
    let attachments = parsed ? (parsed.attachments || []).filter(a => !(a.related && /^image\//.test(a.contentType))) : []
    if (att.some(n => /\.(zip|rar|7z|docx|xlsx|pptx|doc|xls)$/i.test(n)) && m.size && m.size <= 15 * 1024 * 1024 && m.size > READ_BYTES) {
      try {
        const full = await client.fetchOne(String(m.uid), { source: true }, { uid: true })
        const p2 = await simpleParser(full.source, { skipImageLinks: true, skipTextToHtml: true })
        attachments = (p2.attachments || []).filter(a => !(a.related && /^image\//.test(a.contentType)))
      } catch { /* bleibt bei den Namen */ }
    }
    out.push({
      uid: m.uid,
      msgid: String(msgid).slice(0, 500),
      from_addr: from.addr,
      from_name: from.name.slice(0, 200),
      domain: from.addr.split('@')[1] || '',
      subject,
      date: dateIso,
      snippet: cleanText(text).slice(0, SNIPPET),
      hints: hints.join('; '),
      attNames: att,
      seen: !!(m.flags && m.flags.has('\\Seen')),
      isStatus: headers.includes('x-postwart-status'), // eigene Status-Mail von Postwart – nie einsortieren
      attText: '', // wird bei Bedarf (Immobilien) mit Text aus PDF-Anhängen gefüllt
      reply_to: String(((m.envelope && m.envelope.replyTo) || [])[0]?.address || '').toLowerCase().slice(0, 200),
      // nur für die Prüfung im Speicher, wird nicht gespeichert
      _headers: parsed ? parsed.headers : new Map(),
      _html: parsed && parsed.html ? String(parsed.html).slice(0, 400000) : '',
      _text: cleanText(text).slice(0, 20000),
      _attachments: attachments.map(a => ({ filename: a.filename || '', contentType: a.contentType || '', content: a.content }))
    })
  }
  return out
}

// Nur Message-IDs (für Ordner-Beobachtung, schnell)
export async function readIds (client, uids) {
  if (!uids.length) return []
  const msgs = await client.fetchAll(uids, { uid: true, envelope: true }, { uid: true })
  return msgs.map(m => {
    const from = addrOf(m.envelope)
    const subject = String((m.envelope && m.envelope.subject) || '').slice(0, 300)
    const dateIso = m.envelope && m.envelope.date ? new Date(m.envelope.date).toISOString() : ''
    return { uid: m.uid, msgid: (m.envelope && m.envelope.messageId) || synthMsgId(from.addr, dateIso, subject) }
  })
}

// Verschieben; liefert die neue UID im Zielordner (falls der Server sie meldet)
export async function moveMessage (client, uid, destPath) {
  const r = await client.messageMove(String(uid), destPath, { uid: true })
  if (!r) throw new Error('Verschieben fehlgeschlagen')
  const newUid = r.uidMap && r.uidMap.get(Number(uid))
  return newUid || null
}

export async function findByMsgId (client, msgid) {
  if (!msgid || msgid.startsWith('<sortierer-')) return []
  const r = await client.search({ header: { 'message-id': msgid } }, { uid: true })
  return Array.isArray(r) ? r : []
}

// Ordner (auch verschachtelt) anlegen und abonnieren, falls nötig. parts = ['Rechnungen', '2026', '2026-11']
export async function ensurePath (client, parts, known) {
  const have = known || new Set((await client.list()).map(b => b.path))
  for (let i = 1; i <= parts.length; i++) {
    const p = pathString(client, parts.slice(0, i))
    if (have.has(p)) continue
    await client.mailboxCreate(parts.slice(0, i))
    await client.mailboxSubscribe(p).catch(() => {})
    have.add(p)
  }
  return pathString(client, parts)
}

// Ganze Mail (mit Anhängen) laden – nur für Rechnungen
export async function fetchSource (client, uid) {
  const m = await client.fetchOne(String(uid), { source: true }, { uid: true })
  if (!m || !m.source) throw new Error('Mail nicht mehr vorhanden')
  return m.source
}

export async function appendMessage (client, path, source, flags) {
  const r = await client.append(path, source, flags || [])
  return (r && r.uid) || null
}

export async function setFlag (client, path, uid, flag, on) {
  if (!uid) return
  const lock = await client.getMailboxLock(path)
  try {
    if (on) await client.messageFlagsAdd(String(uid), [flag], { uid: true })
    else await client.messageFlagsRemove(String(uid), [flag], { uid: true })
  } finally { lock.release() }
}
