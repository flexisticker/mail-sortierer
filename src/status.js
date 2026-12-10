// Status-Mails: Postwart legt eine Übersicht der wichtigen Ereignisse (Auftrag, Anfrage, Kontaktformular, Reklamation, Fragen,
// Paperless) als ungelesene Mail mit Fähnchen in den Posteingang – direkt per IMAP, nichts geht über den Mailserver nach außen.
// Gelesene Status-Mails wandern nach „Alte Status-Mails“ (Einstellung: sofort oder erst, wenn alle Anfragen darin beantwortet sind).
// Beantwortet = Antwort im Gesendet-Ordner (an den Absender bzw. die Antwort-Adresse des Kontaktformulars), \Answered oder „erledigt“.
import crypto from 'node:crypto'
import MailComposer from 'nodemailer/lib/mail-composer/index.js'
import { db, now, kvGet, kvSet, log } from './db.js'
import { EVENTS, INQUIRY_EVENTS, targetLabel } from './config.js'
import { noteSent } from './inquiry.js'
import { esc, VERSION } from './html.js'

const SENT_NAMES = ['sent', 'gesendet', 'gesendete elemente', 'gesendete objekte', 'sent items', 'sent messages', 'gesendete nachrichten']

// ---------- Gesendet-Ordner lesen: an wen hast du geschrieben? ----------
export async function findSent (client) {
  const list = await client.list()
  const special = list.find(b => b.specialUse === '\\Sent')
  if (special) return special.path
  const byName = list.find(b => SENT_NAMES.includes(String(b.name || '').toLowerCase()))
  return byName ? byName.path : null
}
export async function scanSent (acc, client) {
  const path = await findSent(client)
  if (!path) return 0
  const all = kvGet('sentWatch', {})
  const st = all[acc.id] || {}
  let n = 0
  const lock = await client.getMailboxLock(path)
  try {
    const uv = String(client.mailbox.uidValidity)
    const top = Math.max(0, Number(client.mailbox.uidNext) - 1)
    let from = st.uv === uv ? st.last + 1 : Math.max(1, top - 1500) // erstes Mal: die letzten ~1500 gesendeten Mails
    if (from > top) { all[acc.id] = { uv, last: top }; kvSet('sentWatch', all); return 0 }
    const to = Math.min(top, from + 499)
    const msgs = await client.fetchAll(`${from}:${to}`, { uid: true, envelope: true }, { uid: true })
    for (const m of msgs) {
      const e = m.envelope || {}
      const addrs = [...(e.to || []), ...(e.cc || []), ...(e.bcc || [])].map(a => a && a.address).filter(Boolean)
      noteSent(addrs, e.date ? new Date(e.date).toISOString() : now())
      n++
    }
    all[acc.id] = { uv, last: to }
    kvSet('sentWatch', all)
  } finally { lock.release() }
  return n
}

// ---------- Beantwortet? ----------
const replyAddr = (r) => String(r.reply_to || r.from_addr || '').toLowerCase()
/** Offene Anfragen dieses Postfachs auf „beantwortet“ prüfen (Gesendet-Ordner + Markierung \Answered im Ordner) */
export async function refreshAnswered (acc, client) {
  const since = new Date(Date.now() - 60 * 864e5).toISOString()
  const open = db.prepare(`SELECT * FROM mails WHERE account_id = ? AND event IN (${INQUIRY_EVENTS.map(() => '?').join(',')})
    AND answered_at IS NULL AND done_at IS NULL AND created_at >= ? ORDER BY id DESC LIMIT 500`).all(acc.id, ...INQUIRY_EVENTS, since)
  if (!open.length) return 0
  let n = 0
  const left = []
  for (const r of open) {
    const c = db.prepare('SELECT last_at FROM correspondents WHERE addr = ?').get(replyAddr(r))
    if (c && c.last_at && r.date && c.last_at > r.date) { db.prepare('UPDATE mails SET answered_at = ? WHERE id = ?').run(now(), r.id); n++ } else left.push(r)
  }
  // \Answered (Outlook/Handy setzen es beim Antworten) – je Ordner eine Abfrage
  const byFolder = new Map()
  for (const r of left) if (r.folder && r.uid) { if (!byFolder.has(r.folder)) byFolder.set(r.folder, []); byFolder.get(r.folder).push(r) }
  for (const [folder, rows] of byFolder) {
    let lock
    try { lock = await client.getMailboxLock(folder) } catch { continue }
    try {
      const hit = new Set((await client.search({ answered: true, uid: rows.map(r => r.uid).join(',') }, { uid: true })) || [])
      for (const r of rows) if (hit.has(r.uid)) { db.prepare('UPDATE mails SET answered_at = ? WHERE id = ?').run(now(), r.id); n++ }
    } catch { /* Ordner weg o. Ä. */ } finally { lock.release() }
  }
  return n
}

/** Ist diese Mail noch offen (braucht noch etwas von dir)? */
export function isOpen (r) {
  if (!r) return false
  if (r.decision === 'klaeren') return !['gone', 'undone', 'deleted'].includes(r.status)
  return INQUIRY_EVENTS.includes(r.event) && !r.answered_at && !r.done_at && r.status !== 'gone'
}

// ---------- Status-Mail erzeugen ----------
const PLURAL = { auftrag: ['Auftrag', 'Aufträge'], anfrage: ['Anfrage', 'Anfragen'], kontaktformular: ['Kontaktformular', 'Kontaktformulare'], reklamation: ['Reklamation', 'Reklamationen'], klaeren: ['Frage', 'Fragen'], paperless: ['Dokument an Paperless', 'Dokumente an Paperless'], rechnung: ['Rechnung', 'Rechnungen'], verdacht: ['Verdacht', 'Verdachtsfälle'] }
/** Ereignis eines Eintrags für die Status-Mail ('' = gehört nicht hinein) */
export function itemEvent (r, events) {
  const on = new Set(events)
  if (r.event && on.has(r.event)) return r.event
  if (r.decision === 'klaeren' && on.has('klaeren')) return 'klaeren'
  if (on.has('paperless') && String(r.paperless || '').startsWith('✓')) return 'paperless'
  if (on.has('rechnung') && r.decision === 'rechnungen') return 'rechnung'
  if (on.has('verdacht') && r.decision === 'verdacht') return 'verdacht'
  return ''
}
/** Adresse von Postwart für Links (nur aus den Einstellungen, nie aus der Anfrage) */
export function normBaseUrl (v) {
  const s = String(v || '').trim().replace(/\/+$/, '')
  if (!s) return ''
  let u
  try { u = new URL(s) } catch { throw new Error('Adresse ungültig – z. B. https://postwart.example.de') }
  if (!/^https?:$/.test(u.protocol) || u.username || u.password || (u.pathname && u.pathname !== '/') || u.search || u.hash) throw new Error('Adresse bitte nur als https://name.de (ohne Pfad)')
  return u.origin
}
export function subjectFor (counts) {
  const order = ['auftrag', 'anfrage', 'kontaktformular', 'reklamation', 'klaeren', 'rechnung', 'paperless', 'verdacht']
  const parts = order.filter(k => counts[k]).map(k => `${counts[k]} ${PLURAL[k][counts[k] === 1 ? 0 : 1]}`)
  return `⭐ Postwart: ${parts.join(', ')}`
}

/** HTML + Text der Status-Mail (alle Inhalte maskiert) */
export function buildStatusContent (acc, items, cfg) {
  const base = cfg.status.baseUrl ? normBaseUrlSafe(cfg.status.baseUrl) : ''
  const link = (r) => {
    if (!base) return ''
    if (r._ev === 'klaeren') return `${base}/fragen#m${r.id}`
    if (r.folder && r.uid) return `${base}/post/${acc.id}?ordner=${encodeURIComponent(r.folder)}&uid=${r.uid}`
    return `${base}/anfragen`
  }
  const who = (r) => (r.from_name ? `${r.from_name} <${r.from_addr}>` : r.from_addr) + (r.reply_to && r.reply_to !== r.from_addr ? ` · Antwort an ${r.reply_to}` : '')
  const where = (r) => r._ev === 'paperless' ? `${targetLabel(r.decision, cfg)} · ${String(r.paperless).replace(/^✓\s*/, '')}` : r.decision === 'inbox' || r.status === 'kept' ? 'Posteingang' : r.status === 'planned' ? `noch im Posteingang – nach dem Lesen nach „${targetLabel(r.decision, cfg)}“` : targetLabel(r.decision, cfg)
  const rows = items.map(r => `<tr>
    <td style="padding:8px 10px;border-bottom:1px solid #e3e3e8;white-space:nowrap;vertical-align:top"><b>${esc(EVENTS[r._ev] || r._ev)}</b></td>
    <td style="padding:8px 10px;border-bottom:1px solid #e3e3e8;vertical-align:top">${esc(who(r))}<br><b>${esc(r.subject || '(ohne Betreff)')}</b>
      <div style="color:#6e6e73;font-size:13px">${esc(String(r.snippet || '').slice(0, 220))}</div>
      ${r._ev === 'klaeren' && r.reason ? `<div style="color:#a35c00;font-size:13px">❓ ${esc(r.reason)}</div>` : ''}</td>
    <td style="padding:8px 10px;border-bottom:1px solid #e3e3e8;vertical-align:top">${esc(where(r))}${link(r) ? `<br><a href="${esc(link(r))}">${r._ev === 'klaeren' ? 'Entscheiden' : 'Öffnen'}</a>` : ''}</td></tr>`).join('')
  const html = `<!doctype html><html><body style="font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:#1d1d1f">
<h2 style="margin:0 0 6px">Das ist gerade passiert</h2>
<p style="color:#6e6e73;margin:0 0 12px">Postwart hat ${items.length} wichtige Mail(s) einsortiert – hier siehst du, wo sie liegen.${base ? ` <a href="${esc(base)}/anfragen">Offene Anfragen</a> · <a href="${esc(base)}/fragen">Fragen</a>` : ''}</p>
<table style="border-collapse:collapse;width:100%;font-size:14px">${rows}</table>
<p style="color:#6e6e73;font-size:12px;margin-top:14px">Diese Mail hat Postwart ${esc(VERSION)} selbst in dein Postfach gelegt (nicht verschickt). ${cfg.status.moveWhen === 'read' ? 'Sobald du sie gelesen hast, wandert sie nach „Alte Status-Mails“.' : 'Sie wandert nach „Alte Status-Mails“, wenn du sie gelesen hast und alle Anfragen darin beantwortet oder erledigt sind.'}</p>
</body></html>`
  const text = ['Das ist gerade passiert:', '', ...items.map(r => `${EVENTS[r._ev] || r._ev}: ${who(r)} – „${r.subject || ''}“ → ${where(r)}${link(r) ? '\n  ' + link(r) : ''}`), '', `Postwart ${VERSION}`].join('\n')
  return { html, text }
}
function normBaseUrlSafe (v) { try { return normBaseUrl(v) } catch { return '' } }

export async function buildStatusMail (acc, items, cfg) {
  const counts = {}
  for (const r of items) counts[r._ev] = (counts[r._ev] || 0) + 1
  const { html, text } = buildStatusContent(acc, items, cfg)
  const msgid = `<postwart-status-${crypto.randomBytes(8).toString('hex')}@postwart.local>`
  const mc = new MailComposer({
    from: { name: 'Postwart', address: acc.user.includes('@') ? acc.user : 'postwart@postwart.local' },
    to: acc.user.includes('@') ? acc.user : undefined,
    subject: subjectFor(counts), html, text, messageId: msgid, date: new Date(),
    headers: { 'X-Postwart-Status': '1', 'Auto-Submitted': 'auto-generated', 'X-Mailer': `Postwart ${VERSION}` }
  })
  return { raw: await mc.compile().build(), msgid, subject: subjectFor(counts) }
}

/** Neue wichtige Ereignisse dieses Postfachs → eine Status-Mail in den Posteingang (nur scharf, nur wenn eingeschaltet) */
export async function createStatusMail (acc, client, cfg) {
  if (!cfg.status.enabled || acc.mode !== 'live') return null
  const sinceAll = kvGet('statusSince', {})
  const minDate = new Date(Date.now() - Math.max(1, Number(cfg.status.maxAgeDays) || 3) * 864e5).toISOString()
  // Beim ersten Mal: nur Mails der letzten Tage (Altersgrenze) melden, nicht den ganzen Altbestand
  if (!sinceAll[acc.id]) { sinceAll[acc.id] = minDate; kvSet('statusSince', sinceAll) }
  const cand = db.prepare(`SELECT * FROM mails WHERE account_id = ? AND reported_at IS NULL AND created_at >= ? AND status IN ('moved', 'kept', 'planned')
    ORDER BY id LIMIT 300`).all(acc.id, sinceAll[acc.id])
  const items = []
  for (const r of cand) {
    const ev = itemEvent(r, cfg.status.events)
    if (!ev) continue
    if (!(r.date && r.date >= minDate) && ev !== 'klaeren') { db.prepare('UPDATE mails SET reported_at = ? WHERE id = ?').run(now(), r.id); continue } // alte Mail aus dem Altbestand
    if (ev === 'klaeren' && !(r.date && r.date >= minDate)) continue // alte unklare Mails stehen unter „Fragen“, nicht in der Mail
    items.push({ ...r, _ev: ev })
  }
  if (!items.length) return null
  const order = ['auftrag', 'reklamation', 'anfrage', 'kontaktformular', 'klaeren', 'rechnung', 'paperless', 'verdacht']
  items.sort((a, b) => order.indexOf(a._ev) - order.indexOf(b._ev))
  const { raw, msgid, subject } = await buildStatusMail(acc, items, cfg)
  const r = await client.append('INBOX', raw, ['\\Flagged'])
  const st = await client.status('INBOX', { uidValidity: true })
  db.prepare('INSERT INTO status_mails (account_id, msgid, uid, uidvalidity, items, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(acc.id, msgid, (r && r.uid) || null, String(st.uidValidity), JSON.stringify(items.map(x => x.id)), now())
  const t = now()
  for (const x of items) db.prepare('UPDATE mails SET reported_at = ? WHERE id = ?').run(t, x.id)
  log('info', `${acc.name || acc.user}: Status-Mail „${subject}“ in den Posteingang gelegt`)
  return { subject, count: items.length }
}

/** Status-Mail im Posteingang erkannt, die (noch) nicht in der Liste steht (z. B. UID unbekannt) */
export function noteStatusMail (acc, msgid, uid, uv) {
  const r = db.prepare('SELECT * FROM status_mails WHERE account_id = ? AND msgid = ?').get(acc.id, msgid)
  if (r) { if (r.uid !== uid || r.uidvalidity !== uv) db.prepare('UPDATE status_mails SET uid = ?, uidvalidity = ? WHERE id = ?').run(uid, uv, r.id); return }
  db.prepare('INSERT INTO status_mails (account_id, msgid, uid, uidvalidity, items, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(acc.id, msgid, uid, uv, '[]', now())
}
export const statusUids = (accId, uv) => new Set(db.prepare('SELECT uid FROM status_mails WHERE account_id = ? AND uidvalidity = ? AND moved_at IS NULL AND uid IS NOT NULL').all(accId, uv).map(r => r.uid))

/** Gelesene (und erledigte) Status-Mails nach „Alte Status-Mails“ verschieben */
export async function cleanupStatusMails (acc, client, cfg, dest) {
  if (acc.mode !== 'live' || !dest) return 0
  const list = db.prepare('SELECT * FROM status_mails WHERE account_id = ? AND moved_at IS NULL ORDER BY id').all(acc.id)
  if (!list.length) return 0
  let moved = 0
  const lock = await client.getMailboxLock('INBOX')
  try {
    const uv = String(client.mailbox.uidValidity)
    for (const s of list) {
      let uid = s.uidvalidity === uv ? s.uid : null
      if (uid && !((await client.search({ uid: String(uid) }, { uid: true })) || []).length) uid = null
      if (!uid) uid = ((await client.search({ header: { 'message-id': s.msgid } }, { uid: true })) || [])[0]
      if (!uid) { db.prepare('UPDATE status_mails SET moved_at = ? WHERE id = ?').run(now(), s.id); continue } // gelöscht oder von Hand verschoben
      const m = await client.fetchOne(String(uid), { uid: true, flags: true }, { uid: true })
      const seen = !!(m && m.flags && m.flags.has('\\Seen'))
      if (!seen) continue
      if (cfg.status.moveWhen !== 'read') {
        const ids = JSON.parse(s.items || '[]')
        const open = ids.some(id => isOpen(db.prepare('SELECT * FROM mails WHERE id = ?').get(id)))
        if (open) continue
      }
      await client.messageFlagsRemove(String(uid), ['\\Flagged'], { uid: true }).catch(() => {})
      await client.messageMove(String(uid), dest, { uid: true })
      db.prepare('UPDATE status_mails SET moved_at = ? WHERE id = ?').run(now(), s.id)
      moved++
    }
  } finally { lock.release() }
  return moved
}

// ---------- Für die Oberfläche ----------
export function openInquiries (limit = 300) {
  const since = new Date(Date.now() - 60 * 864e5).toISOString()
  return db.prepare(`SELECT * FROM mails WHERE event IN (${INQUIRY_EVENTS.map(() => '?').join(',')}) AND created_at >= ? AND status NOT IN ('undone')
    ORDER BY COALESCE(date, created_at) DESC LIMIT ?`).all(...INQUIRY_EVENTS, since, limit)
}
export const openQuestions = (limit = 300) => db.prepare("SELECT * FROM mails WHERE decision = 'klaeren' AND status IN ('moved', 'kept', 'planned') ORDER BY COALESCE(date, created_at) DESC LIMIT ?").all(limit)
export function navCounts () {
  try {
    const q = openQuestions(999).length
    const a = openInquiries(999).filter(isOpen).length
    return { anfragen: a, fragen: q }
  } catch { return { anfragen: 0, fragen: 0 } }
}
