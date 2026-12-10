// Anfragen erkennen (Kontaktformular, echte Gesprächspartner, Werbe-Merkmale) und Immobilien-Mails einem Objekt zuordnen.
// Alles hier sind feste Merkmale – sie greifen vor der KI und sind dadurch zuverlässiger.
import { db, now, kvGet, kvSet } from './db.js'
import { FREEMAIL } from './learn.js'

export const lines = (v) => String(v || '').split(/\r?\n|;/).map(x => x.trim()).filter(Boolean).slice(0, 200)
const escRe = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/** Treffer aus einer Stichwortliste (bis 3 Buchstaben nur als ganzes Wort) */
export function wordHits (text, words, max = 5) {
  const t = String(text || '')
  const out = []
  for (const w of words) {
    if (w.length < 2) continue
    const re = w.length <= 3 ? new RegExp(`(^|[^\\p{L}\\p{N}])${escRe(w)}($|[^\\p{L}\\p{N}])`, 'iu') : new RegExp(escRe(w), 'i')
    if (re.test(t)) { out.push(w); if (out.length >= max) break }
  }
  return out
}
/** Absender passt zu einer Liste aus Adressen und Domains (Domains auch mit Unter-Domains) */
export function senderMatches (addr, list) {
  const f = String(addr || '').toLowerCase().trim()
  if (!f.includes('@')) return ''
  const dom = f.split('@')[1]
  for (const raw of list) {
    const x = raw.toLowerCase().replace(/^@/, '')
    if (x.includes('@') ? f === x : (dom === x || dom.endsWith('.' + x))) return raw
  }
  return ''
}

// ---- Gesendet-Ordner: an wen hast du schon selbst geschrieben? ----
export function noteSent (addrs, date) {
  const at = date || now()
  const st = db.prepare(`INSERT INTO correspondents (addr, n, last_at) VALUES (?, 1, ?)
    ON CONFLICT(addr) DO UPDATE SET n = n + 1, last_at = CASE WHEN excluded.last_at > COALESCE(last_at, '') THEN excluded.last_at ELSE last_at END`)
  for (const a of addrs) { const x = String(a || '').toLowerCase().trim(); if (x.includes('@') && x.length < 200) st.run(x, at) }
}
export const correspondent = (addr) => addr ? db.prepare('SELECT * FROM correspondents WHERE addr = ?').get(String(addr).toLowerCase()) : null

// ---- Kontaktformular ----
/** Ist das eine Mail aus einem eigenen Kontaktformular? → Grund oder '' */
export function formMail (mail, cfg, own = []) {
  const from = String(mail.from_addr || '').toLowerCase()
  const rt = String(mail.reply_to || '').toLowerCase()
  const foreignReply = rt && rt.includes('@') && rt !== from && !own.includes(rt)
  if (from && own.includes(from) && foreignReply) return 'von deiner eigenen Adresse, Antwort geht an den Kunden'
  const hit = senderMatches(from, lines(cfg.inquiry.formSenders))
  if (hit) return `Formular-Absender „${hit}“`
  const w = wordHits(mail.subject, lines(cfg.inquiry.formWords), 1)
  if (w.length && foreignReply) return `Betreff „${w[0]}“ mit Antwort-Adresse des Kunden`
  return ''
}
/** Typische Werbe-Wörter (Kaltakquise) in Betreff/Text */
export const adHits = (mail, cfg) => wordHits(`${mail.subject}\n${mail.snippet}`, lines(cfg.inquiry.adWords), 4)

// ---- Immobilien: welches Objekt, welcher Unterordner? ----
const normAddr = (s) => String(s || '').toLowerCase().replace(/stra(ß|ss)e/g, 'str').replace(/[.,]/g, ' ').replace(/\s+/g, ' ').trim()
const reKey = (addr) => { const a = String(addr || '').toLowerCase(); const d = a.split('@')[1] || ''; return { m: 'm:' + a, d: d && !FREEMAIL.has(d) ? 'd:' + d : null } }

/** Merkmale des Objekts in der Mail? → Punkte + Gründe */
export function objectScore (o, mail, text) {
  let score = 0
  const why = []
  const t = normAddr(text)
  for (const a of lines(o.addresses)) { const n = normAddr(a); if (n.length >= 4 && t.includes(n)) { score += 3; why.push(`Anschrift „${a}“`) } }
  const s = senderMatches(mail.from_addr, lines(o.senders)) || (mail.reply_to ? senderMatches(mail.reply_to, lines(o.senders)) : '')
  if (s) { score += 3; why.push(`Absender „${s}“`) }
  for (const w of wordHits(text, lines(o.words), 3)) { score += 2; why.push(`Merkmal „${w}“`) }
  return { score, why }
}

/** Objekt bestimmen: Merkmale › gelernter Absender › einziges Objekt. → { obj, why } oder { obj: null, why } */
export function resolveObject (mail, cfg) {
  const objs = cfg.realEstate.objects
  if (!objs.length) return { obj: null, why: 'keine Objekte eingetragen' }
  const text = [mail.subject, mail.snippet, (mail.attNames || []).join(' '), mail.attText || ''].join('\n')
  const scored = objs.map(o => ({ o, ...objectScore(o, mail, text) })).filter(x => x.score > 0).sort((a, b) => b.score - a.score)
  if (scored.length && (scored.length === 1 || scored[0].score > scored[1].score)) return { obj: scored[0].o, why: scored[0].why.join(', '), sure: true }
  if (scored.length > 1) return { obj: null, why: `Merkmale von mehreren Objekten (${scored.map(x => x.o.name).join(', ')})` }
  const learned = learnedObject(mail.from_addr, objs)
  if (learned) return { obj: learned.o, why: learned.why, sure: true }
  if (objs.length === 1) return { obj: objs[0], why: 'einziges Objekt', sure: true }
  return { obj: null, why: 'kein Merkmal eines Objekts gefunden' }
}
function learnedObject (addr, objs) {
  const all = kvGet('reSender', {})
  const k = reKey(addr)
  for (const key of [k.m, k.d].filter(Boolean)) {
    const v = all[key]
    if (v && v !== 'mixed') { const o = objs.find(x => x.id === v); if (o) return { o, why: key.startsWith('m:') ? 'Absender bisher immer bei diesem Objekt' : 'Domain bisher immer bei diesem Objekt' } }
  }
  return null
}
/** Lernen: Absender/Domain → Objekt (schreibt ein Absender für mehrere Objekte, gilt er als gemischt) */
export function noteObjectSender (addr, objId) {
  if (!addr || !String(addr).includes('@') || !objId) return
  const all = kvGet('reSender', {})
  const k = reKey(addr)
  for (const key of [k.m, k.d].filter(Boolean)) all[key] = all[key] && all[key] !== objId ? 'mixed' : objId
  const keys = Object.keys(all)
  if (keys.length > 3000) for (const x of keys.slice(0, keys.length - 3000)) delete all[x]
  kvSet('reSender', all)
}

/** Unterordner nach Stichwörtern (Betreff zählt doppelt) → sub oder null */
export function subByWords (mail, cfg) {
  let best = null
  for (const s of cfg.realEstate.subs) {
    const w = lines(s.words)
    const score = wordHits(mail.subject, w, 3).length * 2 + wordHits(`${mail.snippet}\n${(mail.attNames || []).join(' ')}\n${mail.attText || ''}`, w, 3).length
    if (score > 0 && (!best || score > best.score)) best = { s, score }
  }
  return best ? best.s : null
}
