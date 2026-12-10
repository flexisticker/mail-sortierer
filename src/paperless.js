// Übergabe an Paperless: PDFs aus Immobilien-Mails (nur Unterordner mit Haken „an Paperless“) werden geprüft,
// neu geschrieben und in den eingestellten Ordner gelegt, den Paperless überwacht (Consume-Ordner).
// Nie übergeben werden: Gewerbliches (gewerbliches Postfach, eigene Firma im Dokument, geschäftlicher Absender, Objekt „gehört zur Firma“),
// auffällige Mails (Sicherheitsprüfung) und PDFs mit aktiven Inhalten (JavaScript, Startbefehle, eingebettete Dateien …).
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { execFile } from 'node:child_process'
import { simpleParser } from 'mailparser'
import { PDFDocument, PDFName } from 'pdf-lib'
import { db, now, log } from './db.js'
import { getConfig, categoryById, PLATFORM } from './config.js'
import { accountKind } from './accounts.js'
import { pdfRisk, scanAttachment } from './security.js'
import { detectCompany, pdfText } from './invoice.js'
import { lines, senderMatches } from './inquiry.js'
import { getSecret } from './secrets.js'

/** Soll eine Mail mit dieser Einordnung an Paperless? → { cat, cfg } oder null */
export function paperlessTarget (decision, acc, cfg = getConfig()) {
  if (!cfg.paperless.enabled || !cfg.paperless.dir) return null
  const cat = categoryById(decision, cfg)
  if (!cat || !cat.virtual || !cat.paperless || cat.business) return null
  if (acc && accountKind(acc) === 'business') return null
  return { cat, cfg }
}

// ---------- PDF neu schreiben: nur die Seiteninhalte, ohne Anmerkungen/Aktionen/Formulare/eingebettete Dateien ----------
export async function rewritePdf (buf) {
  const src = await PDFDocument.load(buf, { ignoreEncryption: false, updateMetadata: false, throwOnInvalidObject: false })
  // Vor dem Kopieren entfernen – sonst kämen Anmerkungen (Links, Skript-Aktionen) mit
  for (const page of src.getPages()) for (const k of ['Annots', 'AA']) page.node.delete(PDFName.of(k))
  const out = await PDFDocument.create({ updateMetadata: false })
  const pages = await out.copyPages(src, src.getPageIndices())
  for (const p of pages) out.addPage(p)
  out.setProducer('Postwart'); out.setCreator('Postwart')
  const title = src.getTitle(); if (title) out.setTitle(String(title).slice(0, 200))
  const bytes = Buffer.from(await out.save({ useObjectStreams: false }))
  const left = pdfRisk(bytes).filter(x => x !== 'keine gültige PDF-Datei')
  if (left.length) throw new Error('nach dem Neuschreiben noch auffällig: ' + left.join(', '))
  return bytes
}

// ---------- Dateinamen: von Postwart erzeugt, nie aus der Mail übernommen ----------
const slug = (s, max = 40) => String(s || '').normalize('NFKC').replace(/[^\p{L}\p{N} _-]+/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, max).trim().replace(/ /g, '_') || 'x'
export function targetFile (dir, cfg, cat, mail, idx) {
  const o = cfg.realEstate.objects.find(x => x.id === cat.obj) || { name: 'Objekt' }
  const s = cfg.realEstate.subs.find(x => x.id === cat.sub) || { name: 'Dokument' }
  const sub = cfg.paperless.subdirs ? path.join(slug(o.name), slug(s.name)) : ''
  const day = String(mail.date || now()).slice(0, 10).replace(/[^0-9-]/g, '') || 'datum'
  const from = slug(String(mail.from_name || mail.from_addr || '').replace(/@.*/, ''), 30)
  const base = `${day}_${slug(o.name, 30)}_${slug(s.name, 30)}_${from}${idx ? '_' + (idx + 1) : ''}`
  const root = path.resolve(dir)
  const full = path.resolve(root, sub, base + '.pdf')
  if (!full.startsWith(root + path.sep)) throw new Error('Pfad außerhalb des Paperless-Ordners')
  return full
}
function freeName (file) {
  let f = file
  for (let i = 2; fs.existsSync(f); i++) f = file.replace(/\.pdf$/, `_${i}.pdf`)
  return f
}

// Windows-Dienst: Netzwerkfreigabe (\\Server\Freigabe) mit Benutzer/Passwort verbinden
let shareConnected = ''
async function ensureShare (dir, cfg) {
  if (PLATFORM !== 'windows' || !/^\\\\[^\\]+\\[^\\]+/.test(dir) || !cfg.paperless.user) return
  const share = dir.match(/^\\\\[^\\]+\\[^\\]+/)[0]
  if (shareConnected === share && fs.existsSync(dir)) return
  const pw = getSecret('paperlessPassword')
  await new Promise((resolve) => execFile('net', ['use', share, pw, `/user:${cfg.paperless.user}`, '/persistent:no'], { windowsHide: true, timeout: 20000 }, () => resolve()))
  shareConnected = share
}
/** „Speichern & Ordner prüfen“: erreichbar und beschreibbar? */
export async function checkPaperlessDir (cfg = getConfig()) {
  const dir = cfg.paperless.dir
  if (!dir) throw new Error('Kein Ordner eingetragen.')
  await ensureShare(dir, cfg)
  if (!fs.existsSync(dir)) throw new Error(`${dir} nicht gefunden oder kein Zugriff${PLATFORM === 'windows' ? '' : ' – ist der Ordner beim Container als /paperless eingebunden?'}`)
  const probe = path.join(dir, '.postwart-test.part')
  fs.writeFileSync(probe, 'ok'); fs.unlinkSync(probe)
  return true
}

/** Geschäftlich? (dann nie an Paperless) → Grund oder '' */
function businessReason (cfg, from, text) {
  const s = senderMatches(from, lines(cfg.invoices.businessSenders))
  if (s) return `Absender „${s}“ ist als geschäftlich eingetragen`
  const c = detectCompany(text, cfg)
  if (c) return `gewerblich (${c} im Dokument)`
  return ''
}

/** Mail-Quelltext → geprüfte PDFs in den Paperless-Ordner. → { sent, note } */
export async function toPaperless (rec, source, { cat, cfg }) {
  if (Number(rec.risk || 0) >= Number(cfg.security.warnThreshold || 30)) return { sent: 0, note: '– nicht übergeben: Mail ist auffällig (Sicherheitsprüfung)' }
  const parsed = await simpleParser(source, { skipImageLinks: true, skipTextToHtml: true })
  const body = `${parsed.subject || ''}\n${parsed.text || ''}`
  let why = businessReason(cfg, rec.from_addr, body)
  if (why) return { sent: 0, note: '– nicht übergeben: ' + why }
  const pdfs = (parsed.attachments || []).filter(a => (/pdf/i.test(a.contentType || '') || /\.pdf$/i.test(a.filename || '')) && a.content && a.content.subarray(0, 5).toString('latin1') === '%PDF-')
  if (!pdfs.length) return { sent: 0, note: '– kein PDF in der Mail' }
  const dir = cfg.paperless.dir
  await ensureShare(dir, cfg)
  if (!fs.existsSync(dir)) throw new Error(`Paperless-Ordner ${dir} nicht erreichbar`)
  let sent = 0
  const skipped = []
  for (let i = 0; i < pdfs.length; i++) {
    const a = pdfs[i]
    const name = a.filename || 'dokument.pdf'
    const sa = scanAttachment({ filename: name, contentType: a.contentType, content: a.content })
    if (sa.danger) { skipped.push(`${name}: ${sa.danger}`); continue }
    const risk = pdfRisk(a.content).filter(x => x !== 'keine gültige PDF-Datei')
    if (risk.length) { skipped.push(`${name}: ${risk.join(', ')}`); continue }
    const txt = await pdfText(a.content).catch(() => '')
    why = businessReason(cfg, rec.from_addr, txt)
    if (why) { skipped.push(`${name}: ${why}`); continue }
    const hash = crypto.createHash('sha256').update(a.content).digest('hex')
    // erst eintragen (verhindert doppelte Übergabe auch bei gleichzeitigen Durchläufen), bei Fehler wieder austragen
    const ins = db.prepare('INSERT OR IGNORE INTO paperless_docs (hash, mail_id, created_at) VALUES (?, ?, ?)').run(hash, rec.id, now())
    if (!Number(ins.changes)) { skipped.push(`${name}: schon übergeben`); continue }
    try {
      const bytes = cfg.paperless.rewrite ? await rewritePdf(a.content) : a.content
      const file = freeName(targetFile(dir, cfg, cat, rec, pdfs.length > 1 ? i : 0))
      fs.mkdirSync(path.dirname(file), { recursive: true })
      const part = file + '.part' // Paperless greift nur .pdf – erst nach dem Umbenennen sichtbar
      fs.writeFileSync(part, bytes)
      fs.renameSync(part, file)
      db.prepare('UPDATE paperless_docs SET file = ? WHERE hash = ?').run(path.relative(path.resolve(dir), file), hash)
      sent++
    } catch (e) {
      db.prepare('DELETE FROM paperless_docs WHERE hash = ?').run(hash)
      skipped.push(`${name}: ${/encrypt/i.test(e.message) ? 'verschlüsselt' : e.message}`.slice(0, 160))
    }
  }
  if (sent) log('info', `Paperless: ${sent} PDF(s) aus „${String(rec.subject || '').slice(0, 60)}“ → ${cat.name}`)
  if (skipped.length) log('warn', `Paperless: nicht übergeben – ${skipped.join('; ')}`.slice(0, 1500))
  const note = sent ? `✓ ${sent} an Paperless${skipped.length ? ` (${skipped.length} nicht: ${skipped[0]})` : ''}` : `– nicht übergeben: ${skipped.join('; ') || 'kein PDF'}`
  return { sent, note: note.slice(0, 300) }
}
