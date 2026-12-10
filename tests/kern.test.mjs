// Kerntests (node:test) für Ordner-Pfade, Immobilien, Anfragen-Erkennung, Status-Mail und Paperless-Prüfung.
// Läuft mit leerem Datenordner: npm test
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'postwart-test-'))
process.env.DATA_DIR = path.join(tmp, 'data')
const PL = path.join(tmp, 'paperless')
fs.mkdirSync(PL)

const { PDFDocument, PDFName, PDFString, StandardFonts } = await import('pdf-lib')
const config = await import('../src/config.js')
const { categoryPath, pathString } = await import('../src/imap.js')
const { senderMatches, formMail } = await import('../src/inquiry.js')
const { normBaseUrl, itemEvent, isOpen, buildStatusContent } = await import('../src/status.js')
const { rewritePdf, targetFile, paperlessTarget } = await import('../src/paperless.js')
const { pdfRisk } = await import('../src/security.js')
const { getConfig, saveConfig } = config
const { kvGet } = await import('../src/db.js')

async function pdf (text, js) {
  const d = await PDFDocument.create(); const f = await d.embedFont(StandardFonts.Helvetica)
  const p = d.addPage(); p.drawText(text, { x: 50, y: 700, size: 12, font: f })
  if (js) {
    const a = d.context.obj({ S: 'JavaScript', JS: PDFString.of('app.alert(1)') })
    d.catalog.set(PDFName.of('OpenAction'), a)
    p.node.set(PDFName.of('AA'), d.context.obj({ O: a }))
  }
  return Buffer.from(await d.save({ useObjectStreams: false }))
}

test('Ordner-Pfade: Hauptordner, Posteingang, oberste Ebene', () => {
  const cfg = { root: 'Sortiert', folderBase: 'root' }
  const cat = { name: 'Kunden' }
  const ns = { namespace: { prefix: 'INBOX.', delimiter: '.' } }
  const plain = { namespace: { prefix: '', delimiter: '/' } }
  assert.equal(pathString(ns, categoryPath(cfg, cat)), 'INBOX.Sortiert.Kunden')
  assert.equal(pathString(ns, categoryPath(cfg, cat, 'inbox')), 'INBOX.Kunden') // nicht INBOX.INBOX.Kunden
  assert.equal(pathString(plain, categoryPath(cfg, cat, 'inbox')), 'INBOX/Kunden')
  assert.equal(pathString(plain, categoryPath(cfg, cat, 'top')), 'Kunden')
  assert.equal(pathString(ns, ['INBOX']), 'INBOX')
  assert.equal(pathString(plain, categoryPath(cfg, { path: ['Immobilien', 'HAUS Privat', 'Verträge'] }, 'inbox')), 'INBOX/Immobilien/HAUS Privat/Verträge')
})

test('Immobilien: Objekte ergeben Unterordner-Kategorien, werden nicht gespeichert', () => {
  saveConfig({ realEstate: { objects: [{ id: 'irene', name: 'Wohnung Irene' }, { id: 'haus', name: 'HAUS Privat', business: false }, { id: '../x', name: 'Böse' }] } })
  const cfg = getConfig()
  assert.equal(cfg.realEstate.objects.length, 2, 'ungültige ID fällt weg')
  const v = cfg.categories.filter(c => c.virtual)
  assert.equal(v.length, 2 * cfg.realEstate.subs.length)
  const c = config.categoryById('im_irene_versicherungen', cfg)
  assert.deepEqual(c.path, ['Immobilien', 'Wohnung Irene', 'Versicherungen'])
  assert.equal(c.paperless, true)
  assert.equal(config.categoryById('im_irene_rechnungen', cfg).paperless, false)
  assert.ok(!config.kiCategories(cfg).some(x => x.virtual || x.special || x.system), 'KI wählt nie virtuelle/Sonder-Ordner')
  assert.ok(!config.targetCategories(cfg).some(x => x.id === 'immobilien'), 'Oberordner kein Ziel, wenn es Objekte gibt')
  saveConfig({ paused: false })
  const raw = kvGet('config', {})
  assert.ok(!(raw.categories || []).some(x => x.virtual || String(x.id).startsWith('im_')), 'abgeleitete Ordner landen nicht in den gespeicherten Einstellungen')
})

test('Anfragen: Formular-Absender und Kunden-Antwortadresse', () => {
  const cfg = getConfig()
  cfg.inquiry.formSenders = '3dbymicha.de'
  assert.equal(senderMatches('wordpress@shop.3dbymicha.de', ['3dbymicha.de']), '3dbymicha.de')
  assert.equal(senderMatches('x@3dbymicha.de.evil.com', ['3dbymicha.de']), '')
  assert.ok(formMail({ from_addr: 'wordpress@3dbymicha.de', subject: 'egal' }, cfg))
  assert.ok(formMail({ from_addr: 'info@formular-dienst.de', reply_to: 'kunde@example.org', subject: 'Neue Nachricht über Kontaktformular' }, cfg))
  assert.equal(formMail({ from_addr: 'seo@agentur.biz', subject: 'Kontaktformular optimieren' }, cfg), '', 'ohne fremde Antwortadresse kein Formular')
})

test('Status-Mail: Adresse nur als Ursprung, Inhalte maskiert, offene Anfragen', () => {
  assert.equal(normBaseUrl('https://postwart.example.de/'), 'https://postwart.example.de')
  assert.throws(() => normBaseUrl('javascript:alert(1)'))
  assert.throws(() => normBaseUrl('https://a.de/pfad'))
  assert.throws(() => normBaseUrl('https://user:pw@a.de'))
  const cfg = getConfig()
  cfg.status.baseUrl = 'https://p.example.de'
  const r = { id: 5, account_id: 1, event: 'anfrage', decision: 'anfragen', status: 'moved', from_addr: 'a@b.de', from_name: '<script>x</script>', subject: '"><img src=x onerror=alert(1)>', snippet: '<b>fett</b>', folder: 'INBOX.Anfragen', uid: 7 }
  assert.equal(itemEvent(r, cfg.status.events), 'anfrage')
  assert.equal(itemEvent({ ...r, event: null }, cfg.status.events), '')
  const { html } = buildStatusContent({ id: 1 }, [{ ...r, _ev: 'anfrage' }], cfg)
  assert.ok(!html.includes('<script>') && !html.includes('<img') && !html.includes('<b>fett'))
  assert.ok(html.includes('https://p.example.de/post/1?ordner=INBOX.Anfragen&amp;uid=7'))
  assert.equal(isOpen(r), true)
  assert.equal(isOpen({ ...r, answered_at: '2026-12-01' }), false)
  assert.equal(isOpen({ ...r, done_at: '2026-12-01' }), false)
})

test('Paperless: PDF neu schreiben entfernt Skripte', async () => {
  const bad = await pdf('Versicherungsschein', true)
  assert.ok(pdfRisk(bad).length > 0)
  const clean = await rewritePdf(bad)
  assert.deepEqual(pdfRisk(clean), [])
  assert.equal((await PDFDocument.load(clean)).getPageCount(), 1)
})

test('Paperless: Dateiname bleibt im Ordner, nur passende Ziele', () => {
  saveConfig({ paperless: { enabled: true, dir: PL, subdirs: true } })
  const cfg = getConfig()
  const cat = config.categoryById('im_irene_versicherungen', cfg)
  const f = targetFile(PL, cfg, cat, { date: '2026-12-10T10:00:00Z', from_name: '../../etc/passwd', from_addr: 'x@y.de' }, 0)
  assert.ok(f.startsWith(path.resolve(PL) + path.sep))
  assert.ok(!path.basename(f).includes('/') && f.endsWith('.pdf'))
  assert.ok(paperlessTarget('im_irene_versicherungen', { kind: 'private' }, cfg))
  assert.equal(paperlessTarget('im_irene_versicherungen', { kind: 'business' }, cfg), null, 'gewerbliches Postfach nie')
  assert.equal(paperlessTarget('im_irene_rechnungen', { kind: 'private' }, cfg), null, 'Unterordner ohne Haken nie')
  assert.equal(paperlessTarget('rechnungen', { kind: 'private' }, cfg), null, 'normale Ordner nie')
  saveConfig({ realEstate: { objects: [{ id: 'irene', name: 'Wohnung Irene', business: true }] } })
  assert.equal(paperlessTarget('im_irene_versicherungen', { kind: 'private' }), null, 'Objekt der Firma nie')
  saveConfig({ paperless: { enabled: false } })
  assert.equal(paperlessTarget('im_irene_versicherungen', { kind: 'private' }), null, 'ausgeschaltet nie')
})

test('Rechnungsdatum im Text finden (wenn die KI keins liefert)', async () => {
  const { findInvoiceDate } = await import('../src/invoice.js')
  const now = new Date('2026-12-10')
  assert.equal(findInvoiceDate('Lieferdatum 01.02.2022\nRechnungsdatum: 28.02.2022\nFällig 14.03.2022', now), '2022-02-28')
  assert.equal(findInvoiceDate('Rechnung vom 3. März 2022', now), '2022-03-03')
  assert.equal(findInvoiceDate('Invoice date 2023-07-15', now), '2023-07-15')
  assert.equal(findInvoiceDate('Datum 15.06.22', now), '2022-06-15')
  assert.equal(findInvoiceDate('Nr. 3324522/01/220229 – 31.02.2022 ungültig', now), '', 'ungültiges Datum')
  assert.equal(findInvoiceDate('gültig bis 01.01.2031', now), '', 'Zukunft zählt nicht')
  assert.equal(findInvoiceDate('', now), '')
})

test('Rechnung ohne Datum wird nachträglich datiert und altes Jahr abgeschlossen', async () => {
  const inv = await import('../src/invoice.js')
  const { db, dataDir } = await import('../src/db.js')
  saveConfig({ invoices: { fromYear: 2026 } })
  const dir = path.join(dataDir(), 'belege', '2026-11'); fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(dir, 'alt.pdf'), await pdf('Rechtsanwalt Rechnungsdatum: 28.02.2022 Betrag 236,81'))
  const t = new Date().toISOString()
  const id = Number(db.prepare("INSERT INTO invoices (source, from_addr, subject, supplier, amount, status, suggestion, file, created_at, updated_at) VALUES ('mail', 'r@x.de', 'Rechnung', 'Kanzlei', 236.81, 'open', 'business', ?, ?, ?)").run('belege/2026-11/alt.pdf', t, t).lastInsertRowid)
  assert.equal(await inv.fillMissingDates(), 1)
  const r = db.prepare('SELECT inv_date, status, amount FROM invoices WHERE id = ?').get(id)
  assert.equal(r.inv_date, '2022-02-28')
  assert.equal(r.status, 'archived')
  assert.equal(r.amount, 236.81)
  assert.equal(await inv.fillMissingDates(), 0, 'nur einmal versuchen')
})

test('Verbindungsfehler verständlich (z. B. T-Online)', async () => {
  const { connectHint } = await import('../src/imap.js')
  const t = { user: 'michael@t-online.de', host: 'imap.t-online.de', port: 993, secure: 1 }
  const m = connectHint(new Error('Failed to establish connection in required time'), t)
  assert.match(m, /secureimap\.t-online\.de/)
  assert.match(m, /Keine Verbindung zu imap\.t-online\.de:993/)
  assert.match(connectHint(new Error('x'), { ...t, secure: 0, host: 'secureimap.t-online.de' }), /x/)
  assert.match(connectHint(Object.assign(new Error('timeout'), {}), { ...t, secure: 0 }), /Port 993 braucht SSL\/TLS an/)
  assert.match(connectHint(Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' }), t), /gibt es nicht/)
  assert.match(connectHint(Object.assign(new Error('auth'), { authenticationFailed: true }), t), /E-Mail-Passwort/)
})
