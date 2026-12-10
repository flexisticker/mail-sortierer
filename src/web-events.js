// Oberfläche für: „Postwart fragt“ (/fragen), offene Anfragen (/anfragen) und die Einstellungen zu Hauptordner,
// Immobilien, Anfragen-Erkennung, Status-Mails und Paperless.
import crypto from 'node:crypto'
import path from 'node:path'
import { db, now, log, DATA_DIR } from './db.js'
import { back, int, errText, flash } from './webutil.js'
import { page, esc, csrf, fmtDate, options } from './html.js'
import { PLATFORM, getConfig, saveConfig, cleanFolderName, targetCategories, targetLabel, categoryById, normRealEstate, FOLDER_BASES, EVENTS, INQUIRY_EVENTS, baseParts } from './config.js'
import { listAccounts, accountLabel } from './accounts.js'
import { correct } from './worker.js'
import { requestFolderMove, pendingMove } from './folders.js'
import { openInquiries, openQuestions, isOpen, normBaseUrl } from './status.js'
import { lines } from './inquiry.js'
import { checkPaperlessDir } from './paperless.js'
import { setSecret, hasSecret } from './secrets.js'

const chk = (v) => v ? ' checked' : ''
const listText = (v, max = 120) => lines(v).map(x => x.slice(0, max)).join('\n')
const mailLink = (r) => r.folder && r.uid ? `/post/${r.account_id}?${new URLSearchParams({ ordner: r.folder, uid: r.uid })}` : ''
const who = (r) => `${esc(r.from_name || r.from_addr)} <span class="muted">&lt;${esc(r.from_addr)}&gt;</span>${r.reply_to && r.reply_to !== r.from_addr ? ` <span class="muted small">· Antwort an ${esc(r.reply_to)}</span>` : ''}`

/** Zahlen für die Navigation (offene Anfragen, Fragen) */
export function eventCounts () {
  try {
    return { fragen: openQuestions(999).length, anfragen: openInquiries(999).filter(isOpen).length }
  } catch { return { fragen: 0, anfragen: 0 } }
}

export function registerEvents (app) {
  // --- Postwart fragt: unsichere Mails entscheiden ---
  app.get('/fragen', (req, res) => {
    const cfg = getConfig()
    const s = req.session
    const rows = openQuestions(200)
    const accs = Object.fromEntries(listAccounts().map(a => [a.id, accountLabel(a)]))
    const targets = [['inbox', 'Posteingang (bleibt liegen)'], ...targetCategories(cfg).filter(c => !c.special && !c.system).map(c => [c.id, c.name])]
    const bySender = {}
    for (const r of rows) bySender[r.from_addr] = (bySender[r.from_addr] || 0) + 1
    const body = `<h1>Postwart fragt</h1>
      <p class="muted">Bei diesen Mails war sich Postwart nicht sicher. Sie liegen in „${esc(targetLabel('klaeren', cfg))}“. Wähle den richtigen Ordner – Postwart verschiebt die Mail und merkt sich die Entscheidung für den Absender.</p>
      ${rows.length ? rows.map(r => {
        const sug = r.suggestion && (r.suggestion === 'inbox' || categoryById(r.suggestion, cfg)) ? r.suggestion : ''
        const sugLabel = sug ? targetLabel(sug, cfg) : ''
        return `<section class="card ask" id="m${r.id}">
        <div class="from">${who(r)}</div>
        <div class="subj"><b>${esc(r.subject || '(ohne Betreff)')}</b> <span class="muted small">${fmtDate(r.date || r.created_at)}${Object.keys(accs).length > 1 ? ' · ' + esc(accs[r.account_id] || '') : ''}</span></div>
        ${r.snippet ? `<div class="snip">${esc(String(r.snippet).slice(0, 500))}</div>` : ''}
        ${r.reason ? `<p class="muted small">❓ ${esc(r.reason)}</p>` : ''}
        <form method="post" action="/fragen/${r.id}" class="row wrap">${csrf(s)}
          ${sug ? `<button class="btn primary" name="target" value="${esc(sug)}">✓ ${esc(sugLabel)}</button>` : ''}
          <select name="anders" aria-label="Anderer Ordner">${options([['', 'anderer Ordner …'], ...targets], '')}</select><button class="btn" name="target" value="_anders">Übernehmen</button>
          ${bySender[r.from_addr] > 1 ? `<label class="check"><input type="checkbox" name="alle" value="1" checked> alle ${bySender[r.from_addr]} Fragen dieses Absenders gleich mit</label>` : ''}
          ${mailLink(r) ? `<a class="btn ghost" href="${esc(mailLink(r))}">Mail öffnen</a>` : ''}
        </form></section>`
      }).join('') : `<section class="card"><p>Keine offenen Fragen – alles ist einsortiert. 👍</p>${cfg.categories.find(c => c.id === 'klaeren' && c.off) ? '<p class="muted small">Der Ordner „Zu klären“ ist ausgeschaltet: unsichere Mails bleiben dann im Posteingang (Einstellungen → Ordner).</p>' : ''}</section>`}`
    res.send(page({ title: 'Postwart fragt', body, session: s, path: '/fragen', ...flash(req) }))
  })

  app.post('/fragen/:id', async (req, res) => {
    const id = int(req.params.id, 1, 1e12, 0)
    const cfg = getConfig()
    const target = req.body.target === '_anders' ? String(req.body.anders || '') : String(req.body.target || '')
    if (!target) return back(res, '/fragen#m' + id, { err: 'Bitte einen Ordner wählen.' })
    if (target !== 'inbox' && !targetCategories(cfg).some(c => c.id === target && !c.special && !c.system)) return back(res, '/fragen', { err: 'Diesen Ordner gibt es nicht (mehr).' })
    const rec = db.prepare("SELECT id, from_addr FROM mails WHERE id = ? AND decision = 'klaeren'").get(id)
    if (!rec) return back(res, '/fragen', { err: 'Diese Frage ist schon erledigt.' })
    const ids = req.body.alle === '1' ? openQuestions(999).filter(r => r.from_addr === rec.from_addr).map(r => r.id) : [id]
    let n = 0; let err = ''
    for (const x of ids) { try { await correct(x, target); n++ } catch (e) { err = errText(e) } }
    log('info', `Postwart fragt: ${n} Mail(s) von ${rec.from_addr} → ${targetLabel(target, cfg)}`)
    back(res, '/fragen', err ? { err: `${n} erledigt, Fehler: ${err}` } : { msg: `${n > 1 ? n + ' Mails' : 'Mail'} → „${targetLabel(target, cfg)}“ – gemerkt.` })
  })

  // --- Offene Anfragen ---
  app.get('/anfragen', (req, res) => {
    const cfg = getConfig()
    const s = req.session
    const all = openInquiries(300)
    const show = req.query.alle === '1' ? all : all.filter(isOpen)
    const accs = Object.fromEntries(listAccounts().map(a => [a.id, accountLabel(a)]))
    const state = (r) => r.done_at ? `<span class="pill">erledigt ${fmtDate(r.done_at)}</span>` : r.answered_at ? `<span class="pill good">beantwortet ${fmtDate(r.answered_at)}</span>` : '<span class="pill warn">offen</span>'
    const body = `<h1>Anfragen</h1>
      <p class="muted">Aufträge, Angebotsanfragen, Kontaktformulare und Reklamationen der letzten 60 Tage. „Beantwortet“ erkennt Postwart am Gesendet-Ordner (du hast dem Absender danach geschrieben) oder an der Markierung „beantwortet“. Was ohne Mail erledigt ist (z. B. per Telefon), hakst du hier ab.</p>
      <div class="row wrap"><a class="btn${req.query.alle === '1' ? '' : ' primary'}" href="/anfragen">Offen (${all.filter(isOpen).length})</a><a class="btn${req.query.alle === '1' ? ' primary' : ''}" href="/anfragen?alle=1">Alle (${all.length})</a></div>
      <div class="table-wrap"><table class="tbl"><tbody>
      ${show.map(r => `<tr id="a${r.id}">
        <td class="nowrap">${esc(EVENTS[r.event] || r.event)}<div class="muted small">${fmtDate(r.date || r.created_at)}</div></td>
        <td><div class="from">${who(r)}</div><div class="subj">${esc(r.subject || '(ohne Betreff)')}</div>
          <div class="muted small">${esc(targetLabel(r.decision, cfg))}${Object.keys(accs).length > 1 ? ' · ' + esc(accs[r.account_id] || '') : ''}</div></td>
        <td class="nowrap">${state(r)}</td>
        <td class="nowrap">${mailLink(r) ? `<a class="btn sm" href="${esc(mailLink(r))}">Öffnen</a>` : ''}
          <form method="post" action="/anfragen/${r.id}" class="inline">${csrf(s)}<input type="hidden" name="alle" value="${req.query.alle === '1' ? 1 : ''}">
          ${r.done_at ? '<button class="btn sm ghost" name="done" value="0">wieder offen</button>' : '<button class="btn sm" name="done" value="1">erledigt</button>'}</form></td>
      </tr>`).join('') || `<tr><td class="muted">${req.query.alle === '1' ? 'Keine Anfragen in den letzten 60 Tagen.' : 'Keine offenen Anfragen. 👍'}</td></tr>`}
      </tbody></table></div>`
    res.send(page({ title: 'Anfragen', body, session: s, path: '/anfragen', wide: true, ...flash(req) }))
  })
  app.post('/anfragen/:id', (req, res) => {
    const id = int(req.params.id, 1, 1e12, 0)
    const done = req.body.done === '1'
    const r = db.prepare(`UPDATE mails SET done_at = ? WHERE id = ? AND event IN (${INQUIRY_EVENTS.map(() => '?').join(',')})`).run(done ? now() : null, id, ...INQUIRY_EVENTS)
    const to = (req.body.alle === '1' ? '/anfragen?alle=1' : '/anfragen') + '#a' + id
    back(res, to, Number(r.changes) ? { msg: done ? 'Als erledigt markiert.' : 'Wieder offen.' } : { err: 'Anfrage nicht gefunden.' })
  })

  // --- Einstellungen: Hauptordner ---
  app.post('/einstellungen/ordner/hauptordner', (req, res) => {
    const cfg = getConfig()
    const base = FOLDER_BASES[req.body.folderBase] ? req.body.folderBase : 'root'
    const root = cleanFolderName(req.body.root) || cfg.root || 'Sortiert'
    if (base === 'inbox' && root.toUpperCase() === 'INBOX') return back(res, '/einstellungen#hauptordner', { err: 'Der Hauptordner darf nicht „INBOX“ heißen.' })
    requestFolderMove(cfg.folderBase, base, cfg.root, root)
    saveConfig({ folderBase: base, root })
    const pm = pendingMove()
    const mv = pm && listAccounts().some(a => a.enabled && !(pm.done || []).includes(a.id)) ? pm : null
    log('info', `Hauptordner: ${FOLDER_BASES[base]}${base === 'root' ? ` („${root}“)` : ''}${mv ? ' – Umzug vorgemerkt' : ''}`)
    back(res, '/einstellungen#hauptordner', { msg: mv ? 'Gespeichert. Beim nächsten Durchlauf ziehen die Ordner samt Mails in jedem scharf geschalteten Postfach um (Ergebnis im Protokoll).' : 'Gespeichert.' })
  })

  // --- Einstellungen: Immobilien ---
  app.post('/einstellungen/ordner/immobilien', (req, res) => {
    const b = req.body
    const cfg = getConfig()
    const re = cfg.realEstate
    const objects = []
    const removed = []
    for (const o of re.objects) {
      if (b['odel_' + o.id] === '1') { removed.push(o); continue }
      objects.push({ id: o.id, name: cleanFolderName(b['oname_' + o.id]) || o.name, addresses: listText(b['oaddr_' + o.id], 200), senders: listText(b['osend_' + o.id]).toLowerCase(), words: listText(b['owords_' + o.id], 80), business: b['obiz_' + o.id] === '1' })
    }
    const newName = cleanFolderName(b.oname_new)
    if (newName) {
      if (objects.length >= 10) return back(res, '/einstellungen#immobilien', { err: 'Höchstens 10 Objekte.' })
      let id = newName.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]/g, '').slice(0, 12)
      if (id.length < 2 || objects.some(o => o.id === id) || removed.some(o => o.id === id)) id = 'o' + crypto.randomBytes(4).toString('hex')
      objects.push({ id, name: newName, addresses: listText(b.oaddr_new, 200), senders: listText(b.osend_new).toLowerCase(), words: listText(b.owords_new, 80), business: b.obiz_new === '1' })
    }
    const subs = re.subs.map(s => ({ id: s.id, name: cleanFolderName(b['sname_' + s.id]) || s.name, desc: String(b['sdesc_' + s.id] ?? s.desc).slice(0, 300), words: listText(b['swords_' + s.id], 80), paperless: b['spl_' + s.id] === '1' }))
    const names = objects.map(o => o.name.toLowerCase())
    if (new Set(names).size !== names.length) return back(res, '/einstellungen#immobilien', { err: 'Zwei Objekte haben denselben Namen.' })
    const sn = subs.map(s => s.name.toLowerCase())
    if (new Set(sn).size !== sn.length) return back(res, '/einstellungen#immobilien', { err: 'Zwei Unterordner haben denselben Namen.' })
    for (const o of removed) {
      const pre = `im_${o.id}_`
      db.prepare('DELETE FROM rules WHERE substr(target, 1, ?) = ?').run(pre.length, pre)
      log('info', `Immobilie „${o.name}“ entfernt (Ordner und Mails im Postfach bleiben)`)
    }
    saveConfig({ realEstate: normRealEstate({ objects, subs }) })
    if (newName) log('info', `Immobilie „${newName}“ angelegt`)
    back(res, '/einstellungen#immobilien', { msg: newName ? `„${newName}“ angelegt – die Ordner erscheinen beim nächsten Durchlauf in den scharf geschalteten Postfächern.` : 'Gespeichert.' })
  })

  // --- Einstellungen: Anfragen erkennen ---
  app.post('/einstellungen/anfragen', (req, res) => {
    const b = req.body
    saveConfig({ inquiry: { formSenders: listText(b.formSenders).toLowerCase(), formWords: listText(b.formWords, 80), adWords: listText(b.adWords, 80) } })
    back(res, '/einstellungen#anfragen', { msg: 'Gespeichert – gilt für neue Mails.' })
  })

  // --- Einstellungen: Status-Mails ---
  app.post('/einstellungen/status', (req, res) => {
    const b = req.body
    let baseUrl = ''
    try { baseUrl = normBaseUrl(b.baseUrl) } catch (e) { return back(res, '/einstellungen#status', { err: errText(e) }) }
    const events = [].concat(b.events || []).filter(e => EVENTS[e])
    saveConfig({ status: { enabled: b.enabled === '1', events, moveWhen: b.moveWhen === 'read' ? 'read' : 'answered', baseUrl, maxAgeDays: int(b.maxAgeDays, 1, 60, 3) } })
    log('info', `Status-Mails ${b.enabled === '1' ? 'an' : 'aus'}`)
    back(res, '/einstellungen#status', { msg: 'Gespeichert.' })
  })

  // --- Einstellungen: Paperless (nur Verwalter, nur aus dem Heimnetz) ---
  app.post('/einstellungen/paperless', async (req, res) => {
    const s = req.session
    if (!s.admin) return res.status(403).send('Nur für den Verwalter')
    if (!s.home) return back(res, '/einstellungen#paperless', { err: 'Den Paperless-Ordner kannst du nur aus dem Heimnetz ändern.' })
    const b = req.body
    const dir = String(b.dir || '').trim().replace(/[\x00-\x1f]/g, '').slice(0, 260)
    const unc = PLATFORM === 'windows' && /^\\\\[^\\/]+\\[^\\/]+/.test(dir)
    if (dir && !unc && !path.isAbsolute(dir)) return back(res, '/einstellungen#paperless', { err: 'Bitte den vollen Pfad eintragen (z. B. /paperless oder \\\\Server\\Freigabe\\consume).' })
    if (dir && !unc) {
      const r = path.resolve(dir)
      const d = path.resolve(DATA_DIR)
      if (r === path.parse(r).root || r === d || r.startsWith(d + path.sep) || d.startsWith(r + path.sep)) return back(res, '/einstellungen#paperless', { err: 'Dieser Ordner geht nicht (Wurzel oder Postwart-Datenordner). Bitte den Eingangsordner von Paperless wählen.' })
    }
    saveConfig({ paperless: { enabled: b.enabled === '1' && !!dir, dir, user: String(b.user || '').trim().slice(0, 120), subdirs: b.subdirs === '1', rewrite: b.rewrite === '1' } })
    if (b.pass) setSecret('paperlessPassword', String(b.pass).slice(0, 200))
    log('info', `Paperless-Übergabe ${b.enabled === '1' && dir ? 'an' : 'aus'}`)
    if (b.enabled === '1' && !dir) return back(res, '/einstellungen#paperless', { err: 'Gespeichert, aber ausgeschaltet: Es ist kein Ordner eingetragen.' })
    if (b.next !== 'test') return back(res, '/einstellungen#paperless', { msg: 'Gespeichert.' })
    try { await checkPaperlessDir(); back(res, '/einstellungen#paperless', { msg: 'Gespeichert. Ordner erreichbar, Schreiben klappt.' }) } catch (e) { back(res, '/einstellungen#paperless', { err: 'Paperless-Ordner: ' + errText(e) }) }
  })
}

// ---------- Abschnitte für die Einstellungsseite ----------
export function folderBaseSection (cfg, s) {
  const pm = pendingMove()
  // Hinweis nur, solange noch ein eingeschaltetes Postfach umziehen muss
  const mv = pm && listAccounts().some(a => a.enabled && !(pm.done || []).includes(a.id)) ? pm : null
  const ex = (b) => [...baseParts(cfg, b), 'Kunden'].join(' / ').replace(/^INBOX/, 'Posteingang')
  return `<section class="card" id="hauptordner" data-group="ordner"><h2>Wo liegen die Ordner?</h2>
    ${mv ? `<div class="alert info">Umzug vorgemerkt: von „${esc(FOLDER_BASES[mv.from])}“ nach „${esc(FOLDER_BASES[mv.to])}“. Er läuft beim nächsten Durchlauf je scharf geschaltetem Postfach${(mv.done || []).length ? ` (schon erledigt: ${(mv.done || []).length})` : ''} – im Probelauf wartet er.</div>` : ''}
    <form method="post" action="/einstellungen/ordner/hauptordner" class="form">${csrf(s)}
      ${Object.entries(FOLDER_BASES).map(([k, l]) => `<label class="check"><input type="radio" name="folderBase" value="${k}"${cfg.folderBase === k ? ' checked' : ''}> <span><b>${esc(l)}</b> <span class="muted small">z. B. ${esc(k === 'root' ? [cfg.root, 'Kunden'].join(' / ') : ex(k))}</span></span></label>`).join('')}
      <label>Name des Hauptordners (nur bei „unter dem Hauptordner“)<input name="root" value="${esc(cfg.root)}" maxlength="60" required></label>
      <p class="muted small">Beim Wechsel zieht Postwart seine Ordner samt Mails an den neuen Ort und entfernt die leeren alten Ordner. Gibt es am neuen Ort schon einen Ordner mit gleichem Namen (z. B. „Kunden“), werden die Mails dort hinein gelegt. Deine eigenen, nicht von Postwart angelegten Ordner bleiben unberührt.</p>
      <div class="row"><button class="btn primary" data-confirm="Ordner-Ort speichern? Bei einer Änderung ziehen die Ordner samt Mails beim nächsten Durchlauf um.">Speichern</button></div>
    </form></section>`
}

export function realEstateSection (cfg, s) {
  const re = cfg.realEstate
  const parent = categoryById('immobilien', cfg)
  const objForm = (o) => {
    const k = o ? o.id : 'new'
    return `<div class="grid2">
      <label>Name des Objekts (Ordnername)<input name="oname_${k}" value="${esc(o ? o.name : '')}" maxlength="60"${o ? ' required' : ''} placeholder="z. B. Wohnung Musterstraße"></label>
      <label class="check"><input type="checkbox" name="obiz_${k}" value="1"${chk(o && o.business)}> gehört zur Firma (dann nie an Paperless)</label>
      <label>Anschriften (je Zeile, z. B. Straße + Hausnummer)<textarea name="oaddr_${k}" rows="2" maxlength="2000" placeholder="Musterstraße 5">${esc(o ? o.addresses : '')}</textarea></label>
      <label>Absender (je Zeile Adresse oder Domain, z. B. die Hausverwaltung)<textarea name="osend_${k}" rows="2" maxlength="2000" placeholder="hausverwaltung-muster.de">${esc(o ? o.senders : '')}</textarea></label>
      <label class="span">Stichwörter und Nummern (je Zeile: Objekt-, Vertrags-, Versicherungsnummer, Eigentümergemeinschaft …)<textarea name="owords_${k}" rows="2" maxlength="2000" placeholder="WEG Musterstraße&#10;Objekt-Nr. 4711">${esc(o ? o.words : '')}</textarea></label>
      ${o ? `<label class="check span"><input type="checkbox" name="odel_${k}" value="1"> Objekt entfernen (Ordner und Mails im Postfach bleiben)</label>` : ''}
    </div>`
  }
  return `<section class="card" id="immobilien" data-group="ordner"><h2>Immobilien</h2>
    ${parent && parent.off ? '<div class="alert info">Der Ordner „Immobilien“ ist ausgeschaltet (oben bei den Ordnern) – die Objekte werden erst verwendet, wenn er wieder an ist.</div>' : ''}
    <p class="muted">Je Objekt legt Postwart unter „${esc(parent ? parent.name : 'Immobilien')}“ einen Ordner mit den Unterordnern unten an. Woran Postwart ein Objekt erkennt: Anschrift, Absender, Stichwort/Nummer im Betreff, Text oder Absender – danach an deinen Entscheidungen. Ist es unklar, fragt Postwart („Postwart fragt“). Wird ein Name geändert, legt Postwart einen neuen Ordner an; der alte bleibt.</p>
    <form method="post" action="/einstellungen/ordner/immobilien" class="form">${csrf(s)}
      ${re.objects.map(o => `<details class="cat"><summary><b>${esc(o.name)}</b>${o.business ? ' <span class="pill">Firma</span>' : ''}<span class="cat-desc muted small">${esc([lines(o.addresses)[0], lines(o.senders)[0]].filter(Boolean).join(' · ') || 'noch keine Merkmale – bitte eintragen')}</span></summary>${objForm(o)}</details>`).join('')}
      <details class="cat"${re.objects.length ? '' : ' open'}><summary><b>+ Objekt hinzufügen</b></summary>${objForm(null)}</details>
      <h3>Unterordner je Objekt</h3>
      ${re.subs.map(x => `<details class="cat"><summary><b>${esc(x.name)}</b>${x.paperless ? ' <span class="pill info">📄 Paperless</span>' : ''}<span class="cat-desc muted small">${esc(x.desc)}</span></summary>
        <label>Name<input name="sname_${x.id}" value="${esc(x.name)}" maxlength="60" required></label>
        <label>Beschreibung für die KI<textarea name="sdesc_${x.id}" rows="2" maxlength="300">${esc(x.desc)}</textarea></label>
        <label>Stichwörter (je Zeile – trifft eins, ist der Unterordner klar)<textarea name="swords_${x.id}" rows="3" maxlength="2000">${esc(x.words)}</textarea></label>
        <label class="check"><input type="checkbox" name="spl_${x.id}" value="1"${chk(x.paperless)}> PDFs aus diesem Unterordner an Paperless übergeben (wenn Paperless eingeschaltet ist)</label>
      </details>`).join('')}
      <div class="row"><button class="btn primary">Speichern</button></div>
    </form></section>`
}

export function inquirySection (cfg, s) {
  return `<section class="card" id="anfragen" data-group="anfragen"><h2>Anfragen erkennen</h2>
    <p class="muted">Postwart trennt echte Anfragen (Kontaktformular, Kunden, Leute, denen du schon geschrieben hast) von Werbung und Kaltakquise („Angebote an mich“). Im Zweifel gilt eine Mail als Anfrage – lieber einmal zu viel als eine verpasste. Offene Anfragen siehst du unter <a href="/anfragen">Anfragen</a>.</p>
    <form method="post" action="/einstellungen/anfragen" class="form">${csrf(s)}<div class="grid2">
      <label>Absender deiner Kontaktformulare (je Zeile Adresse oder Domain)<textarea name="formSenders" rows="3" maxlength="4000" placeholder="wordpress@3dbymicha.de&#10;flexisticker.de">${esc(cfg.inquiry.formSenders)}</textarea></label>
      <label>Typische Wörter in Formular-Mails (je Zeile)<textarea name="formWords" rows="3" maxlength="4000">${esc(cfg.inquiry.formWords)}</textarea></label>
      <label class="span">Werbe-Wörter (je Zeile – sprechen für „Angebote an mich“, nie bei Leuten, denen du schon geschrieben hast)<textarea name="adWords" rows="4" maxlength="4000">${esc(cfg.inquiry.adWords)}</textarea></label>
    </div><div class="row"><button class="btn primary">Speichern</button></div></form></section>`
}

export function statusSection (cfg, s) {
  const st = cfg.status
  return `<section class="card" id="status" data-group="anfragen"><h2>Status-Mails</h2>
    <p class="muted">Passiert etwas Wichtiges, legt Postwart je Postfach eine Status-Mail in den Posteingang (ungelesen, mit Fähnchen): was passiert ist und wo die Mails jetzt liegen. So bleibt im Posteingang nur das, was du wissen musst. Die Status-Mail wird nicht verschickt, sondern direkt ins Postfach gelegt.</p>
    <form method="post" action="/einstellungen/status" class="form">${csrf(s)}
      <label class="check"><input type="checkbox" name="enabled" value="1"${chk(st.enabled)}> <b>Status-Mails einschalten</b></label>
      <fieldset><legend>Was kommt in die Status-Mail?</legend><div class="row wrap">
        ${Object.entries(EVENTS).map(([k, l]) => `<label class="check"><input type="checkbox" name="events" value="${k}"${chk(st.events.includes(k))}> ${esc(l)}</label>`).join('')}</div></fieldset>
      <label class="check"><input type="radio" name="moveWhen" value="answered"${st.moveWhen !== 'read' ? ' checked' : ''}> <span>Nach „${esc(targetLabel('status', cfg))}“, wenn gelesen <b>und</b> alle Anfragen darin beantwortet oder erledigt sind (empfohlen)</span></label>
      <label class="check"><input type="radio" name="moveWhen" value="read"${st.moveWhen === 'read' ? ' checked' : ''}> <span>Nach „${esc(targetLabel('status', cfg))}“, sobald gelesen</span></label>
      <div class="grid2">
      <label>Adresse von Postwart für die Links (leer = keine Links)<input name="baseUrl" value="${esc(st.baseUrl)}" maxlength="200" placeholder="https://postwart.example.de"></label>
      <label>Nur Mails der letzten … Tage melden<input name="maxAgeDays" type="number" min="1" max="60" value="${int(st.maxAgeDays, 1, 60, 3)}"></label>
      </div>
      <p class="muted small">Ältere Mails (z. B. beim Abarbeiten des Altbestands) erzeugen keine Status-Mail. Die Status-Mails selbst werden nie einsortiert oder gelernt.</p>
      <div class="row"><button class="btn primary">Speichern</button></div>
    </form></section>`
}

export function paperlessSection (cfg, s) {
  if (!s.admin) return ''
  const p = cfg.paperless
  let n = 0
  try { n = db.prepare('SELECT COUNT(*) n FROM paperless_docs').get().n } catch { /* Tabelle fehlt noch */ }
  return `<section class="card" id="paperless" data-group="paperless"><h2>Paperless</h2>
    <p class="muted">PDFs aus Immobilien-Mails (nur Unterordner mit 📄-Haken) legt Postwart in den Eingangsordner von Paperless. <b>Nie übergeben werden:</b> Mails aus gewerblichen Postfächern, Objekte „gehört zur Firma“, Belege mit deiner Firma (Einstellungen → Allgemein) oder von geschäftlichen Absendern (Rechnungen → Merkmale), auffällige Mails und PDFs mit aktiven Inhalten (Skripte, Startbefehle, versteckte Dateien, Formulare). Jedes PDF wird vor der Übergabe neu geschrieben – übrig bleiben nur die Seiten. Bisher übergeben: <b>${n}</b>.</p>
    ${s.home ? '' : '<div class="alert info">Ändern geht nur aus dem Heimnetz.</div>'}
    <form method="post" action="/einstellungen/paperless" class="form two">${csrf(s)}
      <label class="check span"><input type="checkbox" name="enabled" value="1"${chk(p.enabled)}> <b>An Paperless übergeben</b></label>
      <label class="span">Eingangsordner von Paperless (Consume-Ordner)<input name="dir" value="${esc(p.dir)}" maxlength="260" placeholder="${PLATFORM === 'windows' ? '\\\\Server\\paperless\\consume' : '/paperless'}"></label>
      ${PLATFORM === 'windows' ? `<label>Benutzer für die Netzwerkfreigabe (nur bei \\\\…)<input name="user" value="${esc(p.user)}" maxlength="120" autocomplete="off"></label>
      <label>Passwort der Freigabe${hasSecret('paperlessPassword') ? ' <span class="pill good">gespeichert</span>' : ''}<input name="pass" type="password" autocomplete="new-password" placeholder="${hasSecret('paperlessPassword') ? 'leer lassen = unverändert' : ''}"></label>`
        : '<p class="muted small span">Unraid: Den Consume-Ordner von Paperless beim Postwart-Container als Pfad <code>/paperless</code> einbinden (Docker → Postwart → Bearbeiten → „Paperless-Eingang“) und hier <code>/paperless</code> eintragen.</p>'}
      <label class="check span"><input type="checkbox" name="subdirs" value="1"${chk(p.subdirs)}> <span>Unterordner &lt;Objekt&gt;/&lt;Unterordner&gt; anlegen (in Paperless mit <code>PAPERLESS_CONSUMER_RECURSIVE</code> und <code>PAPERLESS_CONSUMER_SUBDIRS_AS_TAGS</code> werden daraus Schlagwörter)</span></label>
      <label class="check span"><input type="checkbox" name="rewrite" value="1"${chk(p.rewrite)}> PDF vor der Übergabe neu schreiben (empfohlen)</label>
      <div class="row span"><button class="btn primary"${s.home ? '' : ' disabled title="Nur aus dem Heimnetz"'}>Speichern</button><button class="btn" name="next" value="test"${s.home ? '' : ' disabled title="Nur aus dem Heimnetz"'}>Speichern &amp; Ordner prüfen</button></div>
    </form></section>`
}
