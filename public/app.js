// Handy/Tablet merken (Server zeigt dort im Mail-Programm nur die letzten Tage); bei Wechsel die Liste einmal neu laden
;(function () {
  const mobile = window.matchMedia('(max-width: 1000px), (pointer: coarse)').matches ? '1' : '0'
  const had = (document.cookie.match(/(?:^|; )pw_mobil=([01])/) || [])[1]
  if (had !== mobile) {
    document.cookie = `pw_mobil=${mobile}; path=/; max-age=31536000; samesite=lax${location.protocol === 'https:' ? '; secure' : ''}`
    if (document.querySelector('.mail-list') && !sessionStorage.getItem('pw_mobil_reload')) { sessionStorage.setItem('pw_mobil_reload', '1'); location.reload() }
  }
})()
// Kleine Helfer ohne Inline-Skripte: Rückfragen, „alle wählen“, CSV-Datei in Textfeld laden
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-confirm]')
  if (b && !window.confirm(b.getAttribute('data-confirm'))) e.preventDefault()
})
document.addEventListener('change', (e) => {
  const all = e.target.closest('[data-all]')
  if (all) document.querySelectorAll('.' + all.getAttribute('data-all')).forEach(c => { c.checked = all.checked })
  const into = e.target.closest('input[type=file][data-into]')
  if (into && into.files[0]) {
    const f = into.files[0]
    const r = new FileReader()
    r.onload = () => { document.getElementById(into.getAttribute('data-into')).value = String(r.result) }
    r.readAsText(f, /1252|latin/i.test(f.type) ? 'windows-1252' : 'utf-8')
  }
})
document.addEventListener('click', (e) => {
  if (e.target.closest('[data-print]')) { e.preventDefault(); window.print() }
})
// Auswahlliste schickt das Formular selbst ab (z. B. Postfach wechseln)
document.addEventListener('change', (e) => {
  const s = e.target.closest('[data-autosubmit]')
  if (s && s.form) s.form.submit()
})
// Mailliste alle n Sekunden neu laden – nicht, solange etwas ausgewählt oder ein Feld bearbeitet wird
;(function () {
  const el = document.querySelector('[data-refresh]')
  if (!el) return
  const sec = Math.max(30, Number(el.getAttribute('data-refresh')) || 120)
  setInterval(() => {
    if (document.hidden) return
    if (document.querySelector('input[type=checkbox]:checked') || (document.activeElement && /INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName))) return
    if (document.querySelector('.mail-read[data-uid]') || document.querySelector('details.more[open]')) return
    location.reload()
  }, sec * 1000)
})()
// Ordnerliste am Handy zuklappen
if (window.innerWidth <= 1000) document.querySelectorAll('details.mail-folders[open]').forEach(d => d.removeAttribute('open'))
// Ordner-Baum: auf-/zugeklappt je Postfach auf diesem Gerät merken (der Ordner mit dem gewählten Ordner bleibt offen)
;(function () {
  const tree = document.querySelector('.ftree[data-acc]')
  if (!tree) return
  const key = 'pw_fold_' + tree.dataset.acc
  let st = {}
  try { st = JSON.parse(localStorage.getItem(key) || '{}') || {} } catch { st = {} }
  tree.querySelectorAll('details[data-fold]').forEach(d => {
    const v = st[d.dataset.fold]
    if (v === true) d.open = true
    else if (v === false && !d.dataset.keep) d.open = false
    d.addEventListener('toggle', () => { st[d.dataset.fold] = d.open; try { localStorage.setItem(key, JSON.stringify(st)) } catch { /* privat */ } })
  })
  // Klick auf den Pfeil klappt nur, Klick auf den Namen öffnet den Ordner
  tree.addEventListener('click', (e) => { const a = e.target.closest('summary a'); if (a) { e.stopPropagation() } })
})()
// Hinweise im Mail-Programm verschwinden nach ein paar Sekunden
document.querySelectorAll('.main.full > .alert.ok').forEach(a => setTimeout(() => a.remove(), 5000))

// Mail-Programm: Mail rechts öffnen, ohne die Seite neu zu laden (nur breite Bildschirme; sonst normaler Link)
;(function () {
  const pane = document.querySelector('.mail-read')
  if (!pane) return
  const wide = () => window.innerWidth > 1000
  let busy = null
  async function open (a, push) {
    if (busy) busy.abort()
    busy = new AbortController()
    pane.classList.add('loading')
    try {
      const r = await fetch(a.href, { headers: { 'X-Postwart-Teil': 'lesen' }, credentials: 'same-origin', signal: busy.signal })
      if (!r.ok || r.redirected) throw new Error('Laden fehlgeschlagen')
      const t = new DOMParser().parseFromString(await r.text(), 'text/html').querySelector('template[data-title]')
      if (!t) throw new Error('Laden fehlgeschlagen')
      pane.replaceChildren(document.importNode(t.content, true))
      pane.setAttribute('data-uid', new URL(a.href).searchParams.get('uid') || '')
      pane.scrollTop = 0
      document.title = (t.getAttribute('data-title') || 'Mail') + ' · Postwart'
      document.querySelectorAll('.mlist li.sel').forEach(li => li.classList.remove('sel'))
      const li = a.closest('li'); li.classList.add('sel'); li.classList.remove('unread')
      if (push) history.pushState({ postwart: 1 }, '', a.href)
    } catch (e) {
      if (e.name !== 'AbortError') location.href = a.href
    } finally { pane.classList.remove('loading') }
  }
  document.addEventListener('click', (e) => {
    const a = e.target.closest('.mlist a[data-read]')
    if (!a || !wide() || e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) return
    e.preventDefault()
    open(a, true)
  })
  window.addEventListener('popstate', () => location.reload())
  // nach Verschieben/Löschen die nächste Mail öffnen
  document.addEventListener('submit', (e) => {
    const w = e.target.querySelector('input[name=weiter]')
    if (!w || w.value) return
    const li = document.querySelector('.mlist li.sel')
    const n = li && (li.nextElementSibling || li.previousElementSibling)
    const a = n && n.querySelector('a[data-read]')
    if (a) w.value = new URL(a.href).pathname + new URL(a.href).search
  }, true)
  // Pfeiltasten ↑/↓ wechseln die Mail (nicht beim Tippen)
  document.addEventListener('keydown', (e) => {
    if (!wide() || e.altKey || e.ctrlKey || e.metaKey || /INPUT|SELECT|TEXTAREA/.test((document.activeElement || {}).tagName || '')) return
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    const li = document.querySelector('.mlist li.sel')
    const n = li ? (e.key === 'ArrowDown' ? li.nextElementSibling : li.previousElementSibling) : document.querySelector('.mlist li')
    const a = n && n.querySelector('a[data-read]')
    if (!a) return
    e.preventDefault()
    open(a, true)
    a.scrollIntoView({ block: 'nearest' })
  })
})()

// Hell / Dunkel / automatisch (je Gerät)
document.addEventListener('click', (e) => {
  if (!e.target.closest('[data-theme-toggle]')) return
  const root = document.documentElement
  const cur = root.getAttribute('data-theme') || 'auto'
  const next = { auto: 'light', light: 'dark', dark: 'auto' }[cur] || 'auto'
  if (next === 'auto') root.removeAttribute('data-theme'); else root.setAttribute('data-theme', next)
  document.cookie = `pw_theme=${next}; path=/; max-age=31536000; samesite=lax${location.protocol === 'https:' ? '; secure' : ''}`
})
// Einstellungen: Bereiche als Reiter (ohne Skript bleibt alles auf einer Seite)
;(function () {
  const nav = document.querySelector('.set-nav')
  if (!nav) return
  const secs = [...document.querySelectorAll('.set-body > section[data-group]')]
  const tabs = [...nav.querySelectorAll('a[data-tab]')]
  const show = (g, scroll) => {
    if (!tabs.some(t => t.dataset.tab === g)) g = tabs[0].dataset.tab
    secs.forEach(x => { x.hidden = x.dataset.group !== g })
    tabs.forEach(t => t.classList.toggle('on', t.dataset.tab === g))
    if (scroll) window.scrollTo(0, 0)
  }
  const fromHash = () => { const el = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1))); return el && el.dataset.group ? el.dataset.group : null }
  show(fromHash() || tabs[0].dataset.tab)
  const h = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)))
  if (h) setTimeout(() => h.scrollIntoView({ block: 'start' }), 0)
  nav.addEventListener('click', (e) => { const a = e.target.closest('a[data-tab]'); if (!a) return; e.preventDefault(); history.replaceState(null, '', a.getAttribute('href')); show(a.dataset.tab, true) })
  window.addEventListener('hashchange', () => { const g = fromHash(); if (g) show(g) })
})()

// Kopieren-Knopf (geht auch ohne HTTPS: Feld markieren + Kopieren)
document.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-copy]')
  if (!b) return
  const el = document.getElementById(b.getAttribute('data-copy'))
  if (!el) return
  let ok = false
  try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(el.value); ok = true } } catch { /* Rückfall */ }
  if (!ok) { el.focus(); el.select(); el.setSelectionRange(0, el.value.length); try { ok = document.execCommand('copy') } catch { ok = false } }
  const t = b.textContent
  b.textContent = ok ? 'Kopiert ✓' : 'Bitte markieren und kopieren'
  setTimeout(() => { b.textContent = t }, 2500)
})
// Zwei-Faktor-Einrichtung: am PC den QR-Weg aufklappen, am Handy den Kopier-Weg
;(function () {
  const h = document.querySelector('details.way[data-way="handy"]'); const pc = document.querySelector('details.way[data-way="pc"]')
  if (!h || !pc) return
  if (!window.matchMedia('(max-width: 1000px), (pointer: coarse)').matches) { h.removeAttribute('open'); pc.setAttribute('open', '') }
})()
// Mail-Programm am PC: Spalten (Ordner | Liste) mit der Maus breiter/schmaler ziehen, je Gerät merken, Doppelklick = Standard
;(function () {
  const lay = document.querySelector('.mail-layout')
  if (!lay || !window.matchMedia('(min-width: 1001px) and (pointer: fine)').matches) return
  const cols = [['side', '.mail-side', 140, 480], ['list', '.mail-list', 240, 900]]
  let st = {}
  try { st = JSON.parse(localStorage.getItem('pw_cols') || '{}') || {} } catch { st = {} }
  const apply = () => cols.forEach(([k]) => {
    if (st[k]) lay.style.setProperty('--w-' + k, st[k] + 'px'); else lay.style.removeProperty('--w-' + k)
  })
  const grips = cols.map(([k, sel, min, max]) => {
    const col = lay.querySelector(sel)
    if (!col) return null
    const g = document.createElement('div')
    g.className = 'col-grip'
    g.title = 'Ziehen: Spalte breiter/schmaler · Doppelklick: Standardbreite'
    lay.appendChild(g)
    g.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return
      e.preventDefault()
      g.setPointerCapture(e.pointerId)
      const x0 = e.clientX, w0 = col.getBoundingClientRect().width
      const room = lay.getBoundingClientRect().width - 360 // für die Mail-Ansicht bleibt Platz
      g.classList.add('drag'); lay.classList.add('resizing')
      const move = (ev) => {
        const other = cols.filter(c => c[0] !== k).reduce((s, c) => s + (lay.querySelector(c[1])?.getBoundingClientRect().width || 0), 0)
        st[k] = Math.round(Math.max(min, Math.min(max, room - other, w0 + ev.clientX - x0)))
        apply(); place()
      }
      const up = () => {
        g.removeEventListener('pointermove', move); g.removeEventListener('pointerup', up); g.removeEventListener('pointercancel', up)
        g.classList.remove('drag'); lay.classList.remove('resizing')
        try { localStorage.setItem('pw_cols', JSON.stringify(st)) } catch { /* privat */ }
      }
      g.addEventListener('pointermove', move); g.addEventListener('pointerup', up); g.addEventListener('pointercancel', up)
    })
    g.addEventListener('dblclick', () => {
      delete st[k]; apply(); place()
      try { localStorage.setItem('pw_cols', JSON.stringify(st)) } catch { /* privat */ }
    })
    return [g, col]
  }).filter(Boolean)
  const place = () => {
    const left = lay.getBoundingClientRect().left
    grips.forEach(([g, col]) => { g.style.left = (col.getBoundingClientRect().right - left) + 'px' })
  }
  apply(); place()
  window.addEventListener('resize', place)
})()
