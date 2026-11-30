// Gemeinsame Helfer der Weboberfläche
export const COOKIE = 'ms_sitzung'

// SameSite=Lax: Cookie kommt auch mit, wenn man über einen Link (Unraid „WebUI“, Lesezeichen) kommt.
// Schutz gegen fremde Formulare: CSRF-Feld + Herkunftsprüfung. Über HTTPS (Proxy) zusätzlich „Secure“.
export function sessionCookie (token, remember, secure) {
  return `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}${remember ? `; Max-Age=${30 * 86400}` : ''}`
}
export const clearCookie = (secure) => `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}; Max-Age=0`

export function cookie (req, name) {
  const m = String(req.headers.cookie || '').split(/;\s*/).find(c => c.startsWith(name + '='))
  if (!m) return ''
  try { return decodeURIComponent(m.slice(name.length + 1)) } catch { return '' }
}

// Rücksprungziel aus Formular/Adresse: nur ein Pfad auf dieser Seite. Verworfen werden u. a. „//evil“, „/\\evil“,
// „/.//evil“ (wird nach dem Normalisieren zu „//evil“), Backslashes und Steuerzeichen → Standardziel.
export function safeLocal (v, def = '/', prefix = '/') {
  if (typeof v !== 'string' || v.length > 2000) return def
  if (!v.startsWith('/') || v.startsWith('//') || v.includes('\\') || /[\u0000-\u001f\u007f]/.test(v)) return def
  let u
  try { u = new URL(v, 'http://x') } catch { return def }
  if (u.origin !== 'http://x' || u.pathname.startsWith('//') || u.pathname.includes('\\')) return def
  if (prefix !== '/' && !(u.pathname === prefix || u.pathname.startsWith(prefix.endsWith('/') ? prefix : prefix + '/'))) return def
  return u.pathname + u.search + u.hash
}

export function back (res, to, { msg, err } = {}) {
  const u = new URL(safeLocal(String(to || '/')), 'http://x')
  if (msg) u.searchParams.set('ok', String(msg).slice(0, 300))
  if (err) u.searchParams.set('fehler', String(err).slice(0, 300))
  // Nach dem Normalisieren nie mit „//“ beginnen (protokoll-relativer Sprung auf fremde Domain).
  res.redirect(303, u.pathname.replace(/^\/{2,}/, '/') + u.search + u.hash)
}

export const int = (v, min, max, def) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def }
export const errText = (e) => String((e && (e.responseText || e.message)) || e).slice(0, 300)
export const flash = (req) => ({ msg: req.query.ok, err: req.query.fehler })
