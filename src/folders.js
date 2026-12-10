// Ordner-Umzug: Wechselt der Hauptordner (z. B. „Sortiert“ → direkt unter den Posteingang), ziehen die Postwart-Ordner
// samt Mails beim nächsten Durchlauf je scharf geschaltetem Postfach um. Leere alte Ordner (ohne Unterordner) werden entfernt.
// Im Probelauf passiert nichts – der Umzug wartet, bis das Postfach scharf ist.
import { db, kvGet, kvSet, log } from './db.js'
import { activeCategories, FOLDER_BASES } from './config.js'
import { categoryPath, pathString, ensurePath } from './imap.js'

export const pendingMove = () => kvGet('folderMove', null)

/** Nach dem Speichern eines neuen Hauptordners: Umzug vormerken (from/to = folderBase, fromRoot = alter Name von „Sortiert“) */
export function requestFolderMove (from, to, fromRoot, toRoot) {
  const same = (a, ar) => a === to && (to !== 'root' || ar === toRoot)
  if (same(from, fromRoot)) return
  const cur = pendingMove()
  // Schon ein Umzug offen? Dann vom ursprünglichen Ort aus weiterziehen (bereits umgezogene Postfächer fangen dort neu an)
  const start = cur && !(cur.done || []).length ? { from: cur.from, fromRoot: cur.fromRoot } : { from, fromRoot }
  if (same(start.from, start.fromRoot)) { kvSet('folderMove', null); return }
  kvSet('folderMove', { ...start, to, at: new Date().toISOString(), done: [] })
}

// Ordner löschen – nie den gerade geöffneten (manche Server trennen sonst die Verbindung)
async function dropFolder (client, p, existing) {
  try {
    if (client.mailbox && client.mailbox.path === p) await client.mailboxClose()
    await client.mailboxDelete(p)
    existing.delete(p)
    return true
  } catch { return false }
}

/** Im Durchlauf je Postfach: Postwart-Ordner vom alten an den neuen Ort verschieben. → Anzahl verschobener Mails */
export async function migrateFolders (acc, client, cfg, label) {
  const mv = pendingMove()
  if (!mv || (mv.done || []).includes(acc.id)) return 0
  if (acc.mode !== 'live') return 0
  const oldCfg = { ...cfg, root: mv.fromRoot || cfg.root }
  const list = await client.list()
  const existing = new Set(list.map(b => b.path))
  const delim = (client.namespace && client.namespace.delimiter) || '/'
  const hasChildren = (p) => [...existing].some(x => x.startsWith(p + delim))
  let moved = 0; let folders = 0
  // Tiefste Ordner zuerst (Immobilien/<Objekt>/<Unterordner> vor Immobilien)
  const cats = activeCategories(cfg).slice().sort((a, b) => (b.path || [1]).length - (a.path || [1]).length)
  const oldParents = new Set()
  const drop = []
  for (const c of cats) {
    const fromParts = categoryPath(oldCfg, c, mv.from)
    const from = pathString(client, fromParts)
    const to = pathString(client, categoryPath(cfg, c, mv.to))
    if (from === to || from === 'INBOX' || !existing.has(from)) continue
    await ensurePath(client, categoryPath(cfg, c, mv.to), existing)
    const lock = await client.getMailboxLock(from)
    let n = 0
    try {
      n = client.mailbox.exists || 0
      if (n > 0) await client.messageMove('1:*', to)
    } finally { lock.release() }
    moved += n; folders++
    db.prepare('UPDATE mails SET folder = ?, uid = NULL WHERE account_id = ? AND folder = ?').run(to, acc.id, from)
    const w = kvGet('watch', {}); if (w[acc.id]) { delete w[acc.id][from]; kvSet('watch', w) }
    if (!hasChildren(from)) drop.push(from)
    for (let i = 1; i < fromParts.length; i++) oldParents.add(pathString(client, fromParts.slice(0, i)))
  }
  // Erst merken, dass dieses Postfach umgezogen ist – das Aufräumen danach darf scheitern, ohne den Umzug zu wiederholen
  mv.done = [...(mv.done || []), acc.id]
  kvSet('folderMove', mv)
  log('info', `${label}: Ordner-Umzug ${FOLDER_BASES[mv.from] || mv.from} → ${FOLDER_BASES[mv.to] || mv.to}: ${folders} Ordner, ${moved} Mails verschoben`)
  // Leere alte Ordner und Zwischenordner (Immobilien/<Objekt>, „Sortiert“) entfernen
  let left = 0
  for (const p of drop) if (!(await dropFolder(client, p, existing))) left++
  for (const p of [...oldParents].sort((a, b) => b.length - a.length)) {
    if (p === 'INBOX' || !existing.has(p) || hasChildren(p)) continue
    try {
      const st = await client.status(p, { messages: true })
      if (!st.messages && !(await dropFolder(client, p, existing))) left++
    } catch { left++ }
  }
  if (left) log('warn', `${label}: ${left} leere alte Ordner konnten nicht gelöscht werden – bitte in Outlook löschen`)
  return moved
}
