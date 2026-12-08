// „Erst nach dem Lesen einsortieren“: Mails bestimmter Ordner (Standard: Kunden) bleiben ungelesen im Posteingang
// und wandern erst, wenn sie gelesen sind. Antrainieren je Absender/Domain (kv readFirst): true = immer warten, false = nie.
import { kvGet, kvSet, now } from './db.js'
import { categoryById } from './config.js'
import { FREEMAIL } from './learn.js'

const NEVER = new Set(['inbox', 'spam', 'verdacht'])
const keyM = (addr) => 'm:' + String(addr || '').toLowerCase()
const keyD = (dom) => 'd:' + String(dom || '').toLowerCase()

export function senderSetting (addr) {
  const all = kvGet('readFirst', {})
  const a = String(addr || '').toLowerCase()
  const dom = a.split('@')[1] || ''
  return all[keyM(a)] || (dom && !FREEMAIL.has(dom) ? all[keyD(dom)] : null) || null
}

/** Soll diese Mail (mit dieser Einordnung) warten, bis sie gelesen ist? → { wait, why } */
export function waitsForRead ({ from_addr, decision }, cfg) {
  if (!decision || NEVER.has(decision)) return { wait: false }
  const s = senderSetting(from_addr)
  if (s) return s.wait ? { wait: true, why: 'Absender: erst nach dem Lesen' } : { wait: false }
  const c = categoryById(decision, cfg)
  if (c && c.afterRead && !c.off) return { wait: true, why: `„${c.name}“ erst nach dem Lesen` }
  return { wait: false }
}

/** Antrainieren: wait true/false, null = vergessen; scope 'm' (Absender) oder 'd' (ganze Domain) */
export function setReadFirst (addr, wait, scope = 'm') {
  const a = String(addr || '').trim().toLowerCase()
  if (!/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(a)) throw new Error('Ungültige Adresse.')
  const dom = a.split('@')[1]
  const k = scope === 'd' && !FREEMAIL.has(dom) ? keyD(dom) : keyM(a)
  const all = kvGet('readFirst', {})
  if (wait === null) delete all[k]
  else all[k] = { wait: !!wait, at: now() }
  const keys = Object.keys(all)
  if (keys.length > 2000) for (const x of keys.sort((p, q) => String(all[p].at).localeCompare(String(all[q].at))).slice(0, keys.length - 2000)) delete all[x]
  kvSet('readFirst', all)
  return k
}
export function forgetReadFirst (key) {
  const all = kvGet('readFirst', {})
  delete all[String(key)]
  kvSet('readFirst', all)
}
export const listReadFirst = () => Object.entries(kvGet('readFirst', {})).map(([k, v]) => ({ key: k, kind: k.slice(0, 1), value: k.slice(2), ...v })).sort((a, b) => String(b.at).localeCompare(String(a.at)))
