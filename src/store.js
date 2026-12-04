// Tiny IndexedDB key-value store. Everything stored here is already encrypted, except the public key card.
const open = () => new Promise((res, rej) => { const r = indexedDB.open('qsafe', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
const tx = async (mode, fn) => { const db = await open(); return new Promise((res, rej) => { const t = db.transaction('kv', mode); const q = fn(t.objectStore('kv')); t.oncomplete = () => res(q && q.result); t.onerror = () => rej(t.error); }); };
export const get = (k) => tx('readonly', (s) => s.get(k));
export const set = (k, v) => tx('readwrite', (s) => s.put(v, k));
export const del = (k) => tx('readwrite', (s) => s.delete(k));
export const wipe = () => new Promise((res) => { const r = indexedDB.deleteDatabase('qsafe'); r.onsuccess = r.onerror = r.onblocked = () => res(); });
