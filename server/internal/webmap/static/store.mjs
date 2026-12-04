// SPDX-License-Identifier: AGPL-3.0-or-later

// Where the web map keeps what it holds: one key-value store. In the browser it is IndexedDB,
// which keeps values as structured clones, so the device's CryptoKeys stay non-extractable: the
// page can use them, and nothing, this page included, can read them out. In tests it is memory.

/** Memory, cloned in and out as IndexedDB would. */
export class MemoryStore {
  constructor() { this.map = new Map(); }
  async get(key) { return this.map.has(key) ? structuredClone(this.map.get(key)) : undefined; }
  async put(key, value) { this.map.set(key, structuredClone(value)); }
  async delete(key) { this.map.delete(key); }
  async keys(prefix = '') { return [...this.map.keys()].filter(k => k.startsWith(prefix)).sort(); }
  async clear() { this.map.clear(); }
}

/** IndexedDB: one database, one object store of key-value pairs. */
export class IdbStore {
  constructor(db) { this.db = db; }

  static open(name = 'kinfold-webmap') {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(name, 1);
      req.onupgradeneeded = () => req.result.createObjectStore('kv');
      req.onsuccess = () => resolve(new IdbStore(req.result));
      req.onerror = () => reject(req.error);
    });
  }

  tx(mode, fn) {
    return new Promise((resolve, reject) => {
      const t = this.db.transaction('kv', mode);
      const req = fn(t.objectStore('kv'));
      t.oncomplete = () => resolve(req?.result);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error);
    });
  }

  get(key) { return this.tx('readonly', s => s.get(key)); }
  put(key, value) { return this.tx('readwrite', s => s.put(value, key)).then(() => {}); }
  delete(key) { return this.tx('readwrite', s => s.delete(key)).then(() => {}); }
  async keys(prefix = '') {
    const all = await this.tx('readonly', s => s.getAllKeys());
    return all.filter(k => typeof k === 'string' && k.startsWith(prefix)).sort();
  }
  clear() { return this.tx('readwrite', s => s.clear()).then(() => {}); }
}
