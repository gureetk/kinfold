// SPDX-License-Identifier: AGPL-3.0-or-later

// How the page keeps the family it shows (family.mjs) in the browser's store: the history in parts,
// one for each person and day, and everything else in one record. The history is nearly all of it,
// and a new position changes one part.

import { emptyFamily } from './family.mjs';

const DAY = 86_400_000;
const PART = 'history:';

/** The parts of a history: key → that person's points from that day (UTC), oldest first. */
function partsOf(history) {
  const parts = new Map();
  for (const [account, points] of Object.entries(history)) {
    for (const pt of points) {
      const key = `${PART}${account}:${Math.floor(pt[0] / DAY)}`;
      const part = parts.get(key);
      if (part) part.push(pt); else parts.set(key, [pt]);
    }
  }
  return parts;
}

/** Tells a part from what it was: points come and go, and none changes. */
const markOf = points => `${points.length}/${points[0][0]}/${points.at(-1)[0]}`;

/** The family on the page, and which parts of it the store has. */
export class FamilyRecords {
  constructor(family = emptyFamily()) {
    this.family = family;
    this.changed = false;
    this.saved = new Map();   // part → its mark, as the store has it
  }

  static async load(store) {
    // A page before this one kept the history in the record itself.
    const { history = {}, ...rest } = (await store.get('family')) ?? {};
    const r = new FamilyRecords({ ...emptyFamily(), ...rest });
    const all = new Map(Object.entries(history).map(([account, points]) => [account, [...points]]));
    for (const key of await store.keys(PART)) {
      const points = await store.get(key);
      if (!points?.length) continue;
      r.saved.set(key, markOf(points));
      const account = key.split(':')[1];
      if (all.has(account)) all.get(account).push(...points); else all.set(account, [...points]);
    }
    for (const [account, points] of all) {
      points.sort((a, b) => a[0] - b[0]);
      r.family.history[account] = points.filter((pt, i) => pt[0] !== points[i - 1]?.[0]);
    }
    return r;
  }

  /** The family changed, and the next save takes it. */
  touch() { this.changed = true; }

  /**
   * What the store lacks of the family, as WebDevice.write saves it: records to put and to drop, and
   * done, to be called with whether they were. Null if nothing changed since the last time.
   */
  changes() {
    if (!this.changed) return null;
    this.changed = false;
    const parts = partsOf(this.family.history);
    const marks = new Map([...parts].map(([key, points]) => [key, markOf(points)]));
    return {
      puts: [
        ['family', { ...this.family, history: {} }],
        ...[...parts].filter(([key]) => this.saved.get(key) !== marks.get(key)),
      ],
      drops: [...this.saved.keys()].filter(key => !marks.has(key)),
      done: ok => {
        if (ok) this.saved = marks; else this.changed = true;
      },
    };
  }
}
