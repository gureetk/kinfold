// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks keep.mjs: a save writes what changed of the family and nothing else, and what a page finds
// again is what it had, also from a page that kept everything in one record.
// Run: node keep_test.mjs (internal/webmap runs it when node is found).

import { FamilyRecords } from './keep.mjs';
import { MemoryStore } from './store.mjs';
import { emptyFamily } from './family.mjs';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what); } };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const DAY = 86_400_000;
const NOON = 20_000 * DAY + DAY / 2;

const store = new MemoryStore();
const save = async (r, ok = true) => {
  const c = r.changes();
  if (c && ok) await store.write(c.puts, c.drops);
  c?.done(ok);
  return c;
};

const r = await FamilyRecords.load(store);
check('nothing kept: an empty family, and nothing to save', same(r.family, emptyFamily()) && r.changes() === null);
r.family.names.a = 'Ann';
r.family.history = { a: [[NOON - DAY, 1, 1, 5, 0], [NOON, 2, 2, 5, 0]], b: [[NOON, 3, 3, 5, 0]] };
r.touch();
check('the first save: the rest, and a part for each person and day', same((await save(r)).puts.map(([k]) => k),
  ['family', `history:a:${19_999}`, `history:a:${20_000}`, `history:b:${20_000}`]));
check('and then nothing', r.changes() === null);

r.family.history.a.push([NOON + 1000, 4, 4, 5, 0]);
r.touch();
const next = await save(r);
check('a new position writes its part alone', same(next.puts.map(([k]) => k), ['family', `history:a:${20_000}`]) && next.drops.length === 0
  && next.puts[1][1].length === 2);
check('the record itself holds no history', same((await store.get('family')).history, {}));

// The oldest day goes, and with it one person.
r.family.history = { a: r.family.history.a.slice(1) };
r.touch();
check('a save that fails is asked for again', (await save(r, false)).drops.length === 2 && r.changed);
check('and drops what went', same((await save(r)).drops, [`history:a:${19_999}`, `history:b:${20_000}`]));
check('from the store too', same(await store.keys('history:'), [`history:a:${20_000}`]));

const again = await FamilyRecords.load(store);
check('what a page finds again is what it had', same(again.family, r.family) && again.changes() === null);
again.touch();
check('and it writes no part it has', same(again.changes().puts.map(([k]) => k), ['family']));

// A page before this one kept the history in the record, and lacked what this one has added since.
await store.write([['family', { names: { a: 'Ann' }, history: { a: [[NOON + 2000, 5, 5, 5, 0], [NOON, 9, 9, 9, 0]], c: [[NOON, 6, 6, 5, 0]] } }]]);
const old = await FamilyRecords.load(store);
check('both ways of keeping it, in order, each time once', same(old.family.history.a.map(x => x[0]), [NOON, NOON + 1000, NOON + 2000])
  && old.family.history.c.length === 1 && Array.isArray(old.family.events));
old.touch();
await save(old);
check('and then in one way', same((await FamilyRecords.load(store)).family.history, old.family.history) && same((await store.get('family')).history, {}));

if (failed) process.exit(1);
console.log('keep.mjs: ok');
