// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks blocks.mjs: positions in one block give the same view, the view holds each position, and
// a block is about 10 to 20 km across where families live.
// Run: node blocks_test.mjs (internal/webmap runs it when node is found).

import { BLOCK_ZOOM, blockOf, blockEdges, blockBounds } from './blocks.mjs';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what); } };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const inside = ([lon, lat], [[w, s], [e, n]]) => lon >= w && lon <= e && lat >= s && lat <= n;

// Two points in Vancouver a few hundred metres apart: the same block, so the same view.
const a = [-123.1207, 49.2827];
const b = [-123.1180, 49.2840];
check('one block', same(blockOf(a), blockOf(b)));
check('the same view', same(blockBounds([a]), blockBounds([b])));
check('the view holds the point', inside(a, blockBounds([a])) && inside(b, blockBounds([b])));

// The view is the block, and the block is about 10 to 20 km across in Vancouver.
const [[w, s], [e, n]] = blockBounds([a]);
const km = (e - w) * 111.32 * Math.cos(49.28 * Math.PI / 180);
check('about 10 to 20 km across', km > 10 && km < 20);
check('as tall as wide, in metres', Math.abs((n - s) * 111.32 - km) / km < 0.05);

// A point on the far side of the block's edge is in the next block.
const [bw] = blockEdges(blockOf(a));
check('the next block west', blockOf([bw - 1e-6, a[1]])[0] === blockOf(a)[0] - 1);

// Several people: the view covers each one's block, and no more than those.
const c = [-122.8490, 49.1913];
const both = blockBounds([a, c]);
check('both inside', inside(a, both) && inside(c, both));
const [cw, cs, ce, cn] = blockEdges(blockOf(c));
check('bounded by the blocks', both[1][0] === Math.max(ce, blockEdges(blockOf(a))[2]) && both[0][1] === Math.min(cs, blockEdges(blockOf(a))[1]));

// The edges of the world.
check('none', blockBounds([]) === null);
check('date line', same(blockOf([180, 0]), blockOf([-180, 0])));
check('far north', blockOf([0, 89.9])[1] === 0);
check('far south', blockOf([0, -89.9])[1] === 2 ** BLOCK_ZOOM - 1);

if (failed) {
  console.error(`${failed} failed`);
  process.exit(1);
}
console.log('blocks: ok');
