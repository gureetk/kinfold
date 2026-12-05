// SPDX-License-Identifier: AGPL-3.0-or-later

// Where the web map looks when it moves by itself (PROTOCOL.md §1.2). Its tiles come from the
// server, so the tiles it asks for show the server where the map is. When the map moves by itself,
// to follow the family or show one person, it shows whole blocks: the zoom-11 tiles that hold the
// positions, about 10 to 20 km across, fitted in the map and no closer. Every position inside a
// block makes the map ask for the same tiles, so the server learns the block, not the position.
// The person can still zoom in; the map then asks for what they look at.

/** The zoom whose tiles are the blocks. */
export const BLOCK_ZOOM = 11;

/** Web Mercator stops at this latitude. */
const MAX_LAT = 85.0511287798;

/** The block that holds [lon, lat] in degrees: its x and y among the tiles of BLOCK_ZOOM. */
export function blockOf([lon, lat]) {
  const n = 2 ** BLOCK_ZOOM;
  const r = Math.min(MAX_LAT, Math.max(-MAX_LAT, lat)) * Math.PI / 180;
  const x = Math.floor(((lon + 180) / 360 - Math.floor((lon + 180) / 360)) * n);
  const y = Math.floor((1 - Math.log(Math.tan(r) + 1 / Math.cos(r)) / Math.PI) / 2 * n);
  return [Math.min(n - 1, x), Math.min(n - 1, Math.max(0, y))];
}

/** The west, south, east and north edges of block [x, y], in degrees. */
export function blockEdges([x, y]) {
  const n = 2 ** BLOCK_ZOOM;
  const lon = i => i / n * 360 - 180;
  const lat = j => Math.atan(Math.sinh(Math.PI * (1 - 2 * j / n))) * 180 / Math.PI;
  return [lon(x), lat(y + 1), lon(x + 1), lat(y)];
}

/** [[west, south], [east, north]] around the blocks that hold coords ([lon, lat] in degrees); null for none. */
export function blockBounds(coords) {
  if (!coords.length) return null;
  let [w, s, e, n] = [Infinity, Infinity, -Infinity, -Infinity];
  for (const c of coords) {
    const [bw, bs, be, bn] = blockEdges(blockOf(c));
    w = Math.min(w, bw);
    s = Math.min(s, bs);
    e = Math.max(e, be);
    n = Math.max(n, bn);
  }
  return [[w, s], [e, n]];
}
