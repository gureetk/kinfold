// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks mapstyle.js: the apps' styles, light and dark, as the viewer adapts them, name nothing
// but the coarse archive and this server's glyphs; and an accuracy circle is the size it says.
// Run: node mapstyle_test.mjs (internal/api runs it when node is found).

import { readFileSync } from 'node:fs';
import { viewerStyle, circle, zoomFor, styleFile, ARCHIVE } from './mapstyle.js';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what); } };

const read = name => JSON.parse(readFileSync(new URL(name, import.meta.url), 'utf8'));
const light = read('./map-style.json');
const dark = read('./map-style-dark.json');
check('the dark style has the light one\'s layers, in its order',
  JSON.stringify(dark.layers.map(l => l.id)) === JSON.stringify(light.layers.map(l => l.id)));
check('a style for each scheme', styleFile(false) === '/assets/map-style.json' && styleFile(true) === '/assets/map-style-dark.json');

for (const [scheme, apps] of [['light', light], ['dark', dark]]) {
  const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', scheme, what); } };
  const s = viewerStyle(apps, 'https://family.example');
  check('one source, the coarse archive', JSON.stringify(Object.keys(s.sources)) === '["region"]' &&
    s.sources.region.url === 'pmtiles://https://family.example' + ARCHIVE);
  check('the glyphs are this server\'s', s.glyphs === 'https://family.example/assets/glyphs/{fontstack}/{range}.pbf');
  check('no layer draws the world map', s.layers.every(l => l.source !== 'world'));
  check('the region is drawn from zoom 0', s.layers.every(l => l.minzoom !== 7));
  check('every label in the one weight the server has', s.layers.filter(l => l.layout?.['text-font'])
    .every(l => JSON.stringify(l.layout['text-font']) === '["Noto Sans Regular"]'));
  check('labels are kept', s.layers.some(l => l.type === 'symbol'));
  check('land behind it all', s.layers[0].type === 'background' &&
    s.layers[0].paint['background-color'] === apps.layers.find(l => l.id === 'region_earth').paint['fill-color']);
  check('the apps\' style is left alone', apps.sources.world && apps.glyphs.startsWith('KINFOLD_GLYPHS'));
  // Nothing in the adapted style points anywhere but this server.
  const urls = JSON.stringify(s).match(/[a-z]+:\/\/[^"{]+/g) ?? [];
  check('no other host', urls.every(u => u === 'pmtiles://https://family.example/tiles/coarse.pmtiles' || u.startsWith('https://family.example/')));
}
const apps = light;

// A 1,000 m circle around Toronto: every point 1,000 m from the centre, within a metre.
const c = circle(-79.3832, 43.6532, 1000);
const ring = c.geometry.coordinates[0];
const dist = ([lo, la]) => {
  const R = 6371008.8, r = Math.PI / 180;
  const a = Math.sin((la - 43.6532) * r / 2) ** 2 + Math.cos(43.6532 * r) * Math.cos(la * r) * Math.sin((lo + 79.3832) * r / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(a));
};
check('another path to the archive, for the web map',
  viewerStyle(apps, 'https://map.example', '/api/tiles/coarse.pmtiles').sources.region.url === 'pmtiles://https://map.example/api/tiles/coarse.pmtiles');
check('a closed ring', ring.length === 65 && ring[0][0] === ring[64][0] && ring[0][1] === ring[64][1]);
check('of the right radius', ring.every(p => Math.abs(dist(p) - 1000) < 1));
check('closer for an exact position', zoomFor(15) > zoomFor(1000) && zoomFor(1000) > zoomFor(5000));

if (failed) {
  process.exit(1);
}
console.log('mapstyle.js: ok');
