// SPDX-License-Identifier: AGPL-3.0-or-later

// What the viewer's map draws, apart from MapLibre itself: the apps' style, light or dark,
// adapted to the server's coarse archive, the circle of a position's accuracy, and the zoom to
// show it at.

export const ARCHIVE = '/tiles/coarse.pmtiles';

// The apps' two styles: the dark one while the browser asks for a dark page.
export const DARK = globalThis.matchMedia?.('(prefers-color-scheme: dark)');
export const styleFile = dark => (dark ? '/assets/map-style-dark.json' : '/assets/map-style.json');

// Restyles [map] when the browser's colour scheme changes, with load(dark), the adapted style.
// The map is built afresh rather than changed in place, so its 'style.load' handler draws the
// page's own layers over the new style.
export function followScheme(map, load) {
  DARK?.addEventListener('change', async () => {
    try {
      map.setStyle(await load(DARK.matches), { diff: false });
    } catch {
      // The map keeps the style it has.
    }
  });
}

// The style both apps draw with, adapted: it has no world map underneath, only the coarse
// archive in place of the family's region, and one weight of glyphs. The web map in kinfold-web
// reaches the archive at another path.
export function viewerStyle(style, origin, archive = ARCHIVE) {
  const s = structuredClone(style);
  const land = s.layers.find(l => l.id === 'region_earth')?.paint?.['fill-color'];
  delete s.sources.world;
  s.sources.region.url = `pmtiles://${origin}${archive}`;
  s.glyphs = `${origin}/assets/glyphs/{fontstack}/{range}.pbf`;
  s.layers = s.layers.filter(l => l.source !== 'world').map(l => {
    const out = { ...l };
    if (l.source === 'region' && l.minzoom === 7) {
      delete out.minzoom; // where the apps hand over from their world map
    }
    if (l.layout?.['text-font']) {
      out.layout = { ...l.layout, 'text-font': ['Noto Sans Regular'] };
    }
    if (l.type === 'background' && land) {
      out.paint = { ...l.paint, 'background-color': land };
    }
    return out;
  });
  return s;
}

// A circle of radius m metres around (lon, lat), as a GeoJSON polygon.
export function circle(lon, lat, m, steps = 64) {
  const R = 6371008.8;
  const d = m / R, la = lat * Math.PI / 180, lo = lon * Math.PI / 180;
  const ring = [];
  for (let i = 0; i <= steps; i++) {
    const b = 2 * Math.PI * i / steps;
    const la2 = Math.asin(Math.sin(la) * Math.cos(d) + Math.cos(la) * Math.sin(d) * Math.cos(b));
    const lo2 = lo + Math.atan2(Math.sin(b) * Math.sin(d) * Math.cos(la), Math.cos(d) - Math.sin(la) * Math.sin(la2));
    ring.push([lo2 * 180 / Math.PI, la2 * 180 / Math.PI]);
  }
  return { type: 'Feature', properties: {}, geometry: { type: 'Polygon', coordinates: [ring] } };
}

// Close enough to see the streets around an exact position; an approximate one shows its area.
export function zoomFor(acc) {
  if (acc > 2000) return 11;
  if (acc > 500) return 13;
  return 15;
}
