// SPDX-License-Identifier: AGPL-3.0-or-later

// What the viewer's map draws, apart from MapLibre itself: the apps' style adapted to the
// server's coarse archive, the circle of a position's accuracy, and the zoom to show it at.

export const ARCHIVE = '/tiles/coarse.pmtiles';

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
