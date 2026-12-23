// SPDX-License-Identifier: AGPL-3.0-or-later

// The web map's map: the family's places, each person's last position, and one person's path,
// drawn by MapLibre GL JS from the server's coarse archive (API.md §13) in the apps' style. Its
// tiles come from the server as the map moves, so the server learns roughly where the map is
// looking; it never sees a position. When the map moves by itself it shows whole blocks
// (blocks.mjs), so the tiles say which block someone is in, not where in it. Every file comes
// from this page's own host.

import { Map as MapLibre, Marker, NavigationControl, addProtocol } from './maplibre-gl.mjs';
import { DARK, styleFile, followScheme, viewerStyle, circle } from './mapstyle.js';
import { blockBounds } from './blocks.mjs';

export const ARCHIVE = '/api/tiles/coarse.pmtiles';
const BLUE = '#2F6FDE';
const GREY = '#8A8F98';
const EMPTY = { type: 'FeatureCollection', features: [] };

const LIMIT = 30_000;

/** The map in el, or null where the server says it has no coarse archive. Anything else that keeps it from opening is thrown. */
export async function openFamilyMap(el, onPick) {
  const head = await fetch(ARCHIVE, { headers: { Range: 'bytes=0-0' }, cache: 'no-store', signal: AbortSignal.timeout(LIMIT) });
  if (head.status === 404) return null;
  if (!head.ok) throw new Error(`the map's archive answers ${head.status}`);
  const load = async dark => {
    const style = await fetch(styleFile(dark), { signal: AbortSignal.timeout(LIMIT) });
    if (!style.ok) throw new Error(`the map's style answers ${style.status}`);
    return viewerStyle(await style.json(), location.origin, ARCHIVE);
  };
  const style = await load(DARK?.matches);
  addProtocol('pmtiles', new globalThis.pmtiles.Protocol().tile);
  return new FamilyMap(el, style, load, onPick);
}

const deg = e7 => e7 / 1e7;

/** Where to draw someone: an SOS's exact position while it is newer than their last one. */
export function whereOf(p) {
  if (p.sos && p.sos.lat !== null && (!p.seen || p.sos.ts >= p.seen.ts)) return { lat: p.sos.lat, lon: p.sos.lon, acc: p.sos.acc, approx: false };
  return p.seen;
}

/** Initials for a marker: the first letter of the first two words of a name. */
export function initials(name) {
  const words = (name ?? '').trim().split(/\s+/).filter(Boolean);
  return words.slice(0, 2).map(w => [...w][0].toUpperCase()).join('') || '?';
}

class FamilyMap {
  constructor(el, style, load, onPick) {
    this.markers = new Map();
    // The map follows the family, fitting everyone in as positions arrive, until the person moves it.
    this.follow = true;
    this.lastFit = '';
    this.data = { places: EMPTY, areas: EMPTY, path: EMPTY };
    this.map = new MapLibre({
      container: el, style, center: [0, 20], zoom: 1.5, maxZoom: 17, attributionControl: { compact: true },
      dragRotate: false, pitchWithRotate: false, touchPitch: false,
    });
    this.map.addControl(new NavigationControl({ showCompass: false }));
    this.onPick = onPick;
    this.map.on('movestart', e => {
      if (e.originalEvent) this.follow = false;
    });
    // A banner coming or going changes the map's size: everyone stays in view while it follows.
    this.map.on('resize', () => {
      if (this.follow && this.lastCoords) this.fit(this.lastCoords);
    });
    followScheme(this.map, load);
    // Each time a style loads, the first and after the colour scheme changes.
    this.map.on('style.load', () => {
      const m = this.map;
      const dark = DARK?.matches;
      m.addSource('places', { type: 'geojson', data: this.data.places });
      m.addSource('areas', { type: 'geojson', data: this.data.areas });
      m.addSource('path', { type: 'geojson', data: this.data.path });
      m.addLayer({ id: 'places', type: 'fill', source: 'places', paint: { 'fill-color': '#1E8A5A', 'fill-opacity': 0.12 } });
      m.addLayer({ id: 'places_edge', type: 'line', source: 'places', paint: { 'line-color': '#1E8A5A', 'line-width': 1.5 } });
      m.addLayer({
        id: 'places_name', type: 'symbol', source: 'places',
        // Below the centre, where a person's dot may be.
        layout: { 'text-field': ['get', 'name'], 'text-font': ['Noto Sans Regular'], 'text-size': 12, 'text-anchor': 'top', 'text-offset': [0, 1.6] },
        paint: { 'text-color': dark ? '#8FD6B1' : '#145C3C', 'text-halo-color': dark ? '#15171A' : '#fff', 'text-halo-width': 1.5 },
      });
      m.addLayer({ id: 'areas', type: 'fill', source: 'areas', paint: { 'fill-color': ['get', 'color'], 'fill-opacity': 0.12 } });
      m.addLayer({
        id: 'path', type: 'line', source: 'path', filter: ['==', ['geometry-type'], 'LineString'],
        paint: { 'line-color': BLUE, 'line-width': 3, 'line-opacity': 0.8 },
      });
      m.addLayer({
        id: 'path_points', type: 'circle', source: 'path', filter: ['==', ['geometry-type'], 'Point'],
        paint: { 'circle-radius': 3, 'circle-color': ['case', ['get', 'approx'], GREY, BLUE], 'circle-stroke-color': '#fff', 'circle-stroke-width': 1 },
      });
      this.loaded = true;
      this.push();
    });
  }

  push() {
    if (!this.loaded) return;
    for (const k of ['places', 'areas', 'path']) this.map.getSource(k)?.setData(this.data[k]);
  }

  /** Places: [{ name, lat, lon, r }] in 10⁻⁷ degrees and metres. */
  places(list) {
    this.data.places = {
      type: 'FeatureCollection',
      features: list.map(p => ({ ...circle(deg(p.lon), deg(p.lat), p.r), properties: { name: p.name } })),
    };
    this.push();
  }

  /** People: [{ account, name, color, seen }] with a position. Each is a dot, with its accuracy around it. */
  people(list, selected) {
    const keep = new Set();
    const areas = [];
    const all = [];
    for (const p of list) {
      const w = whereOf(p);
      if (!w) continue;
      keep.add(p.account);
      const at = [deg(w.lon), deg(w.lat)];
      all.push(at);
      let mk = this.markers.get(p.account);
      if (!mk) {
        const el = document.createElement('button');
        el.type = 'button';
        el.className = 'person-dot';
        el.addEventListener('click', ev => {
          ev.stopPropagation();
          this.onPick(p.account);
        });
        mk = new Marker({ element: el }).setLngLat(at).addTo(this.map);
        this.markers.set(p.account, mk);
      }
      mk.setLngLat(at);
      const el = mk.getElement();
      el.textContent = initials(p.name);
      el.setAttribute('aria-label', `${p.name ?? 'Someone'} on the map`);
      el.style.background = w.approx ? GREY : p.color ?? BLUE;
      el.classList.toggle('selected', p.account === selected);
      el.classList.toggle('sos', !!p.sos);
      if (w.acc > 0) areas.push({ ...circle(at[0], at[1], w.acc), properties: { color: w.approx ? GREY : p.color ?? BLUE } });
    }
    for (const [k, mk] of this.markers) {
      if (!keep.has(k)) {
        mk.remove();
        this.markers.delete(k);
      }
    }
    this.data.areas = { type: 'FeatureCollection', features: areas };
    this.push();
    if (this.follow && !selected) this.fitOnce(all);
  }

  /** Fits coords in, unless they are the ones it last fitted. */
  fitOnce(coords) {
    const key = coords.map(c => c.join(',')).join(';');
    if (!coords.length || key === this.lastFit) return;
    this.lastFit = key;
    this.lastCoords = coords;
    this.fit(coords);
  }

  /** Back to the whole family, followed again until the person moves the map. */
  overview() {
    this.follow = true;
    this.lastFit = '';
  }

  /** One person: fits their path and position ([lon, lat] in degrees) in, and stops following. */
  focus(coords) {
    this.follow = false;
    this.fit(coords);
  }

  /** One person's path: [[ts, lat, lon, acc, approx], …], or null to clear it. */
  path(points) {
    if (!points?.length) {
      this.data.path = EMPTY;
      this.push();
      return;
    }
    const coords = points.map(x => [deg(x[2]), deg(x[1])]);
    this.data.path = {
      type: 'FeatureCollection',
      features: [
        { type: 'Feature', properties: {}, geometry: { type: 'LineString', coordinates: coords } },
        ...points.map((x, i) => ({ type: 'Feature', properties: { approx: !!x[4] }, geometry: { type: 'Point', coordinates: coords[i] } })),
      ],
    };
    this.push();
    this.fit(coords);
  }

  /**
   * Brings coordinates into view: the blocks that hold them, fitted in, so that the tiles asked
   * for are the same wherever in its block each one is (PROTOCOL.md §1.2).
   */
  fit(coords) {
    const b = blockBounds(coords);
    if (b) this.map.fitBounds(b, { padding: 40, duration: 400 });
  }

  /** Shows the block that holds one position, and stops following. */
  show(lat, lon) {
    this.follow = false;
    this.fit([[deg(lon), deg(lat)]]);
  }

  resize() { this.map.resize(); }
}
