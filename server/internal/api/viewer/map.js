// SPDX-License-Identifier: AGPL-3.0-or-later

// The viewer's map (API.md §11): the shared position, and how far off it may be, drawn by
// MapLibre GL JS from this server's coarse archive (API.md §13) in the apps' style. Every file
// comes from this server; nothing is asked of anyone else.

import { Map as MapLibre, Marker, NavigationControl, addProtocol } from './maplibre-gl.mjs';
import { ARCHIVE, viewerStyle, circle, zoomFor } from './mapstyle.js';

// The map in [el], or null where this server has no coarse archive or the browser can't draw
// one; the page shows the position as text either way.
export async function openMap(el, origin) {
  try {
    const head = await fetch(ARCHIVE, { headers: { Range: 'bytes=0-0' }, cache: 'no-store', referrerPolicy: 'no-referrer' });
    if (head.status !== 206 && head.status !== 200) {
      return null;
    }
    const style = await (await fetch('/assets/map-style.json', { referrerPolicy: 'no-referrer' })).json();
    addProtocol('pmtiles', new globalThis.pmtiles.Protocol().tile);
    return new SharedMap(el, viewerStyle(style, origin));
  } catch {
    return null;
  }
}

class SharedMap {
  constructor(el, style) {
    this.el = el;
    this.style = style;
    this.map = null;
    this.follow = true; // until the viewer moves the map themselves
  }

  // Shows [p], a `loc` payload, and keeps it in view unless the viewer has moved the map.
  show(p, initial) {
    const lon = p.lon / 1e7, lat = p.lat / 1e7;
    const acc = Number.isInteger(p.acc) && p.acc > 0 ? p.acc : 0;
    const area = circle(lon, lat, Math.max(acc, 1));
    if (!this.map) {
      this.el.hidden = false;
      this.map = new MapLibre({
        container: this.el, style: this.style, center: [lon, lat], zoom: zoomFor(acc), maxZoom: 17,
        attributionControl: { compact: true }, dragRotate: false, pitchWithRotate: false, touchPitch: false,
      });
      this.map.addControl(new NavigationControl({ showCompass: false }));
      this.map.on('dragstart', () => { this.follow = false; });
      this.map.on('load', () => {
        this.map.addSource('area', { type: 'geojson', data: this.area ?? area });
        this.map.addLayer({ id: 'area', type: 'fill', source: 'area', paint: { 'fill-color': '#2F6FDE', 'fill-opacity': 0.15 } });
        this.map.addLayer({ id: 'area_edge', type: 'line', source: 'area', paint: { 'line-color': '#2F6FDE', 'line-width': 1.5, 'line-opacity': 0.6 } });
      });
      const dot = document.createElement('div');
      dot.className = 'dot';
      this.marker = new Marker({ element: dot }).setLngLat([lon, lat]).addTo(this.map);
    } else {
      this.marker.setLngLat([lon, lat]);
      if (this.follow) {
        this.map.easeTo({ center: [lon, lat], duration: initial ? 0 : 600 });
      }
    }
    this.area = area;
    this.map.getSource('area')?.setData(area);
    this.marker.getElement().classList.toggle('approx', p.prec === 'approx');
  }

  hide() {
    this.el.hidden = true;
  }
}
