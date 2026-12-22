// SPDX-License-Identifier: AGPL-3.0-or-later

// Making the page's elements, and changing what is on the page into what it should be now.

/** An element: attributes, `class` and `onclick` and the like among them, then its children. A string is text, never markup. */
export function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e[k] = v; // a property, so that fill can move it to the element that stays
    else e.setAttribute(k, v);
  }
  for (const c of children.flat()) if (shown(c)) e.append(c instanceof Node ? c : String(c));
  return e;
}

const shown = c => c !== null && c !== undefined && c !== false;

/** What a child is known by among its siblings: its tag, and its data-key if it has one. */
const nameOf = n => (n instanceof Element ? `${n.localName} ${n.dataset?.key ?? ''}` : '#text');

/**
 * Makes parent's children what next says, by changing those that are there and adding or removing
 * only what came or went. So what someone clicks on, has the focus on or has read out to them stays
 * while the words around it change. Rows that come and go need a data-key each, or the next row's
 * element becomes theirs.
 */
export function fill(parent, ...next) {
  const wanted = next.flat().filter(shown).map(c => (c instanceof Node ? c : document.createTextNode(String(c))));
  const there = new Map();
  for (const n of parent.childNodes) {
    const name = nameOf(n);
    if (there.has(name)) there.get(name).push(n); else there.set(name, [n]);
  }
  const all = wanted.map(n => {
    const old = there.get(nameOf(n))?.shift();
    if (!old) return n;
    become(old, n);
    return old;
  });
  for (const left of there.values()) for (const n of left) n.remove();
  all.forEach((n, i) => {
    if (parent.childNodes[i] !== n) parent.insertBefore(n, parent.childNodes[i] ?? null);
  });
}

/** Makes old, an element or text on the page, like n, which was just made. */
function become(old, n) {
  if (!(old instanceof Element)) {
    if (old.data !== n.data) old.data = n.data;
    return;
  }
  for (const { name } of [...old.attributes]) if (!n.hasAttribute(name)) old.removeAttribute(name);
  for (const { name, value } of n.attributes) if (old.getAttribute(name) !== value) old.setAttribute(name, value);
  old.onclick = n.onclick;
  fill(old, ...n.childNodes);
}
