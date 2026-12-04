# SPDX-License-Identifier: AGPL-3.0-or-later
"""The share viewer's map files that come from elsewhere, fetched, checked and kept here.

usage: python3 -I vendor.py [--check]

- MapLibre GL JS and PMTiles, from npm: each package pinned by version and its tarball checked
  against the SHA-512 npm publishes for it (its `integrity`). PMTiles' license isn't in its
  package, so it comes from its repository at a pinned commit, checked by SHA-256.
- The map styles, light and dark, and the Noto Sans Regular glyphs, copied from apps/maps/assets,
  which both apps draw with; the viewer adapts a style to the server's coarse archive as it loads
  it.

Run from anywhere; it writes next to itself. With --check it writes nothing and fails if a kept
file differs from its source. Python's standard library only.
"""
import base64
import hashlib
import io
import os
import sys
import tarfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
MAPS = os.path.join(HERE, "..", "..", "..", "..", "apps", "maps", "assets")

# (package, version, npm integrity, {path in the tarball: file kept here})
PACKAGES = [
    ("maplibre-gl", "6.20.0",
     "sha512-7manvqXeNoN0mKRzenYDopkb3VW9j7iag45RvopkOVFZ7c+La7CBWtK8eBS5bKrI6NyxqAIxPxIG1PMcotcY1w==",
     {"package/dist/maplibre-gl.mjs": "maplibre-gl.mjs",
      "package/dist/maplibre-gl-worker.mjs": "maplibre-gl-worker.mjs",
      "package/dist/maplibre-gl.css": "maplibre-gl.css",
      "package/LICENSE.txt": "maplibre-gl.LICENSE.txt"}),
    ("pmtiles", "4.5.0",
     "sha512-CBeD4SoUluFziGdy/8k7FOjQxQy486n+929W/tWophauvMICpkZ26vGBWhDt/6b1FZQWNaf4jFdT/5+q0Wii5w==",
     {"package/dist/pmtiles.js": "pmtiles.js"}),
]

# (URL, SHA-256, file kept here)
FILES = [
    ("https://raw.githubusercontent.com/protomaps/PMTiles/7f60940615abeb7f8ea0a655732b220cfa352c26/LICENSE",
     "0371c38f338835f7fc13ed71176f3d92144e22c8b736a31cced57adbbeb647b3", "pmtiles.LICENSE.txt"),
]

# Copied from apps/maps/assets: (path there, path here)
COPIED = [("style.json", "map-style.json"), ("style-dark.json", "map-style-dark.json"),
          ("glyphs/OFL.txt", "glyphs/OFL.txt")] + [
    (f"glyphs/Noto Sans Regular/{r}.pbf", f"glyphs/Noto Sans Regular/{r}.pbf")
    for r in ("0-255", "256-511", "512-767", "768-1023", "1024-1279", "8192-8447")
]


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


def wanted():
    """Every kept file's path here and the bytes it should hold."""
    out = {}
    for name, version, integrity, files in PACKAGES:
        tgz = fetch(f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz")
        got = "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode()
        if got != integrity:
            raise SystemExit(f"{name} {version}: the tarball's SHA-512 is {got}, not {integrity}")
        with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as t:
            for inside, here in files.items():
                out[here] = t.extractfile(inside).read()
    for url, sha256, here in FILES:
        b = fetch(url)
        if hashlib.sha256(b).hexdigest() != sha256:
            raise SystemExit(f"{url}: not the pinned file")
        out[here] = b
    for there, here in COPIED:
        with open(os.path.join(MAPS, there), "rb") as f:
            out[here] = f.read()
    return out


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        raise SystemExit("usage: python3 -I vendor.py [--check]")
    bad = []
    for here, b in wanted().items():
        path = os.path.join(HERE, here)
        if check:
            try:
                with open(path, "rb") as f:
                    same = f.read() == b
            except FileNotFoundError:
                same = False
            if not same:
                bad.append(here)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(b)
    if bad:
        raise SystemExit("differs from its source: " + ", ".join(bad) + " (run vendor.py)")
    print("checked" if check else "written")


if __name__ == "__main__":
    main()
