#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
#
# A stand-in for the search add-on (API.md §13), a Photon instance, for test-with-server.sh: it
# answers Photon's GET /api with one street address, or none for the text "nowhere". The address's
# town says whether the search came with a position to search near ("Near 12.34,-56.78") or
# without one ("Anywhere"), so that a test can tell what the server passed on.
#
# Usage: fake-photon.py PORT
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


class Photon(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/api":
            self.send_error(404)
            return
        q = parse_qs(url.query)
        text = q.get("q", [""])[0]
        lat, lon = q.get("lat", [None])[0], q.get("lon", [None])[0]
        features = []
        if text != "nowhere":
            at = [float(lon or 0) + 0.001, float(lat or 0) + 0.001]
            town = f"Near {float(lat):.2f},{float(lon):.2f}" if lat is not None and lon is not None else "Anywhere"
            features.append({
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": at},
                "properties": {"housenumber": "12", "street": "Oak Avenue", "city": town, "state": "Test", "country": "Canada"},
            })
        body = json.dumps({"type": "FeatureCollection", "features": features}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", int(sys.argv[1])), Photon).serve_forever()
