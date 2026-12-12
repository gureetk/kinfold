// SPDX-License-Identifier: AGPL-3.0-or-later

// The web map's device code in Node, for core/src/jvmTest's WebMapServerTest: a browser that a
// phone running the core links and then shares with, through `kinfold-web map` in front of a
// real server. It writes one JSON line per event on stdout and takes one command per line on
// stdin: "renew" (a new key, published in every family), "catch_up" and "remove". "open" and
// "renewed" carry the X-Wing half of the browser's current key, empty in a Node without X-Wing.
//
// Usage: node peer.mjs URL [NAME]   (URL is kinfold-web map's address)

import * as readline from 'node:readline';
import { Api, Linking, WebDevice } from '../static/device.mjs';
import { MemoryStore } from '../static/store.mjs';
import { b64uEncode } from '../static/kinfold.mjs';

const [base, name = 'Kitchen laptop'] = process.argv.slice(2);
if (!base) {
  console.error('usage: node peer.mjs URL [NAME]');
  process.exit(2);
}

const say = event => process.stdout.write(JSON.stringify(event, (_, v) => {
  if (v instanceof Uint8Array) return b64uEncode(v);
  if (typeof v === 'bigint') return Number(v);
  return v;
}) + '\n');

// Node sends no Origin of its own; kinfold-web checks it as a browser sends it.
const origin = new URL(base).origin;
class Socket extends WebSocket {
  constructor(url) { super(url, { headers: { Origin: origin } }); }
}
const api = new Api(new URL('/api', base).href, { headers: { Origin: origin }, WebSocket: Socket });
const store = new MemoryStore();

const linking = await Linking.start(api, store);
say({ event: 'code', code: linking.code });
if (!await linking.offer()) throw new Error('no offer');
const digits = await linking.request(name);
if (!digits) throw new Error('no nonce');
say({ event: 'digits', digits });
const device = await linking.finish();
if (!device) throw new Error('no response');

device.listeners.onDelivery = d => say({ event: 'delivery', circle: d.circleId, kind: d.kind, payload: d.payload, sender: d.sender });
device.listeners.onObject = o => say({ event: 'object', circle: o.circleId, object: o.objectId, payload: o.payload });
device.listeners.onRefused = r => say({ event: 'refused', ...r });
let streaming = false;
device.listeners.onChange = () => {
  if (device.streamState === 'open' && !streaming) {
    streaming = true;
    say({ event: 'stream' });
  }
};
await device.open();
const current = () => device.rec.deks.find(k => k.retiredAt === null);
const pqPub = () => current().pq?.pub ?? new Uint8Array(0);
say({ event: 'open', device: device.deviceId, account: device.accountId, circles: device.activeCircles().map(c => c.id), pq: pqPub() });
device.runStream();

const commands = {
  async renew() {
    await device.renewKey(true);
    say({ event: 'renewed', key: current().pub, pq: pqPub() });
  },
  async catch_up() {
    await device.catchUp();
    say({ event: 'caught_up' });
  },
  async remove() {
    await device.remove();
    say({ event: 'removed', left: (await store.keys()).length });
    process.exit(0);
  },
};

for await (const line of readline.createInterface({ input: process.stdin })) {
  const run = commands[line.trim()];
  if (!run) {
    say({ event: 'error', message: 'unknown command' });
    continue;
  }
  try {
    await run();
  } catch (e) {
    say({ event: 'error', message: e.message });
  }
}
device.stopStream();
