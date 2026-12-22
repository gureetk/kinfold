// SPDX-License-Identifier: AGPL-3.0-or-later

// The web map's keys in a real browser. Node can't show whether a browser keeps them: Chromium
// returned null for a structured clone of a non-extractable X-Wing CryptoKey, and for an
// IndexedDB record that held one, where Node keeps both. So this opens browser_page.mjs in Chrome
// or Chromium, headless, twice on the same profile: the first launch makes the browser's X-Wing
// key the way the web map does, keeps the device record in IndexedDB and reads it back after
// reopening the database; the second, a real restart, reads it back again. Each time, what is
// sealed to the key as read back must open. The first launch also checks how the page saves and how
// its lists change (browser_page.mjs).
//
// It needs nothing but Node and the browser: a static server on 127.0.0.1, which browsers count as
// a secure context, and the DevTools pipe, only to close the browser cleanly.
//
// Run: node testdata/browser.mjs (from server/internal/webmap). The browser is KINFOLD_CHROME, or
// the first of google-chrome, google-chrome-stable, chromium and chromium-browser on the PATH.
// Without one this skips, and so does a browser without X-Wing after its other checks, unless
// KINFOLD_REQUIRE_XWING=1, as CI sets, which makes either a failure.

import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

const REQUIRE_XWING = process.env.KINFOLD_REQUIRE_XWING === '1';
const PHASE_TIMEOUT = 90_000;
/** server/internal/webmap: the page's modules are under static/, this test's under testdata/. */
const ROOT = new URL('../', import.meta.url);

function findBrowser() {
  if (process.env.KINFOLD_CHROME) return process.env.KINFOLD_CHROME;
  for (const name of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
    for (const dir of (process.env.PATH ?? '').split(delimiter)) {
      if (dir && existsSync(join(dir, name))) return join(dir, name);
    }
  }
  return null;
}

const PAGE = `<!doctype html>
<meta charset="utf-8">
<title>Web map keys</title>
<script type="module">
const phase = Number(new URLSearchParams(location.search).get('phase'));
let result;
try {
  result = await (await import('/testdata/browser_page.mjs')).run(phase);
} catch (e) {
  result = { phase, ok: false, failures: ['the page did not load: ' + (e?.stack ?? e)] };
}
await fetch('/result', { method: 'POST', body: JSON.stringify(result) });
</script>
`;

/** Serves the page, the web map's modules and this test's, and takes each launch's result. */
function serve() {
  let deliver = null;
  const server = createServer(async (req, res) => {
    const path = new URL(req.url, 'http://127.0.0.1').pathname;
    if (req.method === 'POST' && path === '/result') {
      let body = '';
      for await (const chunk of req) body += chunk;
      res.writeHead(204).end();
      deliver?.(JSON.parse(body));
      return;
    }
    if (req.method === 'GET' && path === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }).end(PAGE);
      return;
    }
    if (req.method === 'GET' && /^\/(static|testdata)\/[a-z_]+\.mjs$/.test(path)) {
      try {
        const src = await readFile(new URL('.' + path, ROOT));
        res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' }).end(src);
        return;
      } catch { /* not there */ }
    }
    res.writeHead(404).end();
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({
    server,
    port: server.address().port,
    next: () => new Promise(r => { deliver = r; }),
  })));
}

/** One launch of the browser on profile, until the page answers: its result. The browser is closed after. */
async function launch(browser, profile, url, result) {
  const child = spawn(browser, [
    '--headless', `--user-data-dir=${profile}`, '--remote-debugging-pipe',
    // The page is this test's own, on 127.0.0.1; GitHub's runners and containers have no sandbox to give it.
    '--no-sandbox',
    '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-component-update',
    url,
  ], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });
  let log = '';
  child.stderr.on('data', b => { log = (log + b).slice(-8000); });
  child.stdio[4].on('data', () => {}); // the DevTools answers, unread
  const exited = new Promise(resolve => child.once('exit', code => resolve(code)));
  let timer;
  try {
    return await Promise.race([
      result,
      exited.then(code => { throw new Error(`the browser exited (${code}) before the page answered:\n${log}`); }),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`the page didn't answer in time:\n${log}`)), PHASE_TIMEOUT); }),
    ]);
  } finally {
    clearTimeout(timer);
    // Browser.close shuts the browser down as a person closing it would, so that the next launch
    // finds what it wrote; a browser that doesn't go in time is killed.
    if (child.exitCode === null) {
      child.stdio[3].write(JSON.stringify({ id: 1, method: 'Browser.close' }) + '\0');
      const killer = setTimeout(() => child.kill('SIGKILL'), 15_000);
      await exited;
      clearTimeout(killer);
    }
  }
}

const browser = findBrowser();
if (!browser) {
  if (REQUIRE_XWING) {
    console.error('FAIL no Chrome or Chromium found (KINFOLD_REQUIRE_XWING=1): set KINFOLD_CHROME');
    process.exit(1);
  }
  console.log('browser.mjs: no Chrome or Chromium found, so nothing was checked');
  process.exit(0);
}

const { server, port, next } = await serve();
const profile = await mkdtemp(join(tmpdir(), 'kinfold-browser-'));
let failed = 0;
try {
  const results = [];
  for (const phase of [1, 2]) {
    const r = await launch(browser, profile, `http://127.0.0.1:${port}/?phase=${phase}`, next());
    results.push(r);
    for (const f of r.failures ?? []) {
      failed++;
      console.error(`FAIL launch ${phase}: ${f}`);
    }
  }
  const [first] = results;
  console.log(`browser.mjs: ${first.ua}; X-Wing: ${first.xwing ? first.status : 'none'}` +
    (first.xwing ? `; a non-extractable X-Wing key survives a structured clone: ${first.clonesXWingKey ? 'yes' : 'no'}` : ''));
  if (first.status !== 'ready') {
    if (REQUIRE_XWING) {
      failed++;
      console.error(`FAIL this browser's X-Wing is ${first.xwing ? first.status : 'missing'} (KINFOLD_REQUIRE_XWING=1)`);
    } else {
      console.log('browser.mjs: this browser has no X-Wing that passes the self-test, so only its classical keys were checked');
    }
  }
} catch (e) {
  failed++;
  console.error('FAIL', e.message);
} finally {
  server.close();
  await rm(profile, { recursive: true, force: true });
}

if (failed) process.exit(1);
console.log('browser.mjs: ok');
