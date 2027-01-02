// Browser half of the monkey tester. Start it through monkey_ui.py, which starts a safe server first.
// Needs Node 22 or later and an installed Chrome, Edge or Chromium. No npm packages.
//
// It uses the real page in a headless browser with an empty temporary profile: real mouse clicks
// and key presses, chosen by a seeded generator. It fails on script errors, requests that leave
// this computer, text from a scan that runs as code, and controls without a name.
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const args = Object.fromEntries(process.argv.slice(2).join(' ').split('--').filter(Boolean).map(p => { const [k, ...v] = p.trim().split(' '); return [k, v.join(' ')]; }));
const url = args.url, seed = Number(args.seed || 64), steps = Number(args.steps || 300), seconds = Number(args.seconds || 50), out = args.out;
const origin = new URL(url).origin;
const sleep = ms => new Promise(r => setTimeout(r, ms));

let state = seed >>> 0;
const rnd = () => { state = (state + 0x6D2B79F5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = list => list[Math.floor(rnd() * list.length)];
const SIZES = [[375, 812], [768, 1024], [1280, 860], [1920, 1080]];
const ODD = ['', ' ', '1234', '0', '-1', '99999999999', '<img src=x onerror="window.pwned=1">', '"><svg onload="window.pwned=1">', "'; 'x", '..\\..\\x', '\u202e\u{1F600}', 'A'.repeat(3000), 'https://evil.example/v1', '*'];

const browsers = process.env.PCST_QA_BROWSER ? [process.env.PCST_QA_BROWSER] : [
  ...['PROGRAMFILES', 'PROGRAMFILES(X86)', 'LOCALAPPDATA'].filter(k => process.env[k]).flatMap(k => ['Google\\Chrome\\Application\\chrome.exe', 'Microsoft\\Edge\\Application\\msedge.exe'].map(p => join(process.env[k], p))),
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge'];
const exe = browsers.find(existsSync);
if (!exe) { console.log('SKIP no Chrome, Edge or Chromium found'); process.exit(3); }

const profile = mkdtempSync(join(tmpdir(), 'PCST monkey browser '));
const browser = spawn(exe, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
  '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-extensions', '--mute-audio', 'about:blank'], { stdio: 'ignore' });
const problems = [], actions = [];
let socket, session, id = 0, reloading = false, offline = false;
const waiting = new Map();
const send = (method, params = {}, sessionId = session) => new Promise((resolve, reject) => {
  const n = ++id; waiting.set(n, { resolve, reject, method });
  socket.send(JSON.stringify({ id: n, method, params, sessionId }));
  setTimeout(() => { if (waiting.delete(n)) reject(new Error(`the page did not answer ${method} for 20 seconds`)); }, 20000).unref();
});
const problem = (kind, text) => { if (!problems.some(p => p.kind === kind && p.text === text)) problems.push({ kind, text, step: actions.length, action: actions.at(-1) }); };

function onEvent({ method, params }) {
  if (method === 'Runtime.exceptionThrown') {
    const d = params.exceptionDetails; problem('script error', `${d.exception?.description || d.text} (line ${d.lineNumber + 1})`);
  } else if (method === 'Page.javascriptDialogOpening') {
    send('Page.handleJavaScriptDialog', { accept: rnd() < 0.5, promptText: pick(ODD).slice(0, 50) }).catch(() => {});
  } else if (method === 'Network.requestWillBeSent') {
    const u = params.request.url;
    if (!u.startsWith(origin + '/') && !/^(data|blob|about|mailto):/.test(u)) problem('request leaves this computer', u.slice(0, 200));
  } else if (method === 'Inspector.targetCrashed') problem('crash', 'the page crashed');
}
const evaluate = async (expression) => {
  const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
};

// Stop is left out, for clicks and for keys, because it ends the server; monkey_ui.py tests it at the end.
const IS_STOP = `(e => e.id === 'stop' || /shutdown|stopServer/i.test(e.getAttribute('onclick') || ''))`;
// Runs in the page.
const FIND = `(() => {
  const all = [...document.querySelectorAll('button,a[href],input,select,textarea,summary,[onclick],[tabindex="0"]')];
  const seen = all.filter(e => !e.disabled && e.checkVisibility?.({ visibilityProperty: true, opacityProperty: true }) !== false && e.getClientRects().length && !${IS_STOP}(e));
  window.__found = seen;
  return seen.map(e => ({ tag: e.tagName, type: e.type || '', text: (e.innerText || e.value || e.getAttribute('aria-label') || e.id || '').trim().slice(0, 50), id: e.id }));
})()`;
const NAMELESS = `(() => {
  const bad = [];
  for (const e of document.querySelectorAll('button,a[href],input:not([type=hidden]),select,textarea,[role=button],[role=tab]')) {
    if (!e.getClientRects().length) continue;
    const label = e.getAttribute('aria-label') || (e.getAttribute('aria-labelledby') && document.getElementById(e.getAttribute('aria-labelledby'))?.innerText) || e.labels?.[0]?.textContent || e.title || e.placeholder || (/^(BUTTON|A)$/.test(e.tagName) || e.getAttribute('role') ? e.textContent : '');
    if (!label || !label.trim()) bad.push(e.outerHTML.slice(0, 140));
  }
  return bad;
})()`;
// Text that is hard to read: WCAG 2.1 AA, 4.5 to 1, or 3 to 1 for large text. Text on a gradient or picture is skipped.
const CONTRAST = `(() => {
  const g = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const rgba = c => { g.clearRect(0, 0, 1, 1); g.fillStyle = c; g.fillRect(0, 0, 1, 1); const d = g.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const over = (a, b) => [0, 1, 2].map(i => a[i] * a[3] + b[i] * (1 - a[3]));
  const lum = c => { const [r, g, b] = c.map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const bad = new Map();
  for (const e of document.querySelectorAll('body *')) {
    if (![...e.childNodes].some(n => n.nodeType === 3 && /[a-z0-9]/i.test(n.data)) || !e.getClientRects().length || e.disabled || e.closest('[aria-disabled=true],[disabled],option,script,style')) continue;
    const s = getComputedStyle(e), layers = []; let opacity = 1, skip = s.visibility !== 'visible' || s.color === 'rgba(0, 0, 0, 0)';
    for (let n = e; n && !skip; n = n.parentElement) {
      const c = getComputedStyle(n); opacity *= c.opacity; if (c.backgroundImage !== 'none') skip = true;
      const b = rgba(c.backgroundColor); if (b[3]) layers.push(b); if (b[3] === 1) break;
    }
    if (skip || opacity < 0.05) continue;
    const back = layers.reverse().reduce((under, l) => over(l, under), [255, 255, 255]), ink = rgba(s.color); ink[3] *= opacity;
    const a = lum(over(ink, back)), b = lum(back), ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    const size = parseFloat(s.fontSize), large = size >= 24 || (size >= 18.66 && s.fontWeight >= 700);
    if (ratio < (large ? 3 : 4.5) - 0.01) { const k = s.color + ' on ' + back.map(Math.round); if (!bad.has(k)) bad.set(k, ratio.toFixed(2) + ' to 1, ' + k + ': ' + e.tagName + '.' + e.className + ' ' + e.textContent.trim().slice(0, 40)); }
  }
  return [...bad.values()];
})()`;
const LAYOUT = `(() => { const d = document.documentElement; return d.scrollWidth - d.clientWidth; })()`;

async function mouse(x, y, clicks) {
  await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
  for (let n = 1; n <= clicks; n++) for (const type of ['mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: n });
}
async function key(k, modifiers = 0) {
  const text = k === 'Enter' ? '\r' : k === ' ' ? ' ' : undefined;
  const code = { Enter: 13, ' ': 32, Escape: 27, Tab: 9, ArrowRight: 39, ArrowLeft: 37, Home: 36, End: 35 }[k];
  await send('Input.dispatchKeyEvent', { type: 'keyDown', key: k, text, modifiers, windowsVirtualKeyCode: code });
  await send('Input.dispatchKeyEvent', { type: 'keyUp', key: k, modifiers, windowsVirtualKeyCode: code });
}
async function load() {
  await send('Page.navigate', { url });
  for (let n = 0; n < 200; n++) { await sleep(50); if (await evaluate('document.readyState').catch(() => '') === 'complete') return; }
  throw new Error('the page did not load in 10 seconds');
}

async function step() {
  const p = rnd();
  if (p < 0.70) {
    const found = await evaluate(FIND); if (!found.length) throw new Error('nothing on the page can be clicked');
    const n = Math.floor(rnd() * found.length), e = found[n], clicks = rnd() < 0.15 ? 6 : 1;
    actions.push({ do: 'use', ...e, clicks });
    const at = await evaluate(`(() => { const e = window.__found[${n}]; if (!e.isConnected) return null; e.scrollIntoView({ block: 'center', behavior: 'instant' }); const r = e.getClientRects()[0]; return r ? { x: r.left + r.width / 2, y: r.top + r.height / 2 } : null; })()`);
    if (!at) return;
    await mouse(at.x, at.y, clicks);
    if (/^(INPUT|TEXTAREA)$/.test(e.tag) && !/checkbox|radio|file|button/.test(e.type)) { const text = pick(ODD); actions.at(-1).typed = text.slice(0, 60); await send('Input.insertText', { text }); if (rnd() < 0.3) await key('Enter'); }
  } else if (p < 0.85) {
    const k = pick(['Escape', 'Tab', 'Tab', 'Enter', ' ', 'ArrowRight', 'ArrowLeft', 'Home', 'End']); actions.push({ do: 'key', key: k }); const modifiers = k === 'Tab' && rnd() < 0.3 ? 8 : 0;
    if ((k === 'Enter' || k === ' ') && await evaluate(`${IS_STOP}(document.activeElement || document.body)`)) actions.at(-1).skipped = 'Stop has the focus';
    else await key(k, modifiers);
  } else if (p < 0.90) {
    const [width, height] = pick(SIZES); actions.push({ do: 'resize', width, height });
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  } else if (p < 0.93) { actions.push({ do: 'reload' }); if (!offline) await load(); }
  else if (p < 0.96) { offline = !offline; actions.push({ do: offline ? 'server unreachable' : 'server back' }); await send('Network.emulateNetworkConditions', { offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }); }
  else if (p < 0.98) { actions.push({ do: 'back' }); await evaluate('history.back()').catch(() => {}); await sleep(200); if (await evaluate('location.origin').catch(() => '') !== origin) { if (offline) { offline = false; await send('Network.emulateNetworkConditions', { offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }); } await load(); } }
  else { const dark = rnd() < 0.5; actions.push({ do: 'color scheme', dark }); await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }, { name: 'prefers-reduced-motion', value: dark ? 'reduce' : 'no-preference' }] }); }
  await sleep(rnd() < 0.3 ? 250 : 30);
}
// Every tab once, in order, with every folded section open: this part does not depend on the seed.
async function sweep() {
  const tabs = await evaluate(`[...document.querySelectorAll('.tab-btn[data-tab]')].map(b => b.dataset.tab)`);
  // The themes are read from the page's own styles, so a new theme is checked too.
  const themes = await evaluate(`[...new Set([...document.querySelectorAll('style')].flatMap(s => [...s.textContent.matchAll(/data-theme="([a-z]+)"/g)].map(m => m[1])))]`);
  for (const tab of tabs.length ? tabs : ['page']) {
    if (tabs.length) await evaluate(`document.querySelector('.tab-btn[data-tab="${tab}"]').click()`);
    await sleep(700); await evaluate(`document.querySelectorAll('details').forEach(d => { d.open = true; })`); await sleep(100); await check();
    // Colours fade from one theme to the next, so the fade is off while they are measured.
    await evaluate(`document.head.insertAdjacentHTML('beforeend', '<style id="qa-still">*{transition:none!important;animation:none!important}</style>')`);
    const own = await evaluate('document.documentElement.dataset.theme || ""');
    for (const theme of themes.length ? themes : [own]) {
      if (theme !== own) { await evaluate(`document.documentElement.dataset.theme = ${JSON.stringify(theme)}`); }
      for (const e of await evaluate(CONTRAST)) problem('text is hard to read', `${tab}, theme ${theme || 'default'}: ${e}`);
    }
    if (themes.length) { await evaluate(`document.documentElement.dataset.theme = ${JSON.stringify(own)}`); }
    await evaluate(`document.getElementById('qa-still').remove()`);
    for (const [width, height] of SIZES) {
      await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false }); await sleep(60);
      const extra = await evaluate(LAYOUT); if (extra > 1) problem('page is wider than the window', `${tab} at ${width} pixels: ${extra} pixels too wide: ${await evaluate(`[...document.querySelectorAll('#${tab} *')].filter(e => e.getBoundingClientRect().right > innerWidth + 1 && !e.closest('.table-wrap') && !e.children.length).slice(0, 3).map(e => e.outerHTML.slice(0, 90)).join(' | ')`)}`);
    }
  }
}
async function check() {
  if (await evaluate('window.pwned')) problem('text ran as code', 'an input or scan value ran as script');
  for (const e of await evaluate(NAMELESS)) problem('control without a name', e);
}
const memory = async () => {
  await send('HeapProfiler.collectGarbage'); const m = Object.fromEntries((await send('Performance.getMetrics')).metrics.map(x => [x.name, x.value]));
  return { heapMB: +(m.JSHeapUsedSize / 1048576).toFixed(1), nodes: m.Nodes, listeners: m.JSEventListeners };
};

let failed = '';
const started = Date.now(), report = { seed };
try {
  let port; for (let n = 0; n < 200 && !port; n++) { await sleep(100); try { port = readFileSync(join(profile, 'DevToolsActivePort'), 'utf8').split('\n'); } catch {} }
  if (!port) throw new Error('the browser did not start');
  socket = new WebSocket(`ws://127.0.0.1:${port[0]}${port[1]}`);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = () => reject(new Error('no connection to the browser')); });
  socket.onmessage = ({ data }) => { const m = JSON.parse(data); if (m.id) { const w = waiting.get(m.id); if (!w) return; waiting.delete(m.id); m.error ? w.reject(new Error(`${w.method}: ${m.error.message}`)) : w.resolve(m.result); } else onEvent(m); };
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' }, undefined);
  session = (await send('Target.attachToTarget', { targetId, flatten: true }, undefined)).sessionId;
  for (const d of ['Page', 'Runtime', 'Network', 'Performance']) await send(`${d}.enable`);
  await send('Browser.setDownloadBehavior', { behavior: 'deny' }, undefined).catch(() => {});
  // Links and new windows to other sites are recorded by the page and not opened.
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `window.open = () => null; addEventListener('click', e => { const a = e.target.closest?.('a[href]'); if (a && a.origin !== location.origin) e.preventDefault(); }, true);` });
  const t0 = Date.now(); await load(); report.pageLoadMs = Date.now() - t0; await sleep(1500);
  await sweep(); report.before = await memory();
  while (actions.length < steps && Date.now() - started < seconds * 1000) { await step(); if (actions.length % 5 === 0) await check(); }
  if (offline) await send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  await check(); await load(); await sleep(500); report.after = await memory();
} catch (error) {
  failed = error.message;
  // Tells a stuck server from a stuck page.
  const t = Date.now(); report.serverAfterFailure = await fetch(url, { signal: AbortSignal.timeout(30000) }).then(r => `answered ${r.status} after ${Date.now() - t} ms`, e => `no answer: ${e.message}`);
}
report.steps = actions.length; report.problems = problems; report.failed = failed;
const bad = Boolean(failed || problems.length);
if (out && bad) { mkdirSync(out, { recursive: true }); writeFileSync(join(out, `ui seed ${seed}.json`), JSON.stringify({ ...report, actions }, null, 1)); }
console.log(JSON.stringify(report, null, 1));
await send('Browser.close', {}, undefined).catch(() => {});
await Promise.race([new Promise(r => browser.once('exit', r)), sleep(5000)]); browser.kill();
try { rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch {}
process.exit(bad ? 1 : 0);
