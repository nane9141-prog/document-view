/* 세미나 자료 뷰어 — 복호화 서비스 워커.
   /v/<경로> 요청을 받아 enc/<id>.bin 암호문을 풀어 돌려준다. 키는 로그인 때 IndexedDB에 저장한 것을 쓴다.
   키가 없거나 틀리면 화면 요청은 목록(로그인)으로 돌려보내고, 나머지 요청은 403. */
const SCOPE = new URL(self.registration.scope);
const BASE = SCOPE.pathname;            // 예: /seminar-view/
const VP = BASE + 'v/';
let ST = null;                           // {key, files, until}
const TTL = 7 * 24 * 3600 * 1000;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => {
  if (e.data === 'logout' || e.data === 'login') { ST = null; MEM.clear(); MEMSZ = 0; }   // 다음 요청 때 다시 읽음
  if (e.data === 'logout') caches.delete(CN);
});
/* 속도: 암호문(enc/*.bin)은 기기 캐시(Cache Storage)에 보관 — 파일 이름이 내용마다 달라 바뀌면 새로 받음.
   풀린 내용은 기기에 저장하지 않고, 서비스 워커가 살아 있는 동안 메모리에만 둠(최대 60MB). */
const CN = 'dv-enc';
const MEM = new Map(); let MEMSZ = 0; const MEMMAX = 60e6;
function memPut(k, v) { if (v.byteLength > 8e6) return; MEM.set(k, v); MEMSZ += v.byteLength;
  for (const [kk, vv] of MEM) { if (MEMSZ <= MEMMAX) break; MEM.delete(kk); MEMSZ -= vv.byteLength; } }
async function getBin(id) {
  const url = BASE + 'enc/' + id + '.bin';
  const c = await caches.open(CN);
  let r = await c.match(url);
  if (!r) { r = await fetch(url); if (!r.ok) throw 0; c.put(url, r.clone()).catch(() => {}); }
  return r.arrayBuffer();
}
async function prune(files) {   // 목록에 없는 옛 암호문 정리
  try { const keep = new Set(Object.values(files).filter(f => f.e).map(f => BASE + 'enc/' + f.e + '.bin'));
    const c = await caches.open(CN); for (const q of await c.keys()) if (!keep.has(new URL(q.url).pathname)) c.delete(q); } catch (_) {}
}

function idbGet() {
  return new Promise(res => {
    const r = indexedDB.open('seminar-view', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onerror = () => res(null);
    r.onsuccess = () => {
      try {
        const g = r.result.transaction('k').objectStore('k').get('key');
        g.onsuccess = () => { const v = g.result; res(v && v.k && v.at && Date.now() - v.at <= TTL ? v : null); };  // 7일 지나면 무효
        g.onerror = () => res(null);
      } catch (_) { res(null); }
    };
  });
}
async function dec(key, buf) {
  const b = new Uint8Array(buf);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, key, b.slice(12));
}
async function state() {
  if (ST && Date.now() < ST.until) return ST;
  ST = null;
  const v = await idbGet();
  if (!v) return null;
  const key = v.k;
  try {
    const r = await fetch(BASE + 'enc/m.bin', { cache: 'no-cache' });
    const man = JSON.parse(new TextDecoder().decode(await dec(key, await r.arrayBuffer())));
    ST = { key, files: man.files, until: v.at + TTL };
    prune(man.files);
    return ST;
  } catch (_) { return null; }
}

self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (u.origin !== SCOPE.origin || !u.pathname.startsWith(VP)) return;
  e.respondWith(handle(e.request, u));
});

async function handle(req, u) {
  let rel = decodeURIComponent(u.pathname.slice(VP.length));
  if (rel === '' || rel.endsWith('/')) rel += 'index.html';
  let s = await state();
  if (!s) {
    if (req.mode === 'navigate') return Response.redirect(BASE + '?next=' + encodeURIComponent(rel + u.search), 302);
    return new Response('', { status: 403 });
  }
  let f = s.files[rel];
  if (!f) { ST = null; const s2 = await state(); f = s2 && s2.files[rel]; if (f) s = s2; }   // 새로 올라온 자료: 목록을 다시 읽어 확인
  if (!f) return new Response('Not found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  if (f.p) {   // 공개 미디어: 범위 요청(Range)을 그대로 넘겨 영상 탐색이 되게
    return fetch(BASE + 'p/' + f.p.split('/').map(encodeURIComponent).join('/'), { headers: req.headers });
  }
  try {
    let body = MEM.get(f.e);
    if (!body) { body = await dec(s.key, await getBin(f.e)); memPut(f.e, body); }
    return new Response(body, { status: 200, headers: { 'Content-Type': f.t, 'Cache-Control': 'no-store' } });
  } catch (_) {
    ST = null;
    return new Response('복호화 실패 — 목록에서 다시 로그인해 주세요.', { status: 500, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
}
