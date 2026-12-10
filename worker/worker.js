// خادم «سوق الأسئلة» على Cloudflare Workers
// - POST /check  : يحكم على كلمات «بنك الكلمات»: حكم المقدّم المحفوظ أولًا، ثم القاموس، ثم الأحكام المحفوظة، ثم الذكاء الاصطناعي للباقي
// - POST /verdict: يحفظ تصحيح المقدّم لكلمة ({word, ok}) حتى لا يتكرر الخطأ
// - POST /media  : يرفع مقطعًا (حتى 25 ميجا) إلى KV (ربط باسم MEDIA) ويعيد رابطه
// - GET  /media/<id> : يعرض المقطع، ويدعم طلبات Range لتشغيل الفيديو
// /check و /media (POST) للمقدّم فقط: يلزم ترويسة Authorization: Bearer <Firebase ID token> لحساب Google
const MODEL = '@cf/openai/gpt-oss-120b';                    // النموذج الأقوى، للكلمات غير الموجودة في القاموس فقط
const MODEL_FALLBACK = '@cf/meta/llama-3.3-70b-instruct-fp8-fast';
const DICT_BASE = 'https://raw.githubusercontent.com/ytralmobde2/souq-al-asila/main/dict/';
const VKEY = 'wb-verdicts';                                  // الأحكام المحفوظة في KV (ربط MEDIA)
const norm = (s) => String(s || '').replace(/[\u064B-\u0652\u0670\u0640]/g, '').replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه').replace(/ؤ/g, 'و').replace(/ئ/g, 'ي').replace(/ء/g, '').replace(/\s+/g, '').trim();
const shards = new Map();
async function shard(ch) {
  const k = ch.codePointAt(0).toString(16);
  if (!shards.has(k)) {
    shards.set(k, (async () => { try { const r = await fetch(DICT_BASE + k + '.txt', { cf: { cacheTtl: 86400, cacheEverything: true } }); return r.ok ? await r.text() : ''; } catch (e) { return ''; } })());
  }
  return shards.get(k);
}
// بحث ثنائي في ملف مرتّب، سطر لكل كلمة، بدون تحويله لمجموعة (أخف على المعالج)
function inSorted(t, w) {
  let lo = 0, hi = t.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1, ls = t.lastIndexOf('\n', mid - 1) + 1;
    let le = t.indexOf('\n', ls); if (le < 0) le = t.length;
    const line = t.slice(ls, le);
    if (line === w) return true;
    if (line < w) lo = le + 1; else hi = ls;
  }
  return false;
}
async function inDict(n) {
  const cands = [n]; if (n.startsWith('ال') && n.length > 3) cands.push(n.slice(2));
  for (const c of cands) { if (c && inSorted(await shard(c[0]), c)) return true; }
  return false;
}
async function loadVerdicts(env) { try { return (await env.MEDIA.get(VKEY, { type: 'json' })) || {}; } catch (e) { return {}; } }
const aiText = (o) => {
  if (!o) return '';
  if (typeof o.response === 'string') return o.response;
  if (o.response && typeof o.response === 'object') return JSON.stringify(o.response);
  if (typeof o.output_text === 'string') return o.output_text;
  if (Array.isArray(o.output)) return o.output.flatMap((x) => (x && x.content) || []).map((c) => c.text || '').join('');
  if (o.choices && o.choices[0] && o.choices[0].message) return o.choices[0].message.content || '';
  return '';
};
const MAX = 25 * 1024 * 1024;
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Range,Authorization',
  'Access-Control-Expose-Headers': 'Content-Length,Content-Range,Accept-Ranges',
};
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, 'Content-Type': 'application/json; charset=utf-8' } });

const PROJECT = 'souq-al-asila';
const TYPES = ['video/mp4', 'video/webm', 'video/quicktime', 'image/jpeg', 'image/png', 'image/webp', 'image/gif'];
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
let jwks = null, jwksAt = 0;
const b64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
async function keys() {
  if (!jwks || Date.now() - jwksAt > 3600e3) { const r = await fetch(JWKS_URL); jwks = (await r.json()).keys || []; jwksAt = Date.now(); }
  return jwks;
}
// يتحقق من توكن Firebase ويعيد بياناته إذا كان صالحًا ولحساب Google، وإلا null
async function verify(req) {
  const m = (req.headers.get('authorization') || '').match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const parts = m[1].split('.');
  if (parts.length !== 3) return null;
  try {
    const head = JSON.parse(new TextDecoder().decode(b64u(parts[0])));
    const p = JSON.parse(new TextDecoder().decode(b64u(parts[1])));
    if (head.alg !== 'RS256') return null;
    let jwk = (await keys()).find((k) => k.kid === head.kid);
    if (!jwk) { jwksAt = 0; jwk = (await keys()).find((k) => k.kid === head.kid); }
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
    const now = Math.floor(Date.now() / 1000);
    if (!ok || p.aud !== PROJECT || p.iss !== 'https://securetoken.google.com/' + PROJECT || !p.sub || p.exp < now || p.iat > now + 300) return null;
    if (!p.firebase || p.firebase.sign_in_provider !== 'google.com') return null;
    return p;
  } catch (e) { return null; }
}

async function judge(env, words) {
  const prompt =
    'أنت حكم لغوي صارم في مسابقة كلمات عربية. لكل كلمة في القائمة قرّر: هل هي كلمة عربية فصيحة أو شائعة الاستعمال، صحيحة الإملاء، ولها معنى معروف (اسم أو فعل أو صفة أو حرف)؟ ' +
    'الكلمات بلا تشكيل، وقد تُكتب الهمزة والتاء المربوطة بأشكال مختلفة فلا تحكم بالخطأ بسبب ذلك. ' +
    'أعد JSON فقط بهذا الشكل: {"الكلمة": true} للكلمة الصحيحة و{"الكلمة": false} لغيرها، وبنفس كتابة الكلمات كما وردت.\nالكلمات:\n' +
    words.join('\n');
  const messages = [
    { role: 'system', content: 'You are a strict Arabic lexicon judge. Reply with a single JSON object only.' },
    { role: 'user', content: prompt },
  ];
  let txt = '';
  try { txt = aiText(await env.AI.run(MODEL, { messages, max_tokens: 4096, temperature: 0, reasoning: { effort: 'low' } })); } catch (e) { txt = ''; }
  if (!/\{[\s\S]*\}/.test(txt)) {
    try { txt = aiText(await env.AI.run(MODEL_FALLBACK, { messages, max_tokens: 2048, temperature: 0, response_format: { type: 'json_object' } })); }
    catch (e) { txt = aiText(await env.AI.run(MODEL_FALLBACK, { messages, max_tokens: 2048, temperature: 0 })); }
  }
  let r = {};
  try { const m = txt.match(/\{[\s\S]*\}/); r = m ? JSON.parse(m[0]) : {}; } catch (e) { r = {}; }
  const results = {};
  for (const w of words) results[w] = !!(r && r[w] === true);
  return results;
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const url = new URL(req.url);
    try {
      if (req.method === 'POST' && (url.pathname === '/check' || url.pathname === '/media' || url.pathname === '/verdict') && !(await verify(req))) return json({ error: 'unauthorized' }, 401);
      if (url.pathname === '/check' && req.method === 'POST') {
        const body = await req.json();
        const words = [...new Set((body.words || []).map((w) => String(w).trim().slice(0, 30)).filter(Boolean))].slice(0, 300);
        if (!words.length) return json({ results: {}, src: {} });
        const V = await loadVerdicts(env), results = {}, src = {}, ask = [];
        for (const w of words) {
          const n = norm(w), v = V[n];
          if (v && v.s === 'host') { results[w] = !!v.v; src[w] = 'host'; }
          else if (n.length >= 2 && await inDict(n)) { results[w] = true; src[w] = 'dict'; }
          else if (v) { results[w] = !!v.v; src[w] = 'cache'; }
          else ask.push(w);
        }
        let changed = false;
        for (let i = 0; i < ask.length; i += 60) {
          const part = ask.slice(i, i + 60), res = await judge(env, part);
          for (const w of part) { results[w] = !!res[w]; src[w] = 'ai'; V[norm(w)] = { v: res[w] ? 1 : 0, s: 'ai' }; changed = true; }
        }
        if (changed) await env.MEDIA.put(VKEY, JSON.stringify(V)).catch(() => {});
        return json({ results, src });
      }
      if (url.pathname === '/verdict' && req.method === 'POST') {
        const body = await req.json(), n = norm(body.word);
        if (!n || n.length > 30) return json({ error: 'bad_word' }, 400);
        const V = await loadVerdicts(env); V[n] = { v: body.ok ? 1 : 0, s: 'host' };
        await env.MEDIA.put(VKEY, JSON.stringify(V));
        return json({ ok: true });
      }
      if (url.pathname === '/media' && req.method === 'POST') {
        const ctype = (req.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
        if (!TYPES.includes(ctype)) return json({ error: 'bad_type' }, 415);
        if ((+req.headers.get('content-length') || 0) > MAX) return json({ error: 'too_big' }, 413);
        const buf = await req.arrayBuffer();
        if (!buf.byteLength || buf.byteLength > MAX) return json({ error: 'too_big' }, 413);
        const key = crypto.randomUUID();
        await env.MEDIA.put(key, buf, { metadata: { type: ctype }, expirationTtl: 60 * 60 * 24 * 120 });
        return json({ url: url.origin + '/media/' + key });
      }
      if (url.pathname.startsWith('/media/') && req.method === 'GET') {
        if (url.pathname.slice(7) === VKEY) return new Response('not found', { status: 404, headers: CORS });
        const { value, metadata } = await env.MEDIA.getWithMetadata(url.pathname.slice(7), { type: 'arrayBuffer' });
        if (!value) return new Response('not found', { status: 404, headers: CORS });
        const type = (metadata && metadata.type) || 'video/mp4';
        const size = value.byteLength;
        const range = req.headers.get('range');
        const m = range && range.match(/bytes=(\d*)-(\d*)/);
        if (m) {
          let start = m[1] === '' ? size - +m[2] : +m[1];
          let end = m[1] !== '' && m[2] !== '' ? +m[2] : size - 1;
          start = Math.max(0, start); end = Math.min(size - 1, end);
          return new Response(value.slice(start, end + 1), { status: 206, headers: { ...CORS, 'Content-Type': type, 'Content-Range': `bytes ${start}-${end}/${size}`, 'Accept-Ranges': 'bytes', 'Content-Length': String(end - start + 1), 'Cache-Control': 'public, max-age=86400' } });
        }
        return new Response(value, { headers: { ...CORS, 'Content-Type': type, 'Accept-Ranges': 'bytes', 'Content-Length': String(size), 'Cache-Control': 'public, max-age=86400' } });
      }
      return json({ ok: true, service: 'souq-al-asila' });
    } catch (e) {
      return json({ error: String((e && e.message) || e) }, 500);
    }
  },
};
