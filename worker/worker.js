// خادم «سوق الأسئلة» على Cloudflare Workers
// - POST /check  : يحكم على كلمات «بنك الكلمات»: حكم المقدّم المحفوظ أولًا، ثم القاموس، ثم الأحكام المحفوظة، ثم الذكاء الاصطناعي للباقي
// - POST /verdict: يحفظ تصحيح المقدّم لكلمة ({word, ok}) حتى لا يتكرر الخطأ
// - POST /media  : يرفع مقطعًا (حتى 25 ميجا) إلى KV (ربط باسم MEDIA) ويعيد رابطه
// - GET  /media/<id> : يعرض المقطع، ويدعم طلبات Range لتشغيل الفيديو
// - POST /gen    : ينشئ مسودّات محتوى بالذكاء الاصطناعي ({type, n, c, d, aud, notes, existing})، بحد 40 طلبًا في الساعة لكل مقدّم
// /check و /media و /gen (POST) للمقدّم فقط: يلزم ترويسة Authorization: Bearer <Firebase ID token> لحساب Google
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


// ===== الإنشاء بالذكاء الاصطناعي (POST /gen) — للمقدّم المسجّل فقط =====
// المزوّد والنموذج إعداد في الخادم:
//   ANTHROPIC_API_KEY (سر) → Claude، والنموذج من GEN_MODEL (افتراضي claude-sonnet-5-5)
//   بدون مفتاح → نموذج Cloudflare (gpt-oss-120b) كاحتياط
//   GEN_PROVIDER=cloudflare يجبر استخدام Cloudflare حتى لو المفتاح موجود
const GEN_LIMIT = 40;                       // طلبات في الساعة لكل مقدّم
const GEN_MAX = { bank: 10, who: 6, ord: 6, num: 10, img: 6, wl: 40, wb: 5 };
const DIFFS = ['سهل', 'متوسط', 'صعب'];
const AUD = { 'عام': 'جمهور عام من كل الأعمار', 'شباب': 'شباب في العشرينات', 'أطفال': 'أطفال من 8 إلى 12 سنة' };
const SYS = [
  'أنت معدّ محتوى لمسابقة ثقافية عائلية حيّة في السعودية اسمها «سوق الأسئلة».',
  'كل المحتوى بالعربية الفصحى المبسطة، ومناسب للجمهور السعودي ولمسابقة عائلية.',
  'لا أسئلة خلافية دينية أو مذهبية أو سياسية، ولا محتوى غير لائق.',
  'تجنب الحقائق المتغيرة (أعداد السكان، الأرقام القياسية الحالية، المناصب الحالية)، وإن اضطررت فاذكر السنة معها.',
  'اكتب حقائق متفق عليها وموثوقة فقط، وإذا لم تكن متأكدًا من معلومة فلا تستخدمها.',
  'أجب بكائن JSON واحد فقط بالمخطط المطلوب، بدون أي نص قبله أو بعده، وبدون ``` .',
].join('\n');
const SCHEMA = {
  bank: 'أسئلة مزاد: لكل عنصر {"q":"نص السؤال","a":"الإجابة المختصرة","c":"الفئة","d":"سهل|متوسط|صعب"}. السؤال واضح وله إجابة واحدة قصيرة.',
  who: 'فقرة «من أنا؟»: لكل عنصر {"name":"اسم الشخصية أو الشيء","c":"الفئة","d":"سهل|متوسط|صعب","hints":["تلميح",...]}. من 6 إلى 8 تلميحات مرتبة من الأصعب (أغمض تلميح) إلى الأسهل (يكاد يكشفها)، ولا يذكر أي تلميح الاسم نفسه.',
  ord: 'فقرة «رتّب»: لكل عنصر {"q":"رتّب ... من الأكبر إلى الأصغر (أو الأقدم إلى الأحدث...)","c":"الفئة","d":"سهل|متوسط|صعب","basis":"أساس الترتيب ووحدته، مثل: المساحة بالكيلومتر المربع","o":[{"t":"العنصر","v":"قيمته الرقمية أو سنته"},... 5 عناصر بالضبط]}. العناصر الخمسة بالترتيب الصحيح كما يطلبه السؤال، وقيمها مختلفة بوضوح.',
  num: 'فقرة «أقرب رقم»: لكل عنصر {"q":"سؤال جوابه رقم","n":"الرقم الصحيح أرقامًا فقط","src":"مصدر الرقم أو سنته","c":"الفئة","d":"سهل|متوسط|صعب"}. الرقم ثابت لا يتغير، أو اذكر سنته.',
  img: 'فقرة «الصورة المترابطة»: لكل عنصر {"a":"الشيء المشترك بين الصور","c":"الفئة","d":"سهل|متوسط|صعب","descs":["وصف صورة 1",... 5 أوصاف]}. كل وصف لصورة يسهل البحث عنها، والخمس صور مرتبة من الأصعب إلى الأسهل في كشف الرابط.',
  wl: 'فقرة «ولا كلمة» (تمثيل بدون كلام): لكل عنصر {"w":"كلمة أو عبارة قصيرة يسهل تمثيلها"} من كلمة إلى ثلاث كلمات.',
  wb: 'فقرة «بنك الكلمات»: لكل عنصر {"letters":["7 حروف عربية مختلفة"],"center":"حرف الوسط (من السبعة، ويجب أن يدخل في كل كلمة)","examples":["كلمات عربية شائعة من هذه الحروف فقط وفيها حرف الوسط",... 12 على الأقل]}. اختر حروفًا شائعة تصنع كلمات كثيرة، ولا تستخدم الهمزات المنفصلة أو التاء المربوطة.',
};
const s30 = (x, n = 300) => String(x == null ? '' : x).replace(/\s+/g, ' ').trim().slice(0, n);
const toks = (s) => new Set(norm(String(s).replace(/[؟?!.,،:؛"'«»()\-]/g, ' ')).split(/\s+/).filter((w) => w.length > 1));
function near(a, b) {
  const na = norm(a), nb = norm(b);
  if (!na || !nb) return false;
  if (na === nb) return true;
  const A = toks(a), B = toks(b);
  if (A.size < 3 || B.size < 3) return false;
  let i = 0; for (const w of A) if (B.has(w)) i++;
  return i / (A.size + B.size - i) >= 0.75;
}
const keyOf = (t, x) => t === 'bank' || t === 'ord' || t === 'num' ? x.q : t === 'who' ? x.name : t === 'img' ? x.a : t === 'wl' ? x.w : (x.letters || []).join('');
const AR = /^[\u0621-\u064A]$/;
const fits = (w, L) => [...norm(w)].every((c) => L.has(c));
async function clean(t, items, d0) {
  const out = [];
  for (const x of items) {
    if (!x || typeof x !== 'object') continue;
    const d = DIFFS.includes(x.d) ? x.d : d0 || 'متوسط', c = s30(x.c, 40);
    if (t === 'bank') { const q = s30(x.q), a = s30(x.a, 120); if (q.length > 5 && a) out.push({ q, a, c, d }); }
    else if (t === 'who') { const name = s30(x.name, 80), h = (Array.isArray(x.hints) ? x.hints : []).map((y) => s30(y, 160)).filter(Boolean);
      if (name && h.length >= 6 && h.length <= 8 && !h.some((y) => norm(y).includes(norm(name)))) out.push({ name, hints: h, c, d }); }
    else if (t === 'ord') { const o = (Array.isArray(x.o) ? x.o : []).map((y) => ({ t: s30(y && y.t, 80), v: s30(y && y.v, 60) })).filter((y) => y.t);
      if (o.length !== 5 || new Set(o.map((y) => norm(y.t))).size !== 5 || !s30(x.q)) continue;
      const nums = o.map((y) => parseFloat(String(y.v).replace(/[,٬\s]/g, '').replace(/[٠-٩]/g, (m) => '٠١٢٣٤٥٦٧٨٩'.indexOf(m))));
      if (nums.every((v) => isFinite(v))) { const up = nums.every((v, i) => !i || v > nums[i - 1]), dn = nums.every((v, i) => !i || v < nums[i - 1]); if (!up && !dn) continue; }
      out.push({ q: s30(x.q), o, basis: s30(x.basis, 120), c, d }); }
    else if (t === 'num') { const n = String(x.n == null ? '' : x.n).replace(/[,٬\s]/g, '').replace(/[٠-٩]/g, (m) => '٠١٢٣٤٥٦٧٨٩'.indexOf(m));
      if (s30(x.q).length > 5 && /^-?\d+(\.\d+)?$/.test(n)) out.push({ q: s30(x.q), n, src: s30(x.src, 120), c, d }); }
    else if (t === 'img') { const ds = (Array.isArray(x.descs) ? x.descs : []).map((y) => s30(y, 160)).filter(Boolean);
      if (s30(x.a, 80) && ds.length === 5) out.push({ a: s30(x.a, 80), descs: ds, c, d }); }
    else if (t === 'wl') { const w = s30(x.w, 40); if (w && w.split(' ').length <= 3) out.push({ w }); }
    else if (t === 'wb') { const letters = (Array.isArray(x.letters) ? x.letters : []).map((y) => norm(y)).filter((y) => AR.test(y)), L = new Set(letters), center = norm(x.center);
      if (L.size !== 7 || letters.length !== 7 || !L.has(center)) continue;
      const ex = [];
      for (const w of [...new Set((Array.isArray(x.examples) ? x.examples : []).map((y) => norm(y)))]) {
        if (w.length >= 2 && w.includes(center) && fits(w, L) && await inDict(w)) ex.push(w);
      }
      if (ex.length >= 6) out.push({ letters, center, examples: ex.slice(0, 20) }); }
  }
  return out;
}
async function callModel(env, user) {
  if (env.ANTHROPIC_API_KEY && env.GEN_PROVIDER !== 'cloudflare') {
    const r = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      body: JSON.stringify({ model: env.GEN_MODEL || 'claude-sonnet-5-5', max_tokens: 8000, temperature: 0.8, system: SYS, messages: [{ role: 'user', content: user }] }),
    });
    if (!r.ok) throw new Error('provider_' + r.status);
    const j = await r.json();
    return { txt: (j.content || []).map((c) => c.text || '').join(''), model: j.model || env.GEN_MODEL };
  }
  const messages = [{ role: 'system', content: SYS }, { role: 'user', content: user }];
  return { txt: aiText(await env.AI.run(MODEL, { messages, max_tokens: 8000, temperature: 0.7, reasoning: { effort: 'low' } })), model: MODEL };
}
async function rateOk(env, uid) {
  const k = 'rl:' + uid + ':' + Math.floor(Date.now() / 3600e3);
  const n = +(await env.MEDIA.get(k)) || 0;
  if (n >= GEN_LIMIT) return false;
  await env.MEDIA.put(k, String(n + 1), { expirationTtl: 7200 });
  return true;
}
async function gen(env, user, body) {
  const t = String(body.type || '');
  if (!GEN_MAX[t]) return json({ error: 'bad_type' }, 400);
  if (!(await rateOk(env, user.sub))) return json({ error: 'rate_limited', limit: GEN_LIMIT }, 429);
  const n = Math.max(1, Math.min(GEN_MAX[t], parseInt(body.n, 10) || 5));
  const d0 = DIFFS.includes(body.d) ? body.d : '';
  const existing = (Array.isArray(body.existing) ? body.existing : []).map((x) => s30(x, 120)).filter(Boolean).slice(0, 400);
  const ask = Math.min(GEN_MAX[t] + 4, n + Math.ceil(n / 3) + 1);   // نطلب أكثر شوي لأن بعض العناصر قد تُستبعد
  const prompt = [
    SCHEMA[t],
    `المطلوب ${ask} عنصرًا بالشكل: {"items":[...]}`,
    body.c ? `الفئة أو الموضوع: ${s30(body.c, 80)}` : 'الفئة: منوّعة (اكتب لكل عنصر فئته)',
    d0 ? `الصعوبة: ${d0}` : 'الصعوبة: منوّعة',
    `الجمهور: ${AUD[body.aud] || AUD['عام']}`,
    body.notes ? `ملاحظات المقدّم: ${s30(body.notes, 400)}` : '',
    existing.length ? 'لا تكرر أي شيء من هذا المحتوى الموجود ولا شيئًا قريبًا منه جدًا:\n- ' + existing.join('\n- ') : '',
  ].filter(Boolean).join('\n\n');
  let res;
  try { res = await callModel(env, prompt); } catch (e) { return json({ error: 'provider', detail: String(e.message || e).slice(0, 80) }, 502); }
  let raw = [];
  try { const m = res.txt.match(/\{[\s\S]*\}/); const o = m ? JSON.parse(m[0]) : {}; raw = Array.isArray(o.items) ? o.items : Array.isArray(o) ? o : []; } catch (e) { raw = []; }
  if (!raw.length) return json({ error: 'bad_output' }, 502);
  let items = await clean(t, raw, d0), dropped = raw.length - items.length;
  const kept = [];
  for (const x of items) {
    const k = keyOf(t, x);
    if (existing.some((e) => near(e, k)) || kept.some((y) => near(keyOf(t, y), k))) { dropped++; continue; }
    kept.push(x);
  }
  return json({ items: kept.slice(0, n), dropped, model: res.model });
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const url = new URL(req.url);
    try {
      if (req.method === 'POST' && (url.pathname === '/check' || url.pathname === '/media' || url.pathname === '/verdict') && !(await verify(req))) return json({ error: 'unauthorized' }, 401);
      if (url.pathname === '/gen' && req.method === 'POST') { const u = await verify(req); if (!u) return json({ error: 'unauthorized' }, 401); return await gen(env, u, await req.json()); }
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
        if (url.pathname.slice(7) === VKEY || url.pathname.slice(7).startsWith('rl:')) return new Response('not found', { status: 404, headers: CORS });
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
