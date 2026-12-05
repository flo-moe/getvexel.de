import Anthropic from '@anthropic-ai/sdk';

const SESSION_COOKIE = '__Host-getvexel-session';
const STATE_COOKIE = '__Host-getvexel-oauth-state';

const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;
const MAX_PROJECT_SIZE = 1_000_000;
const MAX_REQUEST_SIZE = 1_200_000;
const MAX_IMAGE_SIZE = 2_097_152;
const MAX_IMAGES_PER_USER = 50;

// ============================================================
// HILFSFUNKTIONEN
// ============================================================

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[char]));
}

function cleanSlug(value) {
  return String(value || '')
    .toLowerCase()
    .trim()
    .replace(/\s+/g, '-')
    .replace(/[^a-z0-9-_]/g, '')
    .slice(0, 80);
}

// Namen, die auf der Hauptdomain interne Routen sind.
const RESERVED_SLUGS = new Set([
  'dashboard', 'databases', 'auth', 'api', 'assets', 'editor', 'editorjs'
]);

function isReservedSlug(slug) {
  return RESERVED_SLUGS.has(slug);
}

// Ältere Seiten haben kein "published"-Feld und waren immer öffentlich.
function isPublished(meta) {
  return Boolean(meta) && meta.published !== false;
}

function base64Url(bytes) {
  const view = bytes instanceof ArrayBuffer
    ? new Uint8Array(bytes)
    : Uint8Array.from(bytes);

  let binary = '';

  for (const byte of view) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function unbase64Url(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') +
    '='.repeat((4 - value.length % 4) % 4);

  return Uint8Array.from(atob(padded), char => char.charCodeAt(0));
}

function getCookie(request, name) {
  const cookies = request.headers.get('Cookie') || '';

  const match = cookies.match(
    new RegExp('(?:^|;\\s*)' + name + '=([^;]*)')
  );

  if (!match) return null;

  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

function cookie(name, value, options = '') {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax${options ? '; ' + options : ''}`;
}

function redirect(location, status = 303, cookies = []) {
  const headers = new Headers({
    Location: location,
    'Cache-Control': 'no-store'
  });

  for (const value of cookies) {
    headers.append('Set-Cookie', value);
  }

  return new Response(null, { status, headers });
}

function privateHeaders(extra = {}) {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate, private',
    'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    ...extra
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    }
  });
}

function textResponse(message, status = 200) {
  return new Response(message, {
    status,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    }
  });
}

function assertSameOrigin(request, url) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) {
    return true;
  }

  const origin = request.headers.get('Origin');

  if (!origin || origin !== url.origin) {
    return false;
  }

  const fetchSite = request.headers.get('Sec-Fetch-Site');

  if (
    fetchSite &&
    fetchSite !== 'same-origin' &&
    fetchSite !== 'none'
  ) {
    return false;
  }

  return true;
}

async function readJson(request, maxSize = MAX_REQUEST_SIZE) {
  const contentLength = Number(
    request.headers.get('Content-Length') || 0
  );

  if (contentLength > maxSize) {
    throw new Error('REQUEST_TOO_LARGE');
  }

  const raw = await request.text();

  if (raw.length > maxSize) {
    throw new Error('REQUEST_TOO_LARGE');
  }

  try {
    return JSON.parse(raw);
  } catch {
    throw new Error('INVALID_JSON');
  }
}

// ============================================================
// SESSION UND AUTHENTIFIZIERUNG
// ============================================================

async function signSession(secret, session) {
  const encoded = base64Url(
    new TextEncoder().encode(JSON.stringify(session))
  );

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(encoded)
  );

  return encoded + '.' + base64Url(signature);
}

async function verifySession(secret, signed) {
  if (!secret || !signed) return null;

  const parts = signed.split('.');

  if (parts.length !== 2) return null;

  try {
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );

    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      unbase64Url(parts[1]),
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return null;

    const session = JSON.parse(
      new TextDecoder().decode(unbase64Url(parts[0]))
    );

    if (
      !session.sub ||
      !session.exp ||
      session.exp <= Date.now()
    ) {
      return null;
    }

    return session;
  } catch {
    return null;
  }
}

async function currentUser(request, env) {
  if (!env.SESSION_SECRET) return null;

  return verifySession(
    env.SESSION_SECRET,
    getCookie(request, SESSION_COOKIE)
  );
}

async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(value)
  );

  return base64Url(digest);
}

// ============================================================
// GOOGLE OAUTH
// ============================================================

async function verifyGoogleIdToken(idToken, clientId, nonce) {
  const parts = idToken.split('.');

  if (parts.length !== 3) {
    throw new Error('Ungültiges Google-ID-Token.');
  }

  const header = JSON.parse(
    new TextDecoder().decode(unbase64Url(parts[0]))
  );

  const payload = JSON.parse(
    new TextDecoder().decode(unbase64Url(parts[1]))
  );

  if (header.alg !== 'RS256') {
    throw new Error('Ungültiger Signaturalgorithmus.');
  }

  if (payload.aud !== clientId) {
    throw new Error('Ungültige Zielgruppe.');
  }

  if (
    payload.iss !== 'https://accounts.google.com' &&
    payload.iss !== 'accounts.google.com'
  ) {
    throw new Error('Ungültiger Token-Aussteller.');
  }

  if (!payload.exp || payload.exp * 1000 <= Date.now()) {
    throw new Error('Token abgelaufen.');
  }

  if (
    !payload.iat ||
    payload.iat * 1000 > Date.now() + 300000
  ) {
    throw new Error('Ungültiges Token-Ausstellungsdatum.');
  }

  if (!nonce || payload.nonce !== nonce) {
    throw new Error('Ungültige OAuth-Nonce.');
  }

  if (payload.email_verified !== true) {
    throw new Error('E-Mail nicht verifiziert.');
  }

  if (payload.azp && payload.azp !== clientId) {
    throw new Error('Ungültiger autorisierter Client.');
  }

  const response = await fetch(
    'https://www.googleapis.com/oauth2/v3/certs'
  );

  if (!response.ok) {
    throw new Error('Google-Schlüssel konnten nicht geladen werden.');
  }

  const jwks = await response.json();

  const jwk = (jwks.keys || []).find(
    key => key.kid === header.kid
  );

  if (!jwk) {
    throw new Error('Google-Signaturschlüssel nicht gefunden.');
  }

  const publicKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    {
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-256'
    },
    false,
    ['verify']
  );

  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    publicKey,
    unbase64Url(parts[2]),
    new TextEncoder().encode(parts[0] + '.' + parts[1])
  );

  if (!valid) {
    throw new Error('Ungültige Google-Signatur.');
  }

  return payload;
}

// ============================================================
// PAGES-ORIGIN
// ============================================================

function getPagesOrigin(env, url) {
  let origin = env.PAGES_ORIGIN;

  if (
    !origin &&
    url.hostname === 'getvexel.flomoe.workers.dev'
  ) {
    origin = 'https://getvexel-pages.flomoe.workers.dev';
  }

  if (!origin) {
    throw new Error('PAGES_ORIGIN ist nicht konfiguriert.');
  }

  let parsed;

  try {
    parsed = new URL(origin);
  } catch {
    throw new Error('PAGES_ORIGIN ist ungültig.');
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.origin === url.origin ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error(
      'PAGES_ORIGIN muss eine getrennte HTTPS-Origin sein.'
    );
  }

  return parsed.origin;
}

// ============================================================
// PROJEKTE
// ============================================================

function normalizeProject(project) {
  if (
    !project ||
    typeof project !== 'object' ||
    Array.isArray(project)
  ) {
    throw new Error('Ungültiges Projektformat.');
  }

  return {
    html: String(project.html || ''),
    css: String(project.css || ''),
    js: String(project.js || '')
  };
}

function validateProjectBody(body) {
  if (
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body)
  ) {
    throw new Error('Ungültige Daten.');
  }

  const project = body.project
    ? normalizeProject(body.project)
    : {
        html: String(body.html || ''),
        css: '',
        js: ''
      };

  const size =
    new TextEncoder().encode(project.html).length +
    new TextEncoder().encode(project.css).length +
    new TextEncoder().encode(project.js).length;

  if (size > MAX_PROJECT_SIZE) {
    throw new Error('Projekt ist zu groß.');
  }

  return project;
}

function combineProject(project) {
  const html = String(project.html || '');

  const css = String(project.css || '')
    .replace(/<\/?style[^>]*>/gi, '')
    .replace(/<\/style/gi, '<\\/style');

  const js = String(project.js || '')
    .replace(/<\/script/gi, '<\\/script');

  if (/<html[\s>]/i.test(html)) {
    let output = html;

    // Muss sich genauso verhalten wie updatePreview() im Editor,
    // damit Vorschau und veröffentlichte Seite übereinstimmen.
    if (css) {
      if (/<\/head>/i.test(output)) {
        output = output.replace(
          /<\/head>/i,
          () => `<style>${css}</style></head>`
        );
      } else {
        output += `<style>${css}</style>`;
      }
    }

    if (js) {
      const script = `<script>${js}</script>`;

      if (/<\/body>/i.test(output)) {
        output = output.replace(
          /<\/body>/i,
          () => script + '</body>'
        );
      } else {
        output += script;
      }
    }

    return output;
  }

  return `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>${css}</style>
</head>
<body>
${html}
<script>${js}</script>
</body>
</html>`;
}

// ============================================================
// BILDER
// ============================================================

function validImageBytes(bytes) {
  if (!bytes || bytes.length < 12) return null;

  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return 'image/png';
  }

  if (
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  ) {
    return 'image/jpeg';
  }

  if (
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    return 'image/gif';
  }

  if (
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return 'image/webp';
  }

  return null;
}

// ============================================================
// HTML LAYOUT
// ============================================================

function shell(title, body) {
  return `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)} – GetVexel</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;font-family:Inter,system-ui,-apple-system,sans-serif;background:#080d1b;color:#edf2ff}
a{color:inherit}
.wrap{max-width:1100px;margin:auto;padding:32px 22px}
.top{display:flex;justify-content:space-between;align-items:center;gap:18px;margin-bottom:28px}
.brand{font-size:23px;font-weight:850;letter-spacing:-.7px}
.card{background:#111a2d;border:1px solid #273653;border-radius:16px;padding:22px;margin:14px 0}
.row{display:flex;justify-content:space-between;align-items:center;gap:14px}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
input,textarea{width:100%;padding:12px;border-radius:9px;border:1px solid #34496d;background:#0b1425;color:white;font:inherit}
.actions{display:flex;gap:9px;flex-wrap:wrap;align-items:center}
button,.button{display:inline-flex;align-items:center;justify-content:center;border:0;border-radius:9px;padding:11px 16px;background:#477cf5;color:white;font-weight:750;text-decoration:none;cursor:pointer;font:inherit}
button:hover,.button:hover{filter:brightness(1.12)}
.secondary{background:#263653}
.danger{background:#a52b36}
.muted{color:#9aa9c2;font-size:14px}
.badge{display:inline-block;margin-left:8px;padding:2px 8px;border-radius:20px;background:#263653;color:#c3cfe4;font-size:12px;font-weight:700;vertical-align:middle}
.badge.live{background:#1d4d36;color:#8be0b0}
h1{letter-spacing:-1px}
@media(max-width:700px){
.grid{grid-template-columns:1fr}
.top,.row{align-items:flex-start;flex-direction:column}
}
</style>
</head>
<body>
<main class="wrap">${body}</main>
</body>
</html>`;
}

// ============================================================
// ÖFFENTLICHE LANDINGPAGE
// ============================================================

function landingPage() {
  return `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="Erstelle und veröffentliche deine eigene Website direkt im Browser mit GetVexel.">
<title>GetVexel – Erstelle deine eigene Website</title>
<style>
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:#080d1b;color:#edf2ff;font-family:Inter,system-ui,-apple-system,sans-serif}
a{text-decoration:none;color:inherit}
button{font:inherit}
.container{width:min(1160px,calc(100% - 40px));margin:auto}
header{height:76px;border-bottom:1px solid #1d2941;background:#080d1bf2;position:sticky;top:0;z-index:10;backdrop-filter:blur(16px)}
.nav{height:100%;display:flex;align-items:center;justify-content:space-between}
.logo{font-size:23px;font-weight:900;letter-spacing:-1px}
.logo span{color:#6d8dff}
.links{display:flex;gap:30px;color:#aab8d0;font-size:14px}
.links a:hover{color:white}
.btn{display:inline-flex;align-items:center;justify-content:center;padding:13px 19px;border-radius:10px;font-weight:750;background:#557bfa;color:white;box-shadow:0 8px 28px #315ce733;transition:.2s}
.btn:hover{transform:translateY(-2px);filter:brightness(1.12)}
.btn.alt{background:#18243b;border:1px solid #344565;box-shadow:none}
.hero{padding:105px 0 80px;text-align:center;position:relative;overflow:hidden}
.hero:before{content:"";position:absolute;width:650px;height:450px;left:50%;top:-170px;transform:translateX(-50%);background:radial-gradient(ellipse,#345bd344,transparent 70%);pointer-events:none}
.tag{display:inline-flex;padding:8px 13px;border:1px solid #34466c;border-radius:30px;color:#a9c1ff;background:#17244388;font-size:13px}
h1{font-size:clamp(42px,7vw,76px);line-height:1.04;letter-spacing:-4px;max-width:900px;margin:25px auto}
h1 span{background:linear-gradient(90deg,#83a5ff,#a98aff);background-clip:text;color:transparent}
.lead{max-width:650px;margin:0 auto;color:#a6b4cc;font-size:18px;line-height:1.75}
.hero-actions{display:flex;justify-content:center;gap:13px;flex-wrap:wrap;margin-top:30px}
.editor{margin:75px auto 0;max-width:1000px;background:#151e30;border:1px solid #34435f;border-radius:16px;overflow:hidden;box-shadow:0 35px 100px #0008;text-align:left}
.editor-top{height:44px;display:flex;align-items:center;padding:0 16px;gap:8px;background:#111827;border-bottom:1px solid #2a3852}
.dot{width:10px;height:10px;border-radius:50%;background:#ef6b70}
.dot:nth-child(2){background:#eab45d}.dot:nth-child(3){background:#5bc58b}
.editor-title{margin-left:12px;color:#aebbd0;font-size:12px}
.editor-body{display:grid;grid-template-columns:170px 1fr 38%;min-height:320px}
.explorer{padding:17px;background:#111a2a;border-right:1px solid #2a3852;color:#8797b1;font-size:12px}
.explorer b{display:block;color:#c7d2e5;margin-bottom:15px}
.file{padding:9px 7px;border-radius:5px}
.file.active{background:#27395b;color:#e6edff}
.code{padding:24px 22px;font:13px/2 ui-monospace,monospace;color:#c4d2ea;white-space:pre-wrap;overflow:hidden}
.code .blue{color:#80a8ff}.code .purple{color:#c5a2ff}.code .green{color:#9bd6a8}
.preview{background:#f5f7fb;padding:16px;color:#1d2940}
.previewbar{font-size:11px;color:#73809a;margin-bottom:15px}
.preview-card{background:white;border-radius:9px;padding:20px;box-shadow:0 5px 18px #1c2b4412}
.preview-card h3{font-size:18px;margin:0 0 9px}
.preview-card p{font-size:11px;line-height:1.6;color:#66748b}
.preview-button{display:inline-block;background:#557bfa;color:white;padding:8px 12px;border-radius:5px;font-size:10px}
.section{padding:90px 0}
.section-head{text-align:center;max-width:680px;margin:0 auto 42px}
.eyebrow{font-size:12px;text-transform:uppercase;letter-spacing:2px;color:#8ba7ff;font-weight:800}
h2{font-size:clamp(30px,4vw,44px);letter-spacing:-1.8px;margin:13px 0}
.section-head p{color:#9cabc4;line-height:1.7}
.features{display:grid;grid-template-columns:repeat(4,1fr);gap:15px}
.feature{padding:23px;border:1px solid #263550;background:#101a2c;border-radius:14px}
.feature-icon{width:43px;height:43px;border-radius:12px;background:#263d72;display:grid;place-items:center;font-size:21px;margin-bottom:18px}
.feature h3{margin:0 0 9px;font-size:17px}
.feature p{color:#9baac3;font-size:14px;line-height:1.7;margin:0}
.steps{display:grid;grid-template-columns:repeat(3,1fr);gap:18px}
.step{padding:25px;border-radius:15px;border:1px solid #293954;background:#101a2c}
.number{font-size:13px;color:#91aaff;font-weight:800}
.step h3{font-size:19px}
.step p{color:#9baac3;line-height:1.7;font-size:14px}
.faq{max-width:780px;margin:auto}
details{padding:20px 0;border-bottom:1px solid #273550}
summary{font-weight:750;cursor:pointer}
details p{color:#9baac3;line-height:1.7}
.cta{padding:60px 30px;text-align:center;background:linear-gradient(135deg,#182d58,#29204c);border:1px solid #40517a;border-radius:20px}
.cta p{color:#c0c9dc;line-height:1.7}
footer{border-top:1px solid #1d2941;padding:28px 0;color:#8190aa;font-size:13px}
.footer{display:flex;justify-content:space-between;gap:15px;flex-wrap:wrap}
@media(max-width:850px){
.features{grid-template-columns:repeat(2,1fr)}
.editor-body{grid-template-columns:130px 1fr}
.preview{display:none}
}
@media(max-width:600px){
.links{display:none}
.hero{padding:75px 0 45px}
h1{letter-spacing:-2px}
.lead{font-size:16px}
.editor{margin-top:45px}
.editor-body{grid-template-columns:100px 1fr;min-height:270px}
.explorer{padding:12px 7px;font-size:10px}
.code{font-size:10px;padding:16px 10px}
.features,.steps{grid-template-columns:1fr}
.section{padding:65px 0}
}
</style>
</head>
<body>
<header>
<div class="container nav">
<a class="logo" href="/">Get<span>Vexel</span></a>
<nav class="links">
<a href="#funktionen">Funktionen</a>
<a href="#ablauf">So funktioniert's</a>
<a href="#faq">FAQ</a>
</nav>
<a class="btn" href="/auth/google">Anmelden</a>
</div>
</header>

<main>
<section class="hero">
<div class="container">
<div class="tag">✦ Dein Website-Editor im Browser</div>
<h1>Erstelle deine eigene Website.<br><span>Direkt im Browser.</span></h1>
<p class="lead">Schreibe HTML, CSS und JavaScript, sieh deine Änderungen live und veröffentliche deine Website mit wenigen Klicks.</p>
<div class="hero-actions">
<a class="btn" href="/auth/google">Kostenlos starten →</a>
<a class="btn alt" href="#funktionen">Funktionen entdecken</a>
</div>

<div class="editor">
<div class="editor-top">
<span class="dot"></span><span class="dot"></span><span class="dot"></span>
<span class="editor-title">GetVexel Editor · mein-projekt</span>
</div>
<div class="editor-body">
<div class="explorer">
<b>EXPLORER</b>
<div class="file active">▤ index.html</div>
<div class="file">▤ styles.css</div>
<div class="file">▤ script.js</div>
</div>
<div class="code"><span class="blue">&lt;!doctype html&gt;</span>
<span class="purple">&lt;html&gt;</span>
  <span class="purple">&lt;body&gt;</span>
    <span class="blue">&lt;h1&gt;</span>
      Willkommen!
    <span class="blue">&lt;/h1&gt;</span>
    <span class="green">&lt;p&gt;</span>
      Meine erste Website.
    <span class="green">&lt;/p&gt;</span>
  <span class="purple">&lt;/body&gt;</span>
<span class="purple">&lt;/html&gt;</span></div>
<div class="preview">
<div class="previewbar">LIVE-VORSCHAU</div>
<div class="preview-card">
<h3>Willkommen!</h3>
<p>Meine erste Website. Hier kannst du deine Ideen umsetzen und ausprobieren.</p>
<span class="preview-button">Mehr erfahren</span>
</div>
</div>
</div>
</div>
</div>
</section>

<section class="section" id="funktionen">
<div class="container">
<div class="section-head">
<div class="eyebrow">Alles an einem Ort</div>
<h2>Deine Ideen. Deine Website.</h2>
<p>Die Werkzeuge, die du brauchst, um eigene Websites zu entwickeln und online zu bringen.</p>
</div>
<div class="features">
<article class="feature">
<div class="feature-icon">⌨</div>
<h3>HTML, CSS & JS</h3>
<p>Schreibe deinen eigenen Code in einer übersichtlichen Entwicklungsumgebung.</p>
</article>
<article class="feature">
<div class="feature-icon">◉</div>
<h3>Live-Vorschau</h3>
<p>Sieh direkt, wie deine Website aussieht, während du sie bearbeitest.</p>
</article>
<article class="feature">
<div class="feature-icon">↗</div>
<h3>Veröffentlichen</h3>
<p>Speichere deine Projekte und veröffentliche deine Seiten unter einer eigenen Adresse.</p>
</article>
<article class="feature">
<div class="feature-icon">▦</div>
<h3>Datenbanken</h3>
<p>Verwalte Daten für deine Projekte mit den integrierten Datenbankfunktionen.</p>
</article>
</div>
</div>
</section>

<section class="section" id="ablauf">
<div class="container">
<div class="section-head">
<div class="eyebrow">Einfach loslegen</div>
<h2>In drei Schritten online.</h2>
<p>Vom ersten Code bis zur veröffentlichten Website.</p>
</div>
<div class="steps">
<article class="step">
<div class="number">SCHRITT 01</div>
<h3>Konto erstellen</h3>
<p>Melde dich an und öffne dein persönliches GetVexel-Dashboard.</p>
</article>
<article class="step">
<div class="number">SCHRITT 02</div>
<h3>Website entwickeln</h3>
<p>Erstelle ein leeres Projekt und gestalte deine Website mit HTML, CSS und JavaScript.</p>
</article>
<article class="step">
<div class="number">SCHRITT 03</div>
<h3>Veröffentlichen</h3>
<p>Speichere dein Projekt und stelle deine Website online.</p>
</article>
</div>
</div>
</section>

<section class="section" id="faq">
<div class="container">
<div class="section-head">
<div class="eyebrow">Fragen und Antworten</div>
<h2>Häufig gestellte Fragen.</h2>
</div>
<div class="faq">
<details>
<summary>Muss ich etwas installieren?</summary>
<p>Nein. GetVexel läuft direkt im Browser. Du brauchst keine zusätzliche Entwicklungssoftware.</p>
</details>
<details>
<summary>Welche Programmiersprachen kann ich verwenden?</summary>
<p>Der Editor unterstützt HTML, CSS und JavaScript.</p>
</details>
<details>
<summary>Kann ich meine Website veröffentlichen?</summary>
<p>Ja. Du kannst deine gespeicherten Projekte über GetVexel veröffentlichen.</p>
</details>
<details>
<summary>Kann ich meine Website später bearbeiten?</summary>
<p>Ja. Deine gespeicherten Projekte findest du in deinem Dashboard und kannst sie dort weiterbearbeiten.</p>
</details>
</div>
</div>
</section>

<section class="section">
<div class="container">
<div class="cta">
<div class="eyebrow">Dein nächstes Projekt wartet</div>
<h2>Starte mit deiner eigenen Website.</h2>
<p>Öffne den Editor und setze deine Ideen um.</p>
<a class="btn" href="/auth/google">Jetzt kostenlos starten →</a>
</div>
</div>
</section>
</main>

<footer>
<div class="container footer">
<a class="logo" href="/">Get<span style="color:#8ca7ff">Vexel</span></a>
<span>© ${new Date().getFullYear()} GetVexel</span>
<span>Erstelle. Gestalte. Veröffentliche.</span>
</div>
</footer>
</body>
</html>`;
}

// ============================================================
// DASHBOARD
// ============================================================

function dashboard(user, pages, pagesOrigin) {
  const rows = pages.map(page => `
<article class="card row">
<div>
<strong>${escapeHtml(page.slug)}</strong>
${page.published
  ? `<span class="badge live">Veröffentlicht</span>${page.hasChanges ? '<span class="badge">Unveröffentlichte Änderungen</span>' : ''}`
  : '<span class="badge">Entwurf</span>'}
<div class="muted">${page.published
  ? `${escapeHtml(pagesOrigin)}/${escapeHtml(page.slug)}`
  : 'Nur für dich sichtbar – noch nicht veröffentlicht.'}</div>
</div>
<div class="actions">
${page.published ? `<a class="button secondary" href="${escapeHtml(pagesOrigin)}/${encodeURIComponent(page.slug)}" target="_blank" rel="noopener noreferrer">Ansehen</a>` : ''}
<a class="button" href="/dashboard/edit/${encodeURIComponent(page.slug)}">Bearbeiten</a>
<button class="danger" type="button" data-delete-page="${escapeHtml(page.slug)}">Löschen</button>
</div>
</article>`).join('');

  return shell('Dashboard', `
<div class="top">
<div>
<div class="brand">GetVexel</div>
<div class="muted">${escapeHtml(user.email)}</div>
</div>
<div class="actions">
<a class="button" href="/dashboard/new">+ Neue Seite</a>
<a class="button secondary" href="/databases">Datenbanken</a>
<form method="POST" action="/auth/logout">
<button class="secondary" type="submit">Abmelden</button>
</form>
</div>
</div>

<h1>Meine Websites</h1>
<p class="muted">Verwalte deine Projekte und veröffentliche deine Websites.</p>

${rows || '<div class="card"><p>Noch keine Website erstellt.</p><a class="button" href="/dashboard/new">Erste Website erstellen</a></div>'}

<script>
document.querySelectorAll('[data-delete-page]').forEach(button => {
  button.addEventListener('click', async () => {
    const slug = button.dataset.deletePage;

    if (!confirm('Website wirklich löschen?')) return;

    const response = await fetch(
      '/api/pages/' + encodeURIComponent(slug),
      { method: 'DELETE' }
    );

    if (response.ok) {
      location.reload();
    } else {
      alert(await response.text());
    }
  });
});
</script>
`);
}

// ============================================================
// EDITOR
// ============================================================

function editorPage(page = null, pagesOrigin = '') {
  const slug = page?.slug || '';

  const project = page?.project
    ? normalizeProject(page.project)
    : {
        html: page?.html || '',
        css: '',
        js: ''
      };

  const isExistingPage = Boolean(page?.slug);

  const projectJson = JSON.stringify(project)
    .replace(/</g, '\\u003C')
    .replace(/>/g, '\\u003E')
    .replace(/&/g, '\\u0026');

  return shell('Web-Editor', `
<style>
body{overflow:hidden}
.wrap{max-width:none;height:100vh;padding:0}
.ide{height:100vh;display:grid;grid-template-rows:48px 1fr 24px;background:#1e1e1e;color:#ddd}
.bar{display:flex;align-items:center;justify-content:space-between;gap:10px;height:48px;padding:0 12px;background:#181818;border-bottom:1px solid #333}
.workspace{display:grid;grid-template-columns:180px minmax(220px,1fr) 45%;min-height:0}
.explorer{padding:12px;background:#252526;border-right:1px solid #333}
.explorer strong{display:block;margin-bottom:12px;font-size:12px;color:#aaa}
.file{display:block;width:100%;border:0;background:transparent;color:#ccc;text-align:left;padding:10px;cursor:pointer}
.file.active{background:#37373d;color:white}
.editor{display:flex;flex-direction:column;min-width:0}
.tabname{height:36px;padding:9px 14px;background:#252526;border-bottom:1px solid #333;color:white;font-size:13px}
.code{flex:1;width:100%;resize:none;border:0;outline:none;border-radius:0;padding:16px;background:#1e1e1e;color:#d4d4d4;font:14px/1.5 ui-monospace,monospace}
.preview{display:flex;flex-direction:column;border-left:1px solid #333;background:#111}
.previewbar{height:36px;padding:0 10px;display:flex;align-items:center;justify-content:space-between;background:#252526}
.previewframe{flex:1;width:100%;border:0;background:white}
.status{height:24px;padding:3px 10px;background:#007acc;color:white;font-size:12px}
.small{border:0;border-radius:5px;padding:8px 11px;background:#0e639c;color:white;cursor:pointer}
.small.secondary{background:#3c3c3c}
.ai-panel{position:fixed;top:48px;right:0;bottom:24px;width:min(380px,100%);z-index:20;display:flex;flex-direction:column;gap:10px;padding:14px;background:#252526;border-left:1px solid #3c3c3c;box-shadow:-12px 0 30px #0006;overflow:auto;font-size:13px}
.ai-panel[hidden]{display:none}
.ai-head{display:flex;justify-content:space-between;align-items:center}
.ai-panel label{display:block;margin-bottom:4px;color:#aaa;font-size:12px}
.ai-panel input,.ai-panel select,.ai-panel textarea{width:100%;padding:8px;border-radius:5px;border:1px solid #3c3c3c;background:#1e1e1e;color:#ddd;font:inherit}
.ai-panel textarea{min-height:110px;resize:vertical}
.ai-note{color:#999;font-size:12px;line-height:1.5}
.ai-answer{white-space:pre-wrap;line-height:1.5;padding:10px;border-radius:5px;background:#1e1e1e;border:1px solid #333}
.ai-answer:empty{display:none}
.ai-answer.error{border-color:#a52b36;color:#ffb3b9}
@media(max-width:900px){
.workspace{grid-template-columns:140px 1fr}
.preview{display:none}
}
@media(max-width:600px){
.bar{padding:0 6px}
.bar input{width:115px!important}
.bar strong{display:none}
.small{padding:7px}
.workspace{grid-template-columns:105px 1fr}
}
</style>

<div class="ide">
<div class="bar">
<div style="display:flex;align-items:center;gap:8px">
<input id="slug" value="${escapeHtml(slug)}" placeholder="seitenname" style="width:200px;padding:8px;color:#111;background:#fff" ${isExistingPage ? 'readonly' : ''}>
<strong>GetVexel Editor</strong>
</div>
<div class="actions">
<button class="small secondary" id="ai-toggle" type="button">✦ KI</button>
<button class="small secondary" id="save" type="button">Speichern</button>
<button class="small" id="publish" type="button">Veröffentlichen</button>
</div>
</div>

<div class="workspace">
<aside class="explorer">
<strong>EXPLORER</strong>
<button class="file active" type="button" data-file="html">index.html</button>
<button class="file" type="button" data-file="css">styles.css</button>
<button class="file" type="button" data-file="js">script.js</button>
</aside>

<section class="editor">
<div class="tabname" id="tabname">index.html</div>
<textarea id="code" class="code" spellcheck="false"></textarea>
</section>

<section class="preview">
<div class="previewbar">
<strong>Live-Vorschau</strong>
<button class="small secondary" id="refresh" type="button">Aktualisieren</button>
</div>
<iframe id="preview" class="previewframe" title="Live-Vorschau" sandbox="allow-scripts allow-forms allow-modals"></iframe>
</section>
</div>

<aside class="ai-panel" id="ai-panel" hidden>
<div class="ai-head">
<strong>✦ KI-Assistent</strong>
<button class="small secondary" id="ai-close" type="button" aria-label="Schließen">✕</button>
</div>
<div>
<label for="ai-provider">KI</label>
<select id="ai-provider">
<option value="cloudflare">GetVexel-KI (inklusive, mit Tageslimit)</option>
<option value="anthropic">Eigene KI: Anthropic (Claude)</option>
<option value="openai">Eigene KI: OpenAI-kompatibel</option>
</select>
</div>
<div id="ai-own" hidden>
<label for="ai-key">API-Schlüssel</label>
<input id="ai-key" type="password" autocomplete="off" spellcheck="false">
<br><br>
<label for="ai-model">Modell</label>
<input id="ai-model" spellcheck="false">
<div id="ai-base-wrap"><br>
<label for="ai-base">Basis-URL</label>
<input id="ai-base" placeholder="https://api.openai.com/v1" spellcheck="false">
</div>
<p class="ai-note">Dein Schlüssel wird nur in deinem Browser gespeichert und bei jeder Anfrage direkt an den Anbieter weitergeleitet. GetVexel speichert ihn nicht.</p>
</div>
<div class="ai-note" id="ai-usage"></div>
<div>
<label for="ai-prompt">Was soll die KI tun?</label>
<textarea id="ai-prompt" placeholder="z. B. Erstelle eine Startseite für ein Café mit Speisekarte und Kontaktformular"></textarea>
</div>
<div class="actions">
<button class="small" id="ai-run" type="button">Ausführen</button>
<button class="small secondary" id="ai-undo" type="button" hidden>Rückgängig</button>
</div>
<div class="ai-answer" id="ai-answer"></div>
</aside>

<div class="status" style="display:flex;justify-content:space-between"><span id="position">Zeile 1, Spalte 1</span><span id="pubstatus"></span></div>
</div>

<script>
window.__GETVEXEL_PROJECT__=${projectJson};
window.__GETVEXEL_EDIT__=${isExistingPage ? 'true' : 'false'};
window.__GETVEXEL_PUBLISHED__=${page?.published ? 'true' : 'false'};
window.__GETVEXEL_PAGES_ORIGIN__=${JSON.stringify(pagesOrigin).replace(/</g, '\\u003C')};
</script>
<script src="/editor.js?v=20261205-4" defer></script>
`);
}

// ============================================================
// EDITOR JAVASCRIPT
// ============================================================

function editorScript() {
  return String.raw`(() => {
    function boot() {
      const code = document.querySelector('#code');
      const preview = document.querySelector('#preview');

      if (!code || !preview) return;

      const initial = window.__GETVEXEL_PROJECT__ || {};

      const files = {
        html: String(initial.html || ''),
        css: String(initial.css || ''),
        js: String(initial.js || '')
      };

      const names = {
        html: 'index.html',
        css: 'styles.css',
        js: 'script.js'
      };

      let active = 'html';
      let isExisting = Boolean(window.__GETVEXEL_EDIT__);
      let saving = false;
      let dirty = false;
      let editVersion = 0;

      window.addEventListener('beforeunload', event => {
        if (!dirty) return;
        event.preventDefault();
        event.returnValue = '';
      });

      function saveCurrent() {
        files[active] = code.value;
      }

      function updateCursor() {
        const before = code.value
          .slice(0, code.selectionStart)
          .split('\n');

        const position = document.querySelector('#position');

        if (position) {
          position.textContent =
            'Zeile ' + before.length +
            ', Spalte ' + (before[before.length - 1].length + 1);
        }
      }

      function updatePreview() {
        saveCurrent();

        // Muss sich genauso verhalten wie combineProject() auf dem Server.
        const css = files.css
          .replace(/<\/?style[^>]*>/gi, '')
          .replace(/<\/style/gi, '<\\/style');
        const js = files.js.replace(/<\/script/gi, '<\\/script');

        let html;

        if (/<html[\s>]/i.test(files.html)) {
          html = files.html;

          if (css) {
            if (/<\/head>/i.test(html)) {
              html = html.replace(
                /<\/head>/i,
                () => '<style>' + css + '</style></head>'
              );
            } else {
              html += '<style>' + css + '</style>';
            }
          }

          if (js) {
            const open = '<scr' + 'ipt>';
            const close = '</scr' + 'ipt>';

            if (/<\/body>/i.test(html)) {
              html = html.replace(
                /<\/body>/i,
                () => open + js + close + '</body>'
              );
            } else {
              html += open + js + close;
            }
          }
        } else {
          const open = '<scr' + 'ipt>';
          const close = '</scr' + 'ipt>';

          html =
            '<!doctype html><html lang="de"><head>' +
            '<meta charset="utf-8">' +
            '<meta name="viewport" content="width=device-width,initial-scale=1">' +
            '<style>' + css + '</style>' +
            '</head><body>' +
            files.html +
            (js ? open + js + close : '') +
            '</body></html>';
        }

        preview.srcdoc = html;
      }

      function openFile(name) {
        saveCurrent();

        active = name;
        code.value = files[name] || '';

        const tab = document.querySelector('#tabname');

        if (tab) tab.textContent = names[name];

        document.querySelectorAll('.file').forEach(button => {
          button.classList.toggle(
            'active',
            button.dataset.file === name
          );
        });

        updateCursor();
        updatePreview();
        code.focus();
      }

      document.querySelectorAll('.file').forEach(button => {
        button.addEventListener('click', () => {
          openFile(button.dataset.file);
        });
      });

      code.addEventListener('input', () => {
        dirty = true;
        editVersion++;
        updatePublishStatus();
        saveCurrent();
        updateCursor();
        updatePreview();
      });

      code.addEventListener('keyup', updateCursor);
      code.addEventListener('click', updateCursor);

      code.addEventListener('keydown', event => {
        if (event.key !== 'Tab') return;

        event.preventDefault();

        const start = code.selectionStart;
        const end = code.selectionEnd;

        code.setRangeText('  ', start, end, 'end');
        dirty = true;
        editVersion++;

        saveCurrent();
        updateCursor();
        updatePreview();
      });

      document.querySelector('#refresh')?.addEventListener(
        'click',
        updatePreview
      );

      let published = Boolean(window.__GETVEXEL_PUBLISHED__);

      function updatePublishStatus() {
        const el = document.querySelector('#pubstatus');
        if (!el) return;
        el.textContent = published
          ? (dirty ? 'Veröffentlicht · ungespeicherte Änderungen' : 'Veröffentlicht')
          : 'Entwurf – nicht öffentlich';
      }

      async function saveProject(publish) {
        if (saving) return null;

        saveCurrent();

        const slugInput = document.querySelector('#slug');

        const slug = slugInput
          ? slugInput.value.trim().toLowerCase()
              .replace(/\s+/g, '-')
              .replace(/[^a-z0-9-_]/g, '')
              .slice(0, 80)
          : '';

        if (!slug) {
          alert('Bitte zuerst einen Seitennamen eingeben.');
          return null;
        }

        saving = true;
        const savedVersion = editVersion;

        const saveButton = document.querySelector('#save');
        const publishButton = document.querySelector('#publish');

        if (saveButton) saveButton.disabled = true;
        if (publishButton) publishButton.disabled = true;

        try {
          const response = await fetch(
            isExisting
              ? '/api/pages/' + encodeURIComponent(slug)
              : '/api/pages',
            {
              method: isExisting ? 'PUT' : 'POST',
              headers: {
                'Content-Type': 'application/json'
              },
              body: JSON.stringify({
                slug,
                project: files,
                publish: publish === true
              })
            }
          );

          if (!response.ok) {
            alert(await response.text());
            return null;
          }

          isExisting = true;
          // Änderungen während des Speicherns bleiben ungespeichert markiert.
          dirty = editVersion !== savedVersion;
          window.__GETVEXEL_EDIT__ = true;
          if (publish === true) published = true;
          updatePublishStatus();

          if (slugInput) {
            slugInput.value = slug;
            slugInput.readOnly = true;
          }

          return { slug };
        } catch {
          alert('Verbindung fehlgeschlagen. Bitte erneut versuchen.');
          return null;
        } finally {
          saving = false;

          if (saveButton) saveButton.disabled = false;
          if (publishButton) publishButton.disabled = false;
        }
      }

      document.querySelector('#save')?.addEventListener(
        'click',
        async () => {
          const result = await saveProject(false);

          if (result) {
            alert(
              published
                ? 'Entwurf gespeichert. Die öffentliche Version bleibt unverändert, bis du auf „Veröffentlichen“ klickst.'
                : 'Entwurf gespeichert. Die Seite ist noch nicht öffentlich.'
            );
          }
        }
      );

      document.querySelector('#publish')?.addEventListener(
        'click',
        async () => {
          const popup = window.open('about:blank', '_blank');

          if (popup) {
            popup.document.write(
              '<!doctype html><html><head><title>GetVexel</title></head>' +
              '<body style="background:#0b1220;color:white;font-family:system-ui;padding:50px;text-align:center">' +
              '<h2>Deine Website wird vorbereitet ...</h2>' +
              '<p>Bitte einen Moment warten.</p></body></html>'
            );
          }

          const result = await saveProject(true);

          if (!result) {
            if (popup && !popup.closed) popup.close();
            return;
          }

          // Direkt auf der Seiten-Domain öffnen, damit Namen wie
          // "dashboard" nicht auf interne Routen der Hauptdomain fallen.
          const target =
            (window.__GETVEXEL_PAGES_ORIGIN__ || location.origin) +
            '/' + encodeURIComponent(result.slug);

          if (popup && !popup.closed) {
            popup.location.replace(target);
          } else {
            alert(
              'Deine Website wurde veröffentlicht. Öffne sie hier:\n' +
              target
            );
          }
        }
      );

      // ---------------- KI-Assistent ----------------

      const AI_SETTINGS_KEY = 'getvexel-ai-settings';
      const aiPanel = document.querySelector('#ai-panel');
      const aiProvider = document.querySelector('#ai-provider');
      const aiKey = document.querySelector('#ai-key');
      const aiModel = document.querySelector('#ai-model');
      const aiBase = document.querySelector('#ai-base');
      const aiPrompt = document.querySelector('#ai-prompt');
      const aiRun = document.querySelector('#ai-run');
      const aiUndo = document.querySelector('#ai-undo');
      const aiAnswer = document.querySelector('#ai-answer');
      const aiUsage = document.querySelector('#ai-usage');
      const aiDefaults = {
        anthropic: { model: 'claude-opus-5-5' },
        openai: { model: '', baseUrl: '' }
      };

      let aiSettings = { provider: 'cloudflare', anthropic: {}, openai: {} };
      let aiUndoSnapshot = null;

      try {
        const stored = JSON.parse(localStorage.getItem(AI_SETTINGS_KEY) || 'null');
        if (stored && typeof stored === 'object') {
          aiSettings = { ...aiSettings, ...stored };
        }
      } catch {}

      function storeAiSettings() {
        try {
          localStorage.setItem(AI_SETTINGS_KEY, JSON.stringify(aiSettings));
        } catch {}
      }

      function readAiFields() {
        const provider = aiProvider.value;
        aiSettings.provider = provider;

        if (provider !== 'cloudflare') {
          aiSettings[provider] = {
            apiKey: aiKey.value.trim(),
            model: aiModel.value.trim(),
            baseUrl: provider === 'openai' ? aiBase.value.trim() : ''
          };
        }

        storeAiSettings();
      }

      function showAiFields() {
        const provider = aiSettings.provider;
        const own = provider !== 'cloudflare';
        const saved = aiSettings[provider] || {};
        const defaults = aiDefaults[provider] || {};

        aiProvider.value = provider;
        document.querySelector('#ai-own').hidden = !own;
        document.querySelector('#ai-base-wrap').hidden = provider !== 'openai';

        if (own) {
          aiKey.value = saved.apiKey || '';
          aiModel.value = saved.model || defaults.model || '';
          aiModel.placeholder = provider === 'openai' ? 'z. B. gpt-4o' : 'claude-opus-5-5';
          aiBase.value = saved.baseUrl || '';
        }

        refreshAiUsage();
      }

      async function refreshAiUsage() {
        if (aiSettings.provider !== 'cloudflare') {
          aiUsage.textContent = 'Eigene KI: Es gilt kein GetVexel-Limit, die Kosten laufen über dein eigenes Konto.';
          return;
        }

        aiUsage.textContent = '';

        try {
          const response = await fetch('/api/ai');
          if (!response.ok) return;
          const usage = await response.json();
          showAiUsage(usage);
        } catch {}
      }

      function showAiUsage(usage) {
        if (!usage) return;
        aiUsage.textContent =
          'Heute noch ' + usage.remaining + ' von ' + usage.limit +
          ' Anfragen an die GetVexel-KI frei.';
      }

      function showAiAnswer(text, isError) {
        aiAnswer.textContent = text;
        aiAnswer.classList.toggle('error', Boolean(isError));
      }

      function applyFiles(next) {
        Object.assign(files, next);
        code.value = files[active] || '';
        dirty = true;
        editVersion++;
        updatePublishStatus();
        updateCursor();
        updatePreview();
      }

      document.querySelector('#ai-toggle')?.addEventListener('click', () => {
        aiPanel.hidden = !aiPanel.hidden;
        if (!aiPanel.hidden) {
          showAiFields();
          aiPrompt.focus();
        }
      });

      document.querySelector('#ai-close')?.addEventListener('click', () => {
        aiPanel.hidden = true;
      });

      aiProvider.addEventListener('change', () => {
        aiSettings.provider = aiProvider.value;
        storeAiSettings();
        showAiFields();
      });

      [aiKey, aiModel, aiBase].forEach(input => {
        input.addEventListener('change', readAiFields);
      });

      aiRun.addEventListener('click', async () => {
        const prompt = aiPrompt.value.trim();

        if (!prompt) {
          showAiAnswer('Bitte beschreibe zuerst, was die KI tun soll.', true);
          return;
        }

        readAiFields();
        saveCurrent();

        const provider = aiSettings.provider;
        const settings = provider === 'cloudflare'
          ? { provider }
          : { provider, ...aiSettings[provider] };

        const snapshot = { ...files };

        aiRun.disabled = true;
        aiRun.textContent = 'KI arbeitet …';
        showAiAnswer('', false);

        try {
          const response = await fetch('/api/ai', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ prompt, project: files, settings })
          });

          if (!response.ok) {
            showAiAnswer(await response.text(), true);
            if (provider === 'cloudflare') refreshAiUsage();
            return;
          }

          const data = await response.json();
          const changed = Object.keys(data.files || {});

          if (changed.length) {
            aiUndoSnapshot = snapshot;
            aiUndo.hidden = false;
            applyFiles(data.files);
          }

          showAiAnswer(
            (data.explanation || 'Fertig.') +
            (changed.length
              ? '\n\nGeändert: ' + changed.map(key => names[key]).join(', ') +
                '\nNoch nicht gespeichert.'
              : '\n\nEs wurden keine Dateien geändert.'),
            false
          );

          showAiUsage(data.usage);
          aiPrompt.value = '';
        } catch {
          showAiAnswer('Verbindung fehlgeschlagen. Bitte erneut versuchen.', true);
        } finally {
          aiRun.disabled = false;
          aiRun.textContent = 'Ausführen';
        }
      });

      aiUndo.addEventListener('click', () => {
        if (!aiUndoSnapshot) return;
        applyFiles(aiUndoSnapshot);
        aiUndoSnapshot = null;
        aiUndo.hidden = true;
        showAiAnswer('Die Änderungen der KI wurden rückgängig gemacht.', false);
      });

      // Textfeld zuerst füllen: openFile() speichert den aktuellen
      // Textfeld-Inhalt, und das leere Textfeld würde sonst den
      // geladenen HTML-Code überschreiben.
      code.value = files.html;
      openFile('html');
      updatePublishStatus();
    }

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', boot);
    } else {
      boot();
    }
  })();`;
}

// ============================================================
// DASHBOARD-SEITEN LADEN
// ============================================================

async function listUserPages(env, ownerSub) {
  const prefix = `owner:${ownerSub}:`;
  const slugs = new Set();

  // D1 ist sofort konsistent: neu erstellte Seiten erscheinen
  // direkt, auch wenn die KV-Liste noch nicht aktualisiert ist.
  if (env.DB) {
    const result = await env.DB.prepare(
      `SELECT slug FROM reserved_slugs
       WHERE owner_sub=? AND status='complete'`
    ).bind(ownerSub).all();

    for (const row of result.results || []) {
      slugs.add(row.slug);
    }
  }

  // KV-Liste für ältere Seiten, die nicht in D1 stehen.
  let cursor;

  do {
    const result = await env.PAGES_KV.list({
      prefix,
      limit: 1000,
      ...(cursor ? { cursor } : {})
    });

    for (const key of result.keys) {
      slugs.add(key.name.slice(prefix.length));
    }

    cursor = result.list_complete ? undefined : result.cursor;
  } while (cursor);

  // Besitz parallel statt nacheinander prüfen.
  const checked = await Promise.all(
    [...slugs].map(async slug => {
      const meta = await env.PAGES_KV.get(`meta:${slug}`, 'json');
      return meta && meta.owner === ownerSub
        ? {
            slug,
            published: isPublished(meta),
            hasChanges: isPublished(meta) &&
              Boolean(meta.publishedAt) &&
              meta.updatedAt > meta.publishedAt
          }
        : null;
    })
  );

  const pages = checked.filter(Boolean);

  pages.sort((a, b) => a.slug.localeCompare(b.slug));

  return pages;
}

// ============================================================
// KI-ASSISTENT
// ============================================================

// Eingebaute KI (Cloudflare Workers AI) – Anfragen pro Nutzer und Tag.
const AI_DAILY_LIMIT = 20;
const CLOUDFLARE_AI_MODEL = '@cf/qwen/qwen2.5-coder-32b-instruct';
// Das Cloudflare-Modell hat ein kleines Kontextfenster.
const CLOUDFLARE_AI_MAX_INPUT = 60_000;

// Gemini wird als eingebaute KI genutzt, sobald das Secret
// GEMINI_API_KEY gesetzt ist. Modell über die Variable GEMINI_MODEL änderbar.
const GEMINI_DEFAULT_MODEL = 'gemini-3.1-flash-lite';
const GEMINI_MAX_INPUT = 400_000;

function builtInAiMaxInput(env) {
  return env.GEMINI_API_KEY ? GEMINI_MAX_INPUT : CLOUDFLARE_AI_MAX_INPUT;
}

const ANTHROPIC_DEFAULT_MODEL = 'claude-opus-5-5';
// Modelle, die Effort und serverseitige Fallbacks bei Ablehnungen kennen.
const ANTHROPIC_EFFORT_MODELS = new Set([
  'claude-fable-5-2', 'claude-fable-5-1', 'claude-fable-5',
  'claude-opus-5-5', 'claude-opus-5',
  'claude-sonnet-5-5', 'claude-sonnet-5', 'claude-haiku-5-5'
]);
const ANTHROPIC_FALLBACK_MODELS = new Set([
  'claude-fable-5-2', 'claude-fable-5-1',
  'claude-opus-5-5', 'claude-opus-5', 'claude-sonnet-5-5'
]);

const AI_SYSTEM_PROMPT = `Du bist der KI-Assistent im GetVexel-Web-Editor.
Ein Projekt besteht aus genau drei Dateien: index.html, styles.css und script.js.
styles.css und script.js werden automatisch in die Seite eingebunden. Füge deshalb in index.html keine <link>- oder <script src>-Verweise auf diese Dateien ein.

Antworte auf Deutsch. Schreibe zuerst eine kurze Erklärung (höchstens drei Sätze), was du geändert hast.
Gib danach jede Datei, die du änderst, VOLLSTÄNDIG in einem eigenen Codeblock aus:
\`\`\`html für index.html, \`\`\`css für styles.css und \`\`\`js für script.js.
Dateien, die du nicht änderst, lässt du komplett weg. Gib keine anderen Codeblöcke aus.`;

let aiTableReady = false;

async function ensureAiTable(env) {
  if (aiTableReady) return;

  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ai_usage (
       owner_sub TEXT NOT NULL,
       day TEXT NOT NULL,
       count INTEGER NOT NULL DEFAULT 0,
       PRIMARY KEY (owner_sub, day)
     )`
  ).run();

  aiTableReady = true;
}

function aiDay() {
  return new Date().toISOString().slice(0, 10);
}

async function aiUsage(env, ownerSub) {
  await ensureAiTable(env);

  const row = await env.DB.prepare(
    'SELECT count FROM ai_usage WHERE owner_sub=? AND day=?'
  ).bind(ownerSub, aiDay()).first();

  const used = row?.count ?? 0;

  return {
    limit: AI_DAILY_LIMIT,
    used,
    remaining: Math.max(0, AI_DAILY_LIMIT - used)
  };
}

// Reserviert atomar eine Anfrage. Gibt false zurück, wenn das Limit erreicht ist.
async function reserveAiRequest(env, ownerSub) {
  await ensureAiTable(env);

  const result = await env.DB.prepare(
    `INSERT INTO ai_usage (owner_sub, day, count) VALUES (?, ?, 1)
     ON CONFLICT (owner_sub, day)
     DO UPDATE SET count = count + 1 WHERE count < ?`
  ).bind(ownerSub, aiDay(), AI_DAILY_LIMIT).run();

  return result.meta.changes > 0;
}

async function releaseAiRequest(env, ownerSub) {
  await env.DB.prepare(
    `UPDATE ai_usage SET count = count - 1
     WHERE owner_sub=? AND day=? AND count > 0`
  ).bind(ownerSub, aiDay()).run();
}

function aiUserMessage(prompt, project) {
  return `Aktuelle Dateien:

index.html:
\`\`\`html
${project.html}
\`\`\`

styles.css:
\`\`\`css
${project.css}
\`\`\`

script.js:
\`\`\`js
${project.js}
\`\`\`

Auftrag:
${prompt}`;
}

function parseAiAnswer(text) {
  const files = {};
  const block = /```(html|css|js|javascript)[^\n]*\n([\s\S]*?)```/gi;

  let match;

  while ((match = block.exec(text))) {
    const type = match[1].toLowerCase();
    const key = type === 'javascript' ? 'js' : type;
    files[key] = match[2].replace(/\n$/, '');
  }

  const explanation = text
    .replace(block, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  // Ein offener Codeblock bedeutet, dass die Antwort abgeschnitten wurde.
  const unclosed = (text.replace(block, '').match(/```/g) || []).length > 0;

  return { files, explanation, unclosed };
}

class AiError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.status = status;
  }
}

async function runGemini(env, message) {
  const model = env.GEMINI_MODEL || GEMINI_DEFAULT_MODEL;

  const response = await fetch(
    `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        // Schlüssel im Header statt in der URL, damit er nicht in Logs landet.
        'x-goog-api-key': env.GEMINI_API_KEY
      },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: AI_SYSTEM_PROMPT }] },
        contents: [{ role: 'user', parts: [{ text: message }] }],
        generationConfig: { maxOutputTokens: 32768 }
      })
    }
  );

  if (response.status === 429) {
    throw new AiError(
      'Die GetVexel-KI ist gerade ausgelastet. Bitte später erneut versuchen oder eine eigene KI nutzen.',
      429
    );
  }

  if (!response.ok) {
    // Schlüssel- oder Konfigurationsfehler nur loggen, nicht an Nutzer geben.
    console.error('Gemini request failed:', response.status);
    throw new AiError('Die GetVexel-KI ist gerade nicht erreichbar.', 502);
  }

  const data = await response.json();

  if (data?.promptFeedback?.blockReason) {
    throw new AiError('Die KI hat diese Anfrage abgelehnt.', 422);
  }

  const candidate = data?.candidates?.[0];

  if (!candidate || ['SAFETY', 'PROHIBITED_CONTENT', 'BLOCKLIST', 'SPII'].includes(candidate.finishReason)) {
    throw new AiError('Die KI hat diese Anfrage abgelehnt.', 422);
  }

  if (candidate.finishReason === 'MAX_TOKENS') {
    throw new AiError(
      'Die Antwort der KI war zu lang und wurde abgeschnitten. Bitte formuliere den Auftrag kleiner.',
      422
    );
  }

  return (candidate.content?.parts || [])
    .filter(part => typeof part.text === 'string' && !part.thought)
    .map(part => part.text)
    .join('');
}

async function runBuiltInAi(env, message) {
  return env.GEMINI_API_KEY
    ? runGemini(env, message)
    : runCloudflareAi(env, message);
}

async function runCloudflareAi(env, message) {
  if (!env.AI) {
    throw new AiError('Die eingebaute KI ist nicht konfiguriert.', 500);
  }

  const result = await env.AI.run(CLOUDFLARE_AI_MODEL, {
    messages: [
      { role: 'system', content: AI_SYSTEM_PROMPT },
      { role: 'user', content: message }
    ],
    max_tokens: 4096
  });

  return String(result?.response || '');
}

async function runAnthropic(settings, message) {
  const client = new Anthropic({ apiKey: settings.apiKey, maxRetries: 1 });
  const model = settings.model || ANTHROPIC_DEFAULT_MODEL;

  const params = {
    model,
    max_tokens: 16000,
    system: AI_SYSTEM_PROMPT,
    messages: [{ role: 'user', content: message }]
  };

  if (ANTHROPIC_EFFORT_MODELS.has(model)) {
    params.output_config = { effort: 'high' };
  }

  let response;

  try {
    response = ANTHROPIC_FALLBACK_MODELS.has(model)
      ? await client.beta.messages.create({
          ...params,
          betas: ['server-side-fallback-2026-07-01'],
          fallbacks: 'default'
        })
      : await client.messages.create(params);
  } catch (error) {
    if (error instanceof Anthropic.AuthenticationError) {
      throw new AiError('Der Anthropic-API-Schlüssel ist ungültig.', 400);
    } else if (error instanceof Anthropic.PermissionDeniedError) {
      throw new AiError('Dein Anthropic-Konto hat keinen Zugriff auf dieses Modell.', 400);
    } else if (error instanceof Anthropic.NotFoundError) {
      throw new AiError(`Das Modell „${model}“ gibt es nicht.`, 400);
    } else if (error instanceof Anthropic.BadRequestError) {
      throw new AiError('Anthropic hat die Anfrage abgelehnt: ' + error.message, 400);
    } else if (error instanceof Anthropic.RateLimitError) {
      throw new AiError('Anthropic-Limit erreicht. Bitte kurz warten.', 429);
    } else if (error instanceof Anthropic.APIError) {
      throw new AiError(`Anthropic-Fehler (${error.status ?? 'Verbindung'}).`, 502);
    }

    throw error;
  }

  if (response.stop_reason === 'refusal') {
    throw new AiError('Die KI hat diese Anfrage abgelehnt.', 422);
  }

  return response.content
    .filter(block => block.type === 'text')
    .map(block => block.text)
    .join('');
}

// Eigene KI über eine OpenAI-kompatible Schnittstelle
// (OpenAI, Mistral, Groq, OpenRouter, eigener Server usw.).
async function runOpenAiCompatible(settings, message) {
  let base;

  try {
    base = new URL(settings.baseUrl || 'https://api.openai.com/v1');
  } catch {
    throw new AiError('Die Basis-URL ist ungültig.', 400);
  }

  if (base.protocol !== 'https:' || base.username || base.password) {
    throw new AiError('Die Basis-URL muss mit https:// beginnen.', 400);
  }

  if (!settings.model) {
    throw new AiError('Bitte ein Modell angeben.', 400);
  }

  const response = await fetch(
    base.href.replace(/\/+$/, '') + '/chat/completions',
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${settings.apiKey}`
      },
      body: JSON.stringify({
        model: settings.model,
        messages: [
          { role: 'system', content: AI_SYSTEM_PROMPT },
          { role: 'user', content: message }
        ]
      })
    }
  );

  if (response.status === 401 || response.status === 403) {
    throw new AiError('Der API-Schlüssel ist ungültig.', 400);
  }

  if (!response.ok) {
    throw new AiError(`Die KI-Schnittstelle meldet Fehler ${response.status}.`, 502);
  }

  let data;

  try {
    data = await response.json();
  } catch {
    throw new AiError('Die KI-Schnittstelle hat keine gültige Antwort gesendet.', 502);
  }

  return String(data?.choices?.[0]?.message?.content || '');
}

function validateAiSettings(raw) {
  const provider = String(raw?.provider || 'cloudflare');

  if (!['cloudflare', 'anthropic', 'openai'].includes(provider)) {
    throw new AiError('Unbekannter KI-Anbieter.', 400);
  }

  const settings = {
    provider,
    apiKey: String(raw?.apiKey || '').trim(),
    model: String(raw?.model || '').trim().slice(0, 200),
    baseUrl: String(raw?.baseUrl || '').trim().slice(0, 500)
  };

  if (provider !== 'cloudflare' && !settings.apiKey) {
    throw new AiError('Bitte einen API-Schlüssel eingeben.', 400);
  }

  return settings;
}

// ============================================================
// ROUTER
// ============================================================

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    let path;

    try {
      path = decodeURIComponent(url.pathname)
        .replace(/^\/+|\/+$/g, '');
    } catch {
      return textResponse('Ungültiger Pfad.', 400);
    }

    if (!assertSameOrigin(request, url)) {
      return textResponse(
        'Cross-Origin-Anfrage nicht erlaubt.',
        403
      );
    }

    try {
      // ------------------------------------------------------
      // GRUNDLEGENDE KONFIGURATION
      // ------------------------------------------------------

      if (!env.PAGES_KV) {
        return textResponse('PAGES_KV ist nicht konfiguriert.', 500);
      }

      // ------------------------------------------------------
      // EDITOR JAVASCRIPT
      // ------------------------------------------------------

      if (path === 'editor.js' && request.method === 'GET') {
        return new Response(editorScript(), {
          headers: {
            'Content-Type': 'application/javascript; charset=utf-8',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
          }
        });
      }

      // ------------------------------------------------------
      // GOOGLE LOGIN STARTEN
      // ------------------------------------------------------

      if (path === 'auth/google' && request.method === 'GET') {
        if (
          !env.GOOGLE_CLIENT_ID ||
          !env.GOOGLE_CLIENT_SECRET ||
          !env.SESSION_SECRET
        ) {
          return textResponse(
            'Google-OAuth ist nicht vollständig konfiguriert.',
            500
          );
        }

        const state = crypto.randomUUID();
        const nonce = crypto.randomUUID();

        const verifier = base64Url(
          crypto.getRandomValues(new Uint8Array(32))
        );

        const challenge = await sha256Base64Url(verifier);

        const callback = `${url.origin}/auth/callback`;

        const authorize = new URL(
          'https://accounts.google.com/o/oauth2/v2/auth'
        );

        authorize.searchParams.set('client_id', env.GOOGLE_CLIENT_ID);
        authorize.searchParams.set('redirect_uri', callback);
        authorize.searchParams.set('response_type', 'code');
        authorize.searchParams.set('scope', 'openid email profile');
        authorize.searchParams.set('prompt', 'select_account');
        authorize.searchParams.set('state', state);
        authorize.searchParams.set('nonce', nonce);
        authorize.searchParams.set('code_challenge', challenge);
        authorize.searchParams.set('code_challenge_method', 'S256');

        const stateData = base64Url(
          new TextEncoder().encode(
            JSON.stringify({ state, nonce, verifier })
          )
        );

        return redirect(
          authorize.toString(),
          302,
          [cookie(STATE_COOKIE, stateData, 'Max-Age=600')]
        );
      }

      // ------------------------------------------------------
      // GOOGLE CALLBACK
      // ------------------------------------------------------

      if (path === 'auth/callback' && request.method === 'GET') {
        const clearState = cookie(
          STATE_COOKIE,
          '',
          'Max-Age=0'
        );

        try {
          if (
            !env.GOOGLE_CLIENT_ID ||
            !env.GOOGLE_CLIENT_SECRET ||
            !env.SESSION_SECRET
          ) {
            throw new Error('OAuth nicht konfiguriert.');
          }

          const code = url.searchParams.get('code');
          const state = url.searchParams.get('state');
          const stateCookie = getCookie(request, STATE_COOKIE);

          if (!code || !state || !stateCookie) {
            return new Response(
              'Ungültige OAuth-Anmeldung.',
              {
                status: 400,
                headers: {
                  'Content-Type': 'text/plain; charset=utf-8',
                  'Set-Cookie': clearState
                }
              }
            );
          }

          let stateData;

          try {
            stateData = JSON.parse(
              new TextDecoder().decode(unbase64Url(stateCookie))
            );
          } catch {
            return new Response('Ungültiger OAuth-State.', {
              status: 400,
              headers: { 'Set-Cookie': clearState }
            });
          }

          if (state !== stateData.state) {
            return new Response('Ungültiger OAuth-State.', {
              status: 400,
              headers: { 'Set-Cookie': clearState }
            });
          }

          const tokenResponse = await fetch(
            'https://oauth2.googleapis.com/token',
            {
              method: 'POST',
              headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
              },
              body: new URLSearchParams({
                code,
                client_id: env.GOOGLE_CLIENT_ID,
                client_secret: env.GOOGLE_CLIENT_SECRET,
                redirect_uri: `${url.origin}/auth/callback`,
                grant_type: 'authorization_code',
                code_verifier: stateData.verifier
              })
            }
          );

          if (!tokenResponse.ok) {
            return new Response(
              'Google-Anmeldung fehlgeschlagen.',
              {
                status: 401,
                headers: { 'Set-Cookie': clearState }
              }
            );
          }

          const tokens = await tokenResponse.json();

          if (!tokens.id_token) {
            return new Response('Google-ID-Token fehlt.', {
              status: 401,
              headers: { 'Set-Cookie': clearState }
            });
          }

          const claims = await verifyGoogleIdToken(
            tokens.id_token,
            env.GOOGLE_CLIENT_ID,
            stateData.nonce
          );

          if (
            !claims.sub ||
            !claims.email ||
            claims.email_verified !== true
          ) {
            return new Response('Google-Konto ungültig.', {
              status: 401,
              headers: { 'Set-Cookie': clearState }
            });
          }

          const signed = await signSession(
            env.SESSION_SECRET,
            {
              sub: claims.sub,
              email: claims.email,
              name: claims.name || '',
              exp: Date.now() + SESSION_DURATION
            }
          );

          return redirect(
            `${url.origin}/dashboard`,
            303,
            [
              cookie(SESSION_COOKIE, signed, 'Max-Age=604800'),
              clearState
            ]
          );
        } catch (error) {
          console.error('OAuth callback error:', error.name);

          return new Response(
            'Google-Anmeldung konnte nicht abgeschlossen werden.',
            {
              status: 500,
              headers: { 'Set-Cookie': clearState }
            }
          );
        }
      }

      // ------------------------------------------------------
      // LOGOUT
      // ------------------------------------------------------

      if (path === 'auth/logout' && request.method === 'POST') {
        return redirect(
          `${url.origin}/`,
          303,
          [
            cookie(SESSION_COOKIE, '', 'Max-Age=0'),
            cookie(STATE_COOKIE, '', 'Max-Age=0')
          ]
        );
      }

      // ------------------------------------------------------
      // STARTSEITE
      // ------------------------------------------------------

      if (path === '' && request.method === 'GET') {
        const user = await currentUser(request, env);

        if (user) {
          return redirect(`${url.origin}/dashboard`);
        }

        return new Response(landingPage(), {
          headers: privateHeaders()
        });
      }

      // ------------------------------------------------------
      // DASHBOARD
      // ------------------------------------------------------

      if (path === 'dashboard' || path.startsWith('dashboard/')) {
        if (request.method !== 'GET') {
          return textResponse('Method nicht erlaubt.', 405);
        }

        const user = await currentUser(request, env);

        if (!user) {
          return redirect(`${url.origin}/auth/google`);
        }

        if (path === 'dashboard') {
          const pages = await listUserPages(env, user.sub);

          const pagesOrigin = getPagesOrigin(env, url);

          return new Response(
            dashboard(user, pages, pagesOrigin),
            { headers: privateHeaders() }
          );
        }

        // Neues leeres Projekt

        if (path === 'dashboard/new') {
          return new Response(editorPage(null, getPagesOrigin(env, url)), {
            headers: privateHeaders()
          });
        }

        // Bestehendes Projekt bearbeiten

        if (path.startsWith('dashboard/edit/')) {
          const slug = cleanSlug(
            path.slice('dashboard/edit/'.length)
          );

          if (!slug) {
            return textResponse('Ungültiger Seitenname.', 400);
          }

          const meta = await env.PAGES_KV.get(
            `meta:${slug}`,
            'json'
          );

          if (!meta || meta.owner !== user.sub) {
            return textResponse('Seite nicht gefunden.', 404);
          }

          const html = await env.PAGES_KV.get(`page:${slug}`);

          const project = await env.PAGES_KV.get(
            `project:${slug}`,
            'json'
          );

          return new Response(
            editorPage({
              slug,
              html: html || '',
              project,
              published: isPublished(meta)
            }, getPagesOrigin(env, url)),
            { headers: privateHeaders() }
          );
        }

        return textResponse('Seite nicht gefunden.', 404);
      }

      // ------------------------------------------------------
      // DATENBANKEN-SEITE
      // ------------------------------------------------------

      if (path === 'databases' && request.method === 'GET') {
        const user = await currentUser(request, env);

        if (!user) {
          return redirect(`${url.origin}/auth/google`);
        }

        if (!env.DB) {
          return textResponse('D1 ist nicht konfiguriert.', 500);
        }

        const result = await env.DB.prepare(
          `SELECT id, name
           FROM user_databases
           WHERE owner_sub=?
           ORDER BY name`
        ).bind(user.sub).all();

        const cards = (result.results || []).map(db => `
<article class="card row">
<strong>${escapeHtml(db.name)}</strong>
<div class="actions">
<button class="danger" data-delete-db="${escapeHtml(db.id)}" type="button">Löschen</button>
</div>
</article>`).join('');

        return new Response(
          shell('Datenbanken', `
<div class="top">
<div>
<div class="brand">Meine Datenbanken</div>
</div>
<a class="button secondary" href="/dashboard">Zum Dashboard</a>
</div>

<div class="card">
<h2>Neue Datenbank</h2>
<form id="create-db">
<input id="db-name" maxlength="40" placeholder="Datenbankname" required>
<br><br>
<button type="submit">Datenbank erstellen</button>
</form>
</div>

<h2>Deine Datenbanken</h2>
${cards || '<div class="card"><p>Noch keine Datenbank erstellt.</p></div>'}

<script>
document.querySelector('#create-db').addEventListener('submit', async event => {
  event.preventDefault();

  const button = event.submitter;
  button.disabled = true;

  try {
    const response = await fetch('/api/databases', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: document.querySelector('#db-name').value
      })
    });

    if (response.ok) {
      location.reload();
    } else {
      alert(await response.text());
    }
  } finally {
    button.disabled = false;
  }
});

document.querySelectorAll('[data-delete-db]').forEach(button => {
  button.addEventListener('click', async () => {
    if (!confirm('Datenbank wirklich löschen?')) return;

    const response = await fetch(
      '/api/databases/' + encodeURIComponent(button.dataset.deleteDb),
      { method: 'DELETE' }
    );

    if (response.ok) {
      location.reload();
    } else {
      alert(await response.text());
    }
  });
});
</script>
`),
          { headers: privateHeaders() }
        );
      }

      // ------------------------------------------------------
      // DATENBANK-API
      // ------------------------------------------------------

      if (
        path === 'api/databases' ||
        path.startsWith('api/databases/')
      ) {
        const user = await currentUser(request, env);

        if (!user) {
          return textResponse('Anmeldung erforderlich.', 401);
        }

        if (!env.DB) {
          return textResponse('D1 ist nicht konfiguriert.', 500);
        }

        const id = path.startsWith('api/databases/')
          ? path.slice('api/databases/'.length)
          : '';

        if (id && !/^[a-zA-Z0-9-]{1,80}$/.test(id)) {
          return textResponse('Ungültige Datenbank-ID.', 400);
        }

        // Datenbank erstellen

        if (
          request.method === 'POST' &&
          path === 'api/databases'
        ) {
          let body;

          try {
            body = await readJson(request, 65536);
          } catch (error) {
            return textResponse(
              error.message === 'REQUEST_TOO_LARGE'
                ? 'Anfrage zu groß.'
                : 'Ungültige Daten.',
              error.message === 'REQUEST_TOO_LARGE' ? 413 : 400
            );
          }

          if (
            !body ||
            typeof body !== 'object' ||
            Array.isArray(body)
          ) {
            return textResponse('Ungültige Daten.', 400);
          }

          const name = String(body.name || '').trim().slice(0, 40);

          if (!name) {
            return textResponse('Datenbankname fehlt.', 400);
          }

          const databaseId = crypto.randomUUID();

          try {
            await env.DB.prepare(
              `INSERT INTO user_databases(id, owner_sub, name)
               VALUES(?, ?, ?)`
            ).bind(databaseId, user.sub, name).run();
          } catch (error) {
            if (
              String(error.message || error).includes(
                'database limit reached'
              )
            ) {
              return textResponse(
                'Du kannst maximal drei Datenbanken erstellen.',
                409
              );
            }

            throw error;
          }

          return jsonResponse({
            id: databaseId,
            name
          });
        }

        if (!id) {
          return textResponse('Datenbank-ID fehlt.', 400);
        }

        // Datenbankbesitz prüfen

        const owned = await env.DB.prepare(
          `SELECT id, name
           FROM user_databases
           WHERE id=? AND owner_sub=?`
        ).bind(id, user.sub).first();

        if (!owned) {
          return textResponse('Datenbank nicht gefunden.', 404);
        }

        // Eintrag hinzufügen

        if (request.method === 'POST') {
          let body;

          try {
            body = await readJson(request, 65536);
          } catch (error) {
            return textResponse(
              error.message === 'REQUEST_TOO_LARGE'
                ? 'Anfrage zu groß.'
                : 'Ungültige Daten.',
              error.message === 'REQUEST_TOO_LARGE' ? 413 : 400
            );
          }

          if (
            !body ||
            typeof body !== 'object' ||
            Array.isArray(body)
          ) {
            return textResponse('Ungültige Daten.', 400);
          }

          const data = body.data &&
            typeof body.data === 'object' &&
            !Array.isArray(body.data)
              ? body.data
              : {};

          const jsonData = JSON.stringify(data);

          if (jsonData.length > 50000) {
            return textResponse('Datensatz ist zu groß.', 413);
          }

          const itemId = crypto.randomUUID();

          await env.DB.prepare(
            `INSERT INTO database_items
              (id, database_id, owner_sub, name, json_data, created_at)
             VALUES (?, ?, ?, ?, ?, ?)`
          ).bind(
            itemId,
            id,
            user.sub,
            String(body.name || 'Eintrag').slice(0, 80),
            jsonData,
            Date.now()
          ).run();

          return jsonResponse({ id: itemId });
        }

        // Datenbank lesen

        if (request.method === 'GET') {
          const items = await env.DB.prepare(
            `SELECT id, name, json_data, created_at
             FROM database_items
             WHERE database_id=? AND owner_sub=?
             ORDER BY created_at DESC`
          ).bind(id, user.sub).all();

          return jsonResponse({
            database: owned,
            items: items.results || []
          });
        }

        // Datenbank löschen

        if (request.method === 'DELETE') {
          await env.DB.batch([
            env.DB.prepare(
              'DELETE FROM database_items WHERE database_id=? AND owner_sub=?'
            ).bind(id, user.sub),

            env.DB.prepare(
              'DELETE FROM user_databases WHERE id=? AND owner_sub=?'
            ).bind(id, user.sub)
          ]);

          return textResponse('OK');
        }

        return textResponse('Method nicht erlaubt.', 405);
      }

      // ------------------------------------------------------
      // KI-ASSISTENT
      // ------------------------------------------------------

      if (path === 'api/ai') {
        const user = await currentUser(request, env);

        if (!user) {
          return textResponse('Anmeldung erforderlich.', 401);
        }

        if (!env.DB) {
          return textResponse('D1 ist nicht konfiguriert.', 500);
        }

        if (request.method === 'GET') {
          return jsonResponse(await aiUsage(env, user.sub));
        }

        if (request.method !== 'POST') {
          return textResponse('Method nicht erlaubt.', 405);
        }

        let body;

        try {
          body = await readJson(request);
        } catch (error) {
          return textResponse(
            error.message === 'REQUEST_TOO_LARGE'
              ? 'Projekt ist zu groß für die KI.'
              : 'Ungültige Daten.',
            error.message === 'REQUEST_TOO_LARGE' ? 413 : 400
          );
        }

        const prompt = String(body?.prompt || '').trim().slice(0, 4000);

        if (!prompt) {
          return textResponse('Bitte beschreibe, was die KI tun soll.', 400);
        }

        let project;
        let settings;

        try {
          project = normalizeProject(body.project);
          settings = validateAiSettings(body.settings);
        } catch (error) {
          return textResponse(error.message, error.status || 400);
        }

        const message = aiUserMessage(prompt, project);
        const builtIn = settings.provider === 'cloudflare';

        if (builtIn && message.length > builtInAiMaxInput(env)) {
          return textResponse(
            'Dein Projekt ist zu groß für die eingebaute KI. Nutze eine eigene KI.',
            413
          );
        }

        // Nur die eingebaute KI zählt gegen das Tageslimit.
        if (builtIn && !(await reserveAiRequest(env, user.sub))) {
          return textResponse(
            `Du hast dein Tageslimit von ${AI_DAILY_LIMIT} KI-Anfragen erreicht. ` +
            'Morgen geht es weiter – oder du nutzt eine eigene KI.',
            429
          );
        }

        let text;

        try {
          if (builtIn) {
            text = await runBuiltInAi(env, message);
          } else if (settings.provider === 'anthropic') {
            text = await runAnthropic(settings, message);
          } else {
            text = await runOpenAiCompatible(settings, message);
          }
        } catch (error) {
          // Fehlgeschlagene Anfragen zählen nicht gegen das Limit.
          if (builtIn) await releaseAiRequest(env, user.sub);

          if (error instanceof AiError) {
            return textResponse(error.message, error.status);
          }

          console.error('AI request failed:', error.name);
          return textResponse('Die KI ist gerade nicht erreichbar.', 502);
        }

        const answer = parseAiAnswer(text);

        if (answer.unclosed) {
          return textResponse(
            'Die Antwort der KI war zu lang und wurde abgeschnitten. ' +
            'Bitte formuliere den Auftrag kleiner.',
            422
          );
        }

        const merged = { ...project, ...answer.files };
        const size =
          new TextEncoder().encode(merged.html).length +
          new TextEncoder().encode(merged.css).length +
          new TextEncoder().encode(merged.js).length;

        if (size > MAX_PROJECT_SIZE) {
          return textResponse('Das Ergebnis der KI ist zu groß.', 413);
        }

        return jsonResponse({
          explanation: answer.explanation,
          files: answer.files,
          usage: builtIn ? await aiUsage(env, user.sub) : null
        });
      }

      // ------------------------------------------------------
      // BILDER-UPLOAD
      // ------------------------------------------------------

      if (path === 'api/assets' && request.method === 'POST') {
        const user = await currentUser(request, env);

        if (!user) {
          return textResponse('Anmeldung erforderlich.', 401);
        }

        // Bilder-Limit pro Nutzer. KV-Listen sind leicht verzögert,
        // daher ist das ein weiches Limit – reicht gegen Massen-Uploads.
        const existingImages = await env.PAGES_KV.list({
          prefix: `asset-owner:${user.sub}:`,
          limit: MAX_IMAGES_PER_USER
        });

        if (existingImages.keys.length >= MAX_IMAGES_PER_USER) {
          return textResponse(
            `Du kannst maximal ${MAX_IMAGES_PER_USER} Bilder hochladen.`,
            409
          );
        }

        const contentLength = Number(
          request.headers.get('Content-Length') || 0
        );

        if (contentLength > 2_200_000) {
          return textResponse('Upload zu groß.', 413);
        }

        let form;

        try {
          form = await request.formData();
        } catch {
          return textResponse('Ungültiger Upload.', 400);
        }

        const file = form.get('file');

        if (!(file instanceof File)) {
          return textResponse('Keine Bilddatei gefunden.', 400);
        }

        if (!file.size || file.size > MAX_IMAGE_SIZE) {
          return textResponse('Bildgröße nicht erlaubt.', 413);
        }

        const bytes = new Uint8Array(await file.arrayBuffer());
        const type = validImageBytes(bytes);

        if (!type) {
          return textResponse(
            'Nur PNG, JPEG, GIF und WebP sind erlaubt.',
            415
          );
        }

        let binary = '';

        for (let i = 0; i < bytes.length; i += 8192) {
          binary += String.fromCharCode(
            ...bytes.subarray(i, i + 8192)
          );
        }

        const id = crypto.randomUUID();

        await env.PAGES_KV.put(
          `asset:${id}`,
          JSON.stringify({
            owner: user.sub,
            type,
            data: btoa(binary)
          })
        );

        await env.PAGES_KV.put(`asset-owner:${user.sub}:${id}`, '1');

        const pagesOrigin = getPagesOrigin(env, url);

        return jsonResponse({
          url: `${pagesOrigin}/assets/${id}`
        });
      }

      // ------------------------------------------------------
      // ASSET-WEITERLEITUNG
      // ------------------------------------------------------

      if (path.startsWith('assets/') && request.method === 'GET') {
        const pagesOrigin = getPagesOrigin(env, url);

        return redirect(
          `${pagesOrigin}/${path}`,
          302
        );
      }

      // ------------------------------------------------------
      // SEITEN-API
      // ------------------------------------------------------

      if (
        path === 'api/pages' ||
        path.startsWith('api/pages/')
      ) {
        const user = await currentUser(request, env);

        if (!user) {
          return textResponse('Anmeldung erforderlich.', 401);
        }

        const isCollection = path === 'api/pages';

        const slug = isCollection
          ? ''
          : cleanSlug(path.slice('api/pages/'.length));

        if (!isCollection && !slug) {
          return textResponse('Ungültiger Seitenname.', 400);
        }

        // Neue Seite erstellen

        if (
          request.method === 'POST' &&
          isCollection
        ) {
          if (!env.DB) {
            return textResponse('D1 ist nicht konfiguriert.', 500);
          }

          let body;

          try {
            body = await readJson(request);
          } catch (error) {
            return textResponse(
              error.message === 'REQUEST_TOO_LARGE'
                ? 'Projekt ist zu groß.'
                : 'Ungültige Daten.',
              error.message === 'REQUEST_TOO_LARGE' ? 413 : 400
            );
          }

          if (
            !body ||
            typeof body !== 'object' ||
            Array.isArray(body)
          ) {
            return textResponse('Ungültige Daten.', 400);
          }

          const name = cleanSlug(body.slug);

          if (!name) {
            return textResponse('Bitte einen Seitennamen eingeben.', 400);
          }

          if (isReservedSlug(name)) {
            return textResponse(
              'Dieser Seitenname ist für GetVexel reserviert. Bitte wähle einen anderen.',
              400
            );
          }

          let project;

          try {
            project = validateProjectBody(body);
          } catch (error) {
            return textResponse(error.message, 400);
          }

          // Reservierung des Namens

          try {
            await env.DB.prepare(
              `INSERT INTO reserved_slugs(slug, owner_sub, status)
               VALUES(?, ?, 'pending')`
            ).bind(name, user.sub).run();
          } catch (error) {
            const message = String(error.message || error);

            if (
              message.includes('UNIQUE') ||
              message.includes('PRIMARY')
            ) {
              const existing = await env.DB.prepare(
                `SELECT owner_sub, status
                 FROM reserved_slugs
                 WHERE slug=?`
              ).bind(name).first();

              if (!existing || existing.owner_sub !== user.sub) {
                return textResponse(
                  'Dieser Seitenname ist bereits vergeben.',
                  409
                );
              }

              const meta = await env.PAGES_KV.get(
                `meta:${name}`,
                'json'
              );

              if (meta) {
                return textResponse(
                  'Dieser Seitenname ist bereits vergeben.',
                  409
                );
              }

              await env.DB.prepare(
                `UPDATE reserved_slugs
                 SET status='pending'
                 WHERE slug=? AND owner_sub=?`
              ).bind(name, user.sub).run();
            } else {
              throw error;
            }
          }

          // Projekt speichern

          const publish = body.publish === true;

          try {
            // Öffentlich wird die Seite nur beim Veröffentlichen.
            if (publish) {
              await env.PAGES_KV.put(
                `page:${name}`,
                combineProject(project)
              );
            }

            await env.PAGES_KV.put(
              `project:${name}`,
              JSON.stringify(project)
            );

            const now = Date.now();

            await env.PAGES_KV.put(
              `meta:${name}`,
              JSON.stringify({
                owner: user.sub,
                updatedAt: now,
                published: publish,
                ...(publish ? { publishedAt: now } : {})
              })
            );

            await env.PAGES_KV.put(
              `owner:${user.sub}:${name}`,
              '1'
            );

            await env.DB.prepare(
              `UPDATE reserved_slugs
               SET status='complete'
               WHERE slug=? AND owner_sub=?`
            ).bind(name, user.sub).run();
          } catch (error) {
            await env.DB.prepare(
              `UPDATE reserved_slugs
               SET status='failed'
               WHERE slug=? AND owner_sub=?`
            ).bind(name, user.sub).run();

            console.error('Page creation failed:', error.name);

            return textResponse(
              'Die Website konnte nicht vollständig gespeichert werden.',
              500
            );
          }

          return jsonResponse({
            success: true,
            slug: name,
            published: publish
          });
        }

        // Bestehende Seite bearbeiten

        if (request.method === 'PUT' && slug) {
          const meta = await env.PAGES_KV.get(
            `meta:${slug}`,
            'json'
          );

          if (!meta) {
            return textResponse('Seite nicht gefunden.', 404);
          }

          if (meta.owner !== user.sub) {
            return textResponse('Nicht erlaubt.', 403);
          }

          let body;

          try {
            body = await readJson(request);
          } catch (error) {
            return textResponse(
              error.message === 'REQUEST_TOO_LARGE'
                ? 'Projekt ist zu groß.'
                : 'Ungültige Daten.',
              error.message === 'REQUEST_TOO_LARGE' ? 413 : 400
            );
          }

          let project;

          try {
            project = validateProjectBody(body);
          } catch (error) {
            return textResponse(error.message, 400);
          }

          const publish = body.publish === true;
          const now = Date.now();

          // Speichern ändert nur den Entwurf. Die öffentliche
          // Version wird erst beim Veröffentlichen ersetzt.
          if (publish) {
            await env.PAGES_KV.put(
              `page:${slug}`,
              combineProject(project)
            );
          }

          await env.PAGES_KV.put(
            `project:${slug}`,
            JSON.stringify(project)
          );

          const published = publish || isPublished(meta);

          await env.PAGES_KV.put(
            `meta:${slug}`,
            JSON.stringify({
              owner: user.sub,
              updatedAt: now,
              published,
              ...(publish
                ? { publishedAt: now }
                : meta.publishedAt ? { publishedAt: meta.publishedAt } : {})
            })
          );

          return jsonResponse({
            success: true,
            slug,
            published
          });
        }

        // Seite löschen

        if (request.method === 'DELETE' && slug) {
          const meta = await env.PAGES_KV.get(
            `meta:${slug}`,
            'json'
          );

          if (!meta) {
            return textResponse('Seite nicht gefunden.', 404);
          }

          if (meta.owner !== user.sub) {
            return textResponse('Nicht erlaubt.', 403);
          }

          await Promise.all([
            env.PAGES_KV.delete(`page:${slug}`),
            env.PAGES_KV.delete(`project:${slug}`),
            env.PAGES_KV.delete(`meta:${slug}`),
            env.PAGES_KV.delete(`owner:${user.sub}:${slug}`)
          ]);

          if (env.DB) {
            await env.DB.prepare(
              `DELETE FROM reserved_slugs
               WHERE slug=? AND owner_sub=?`
            ).bind(slug, user.sub).run();
          }

          return jsonResponse({ success: true });
        }

        return textResponse('Method nicht erlaubt.', 405);
      }

      // ------------------------------------------------------
      // VERÖFFENTLICHTE SEITEN
      // ------------------------------------------------------

      if (request.method === 'GET' && path) {
        // Interne Routen niemals als Seitennamen behandeln.
        if (
          path.startsWith('auth/') ||
          path.startsWith('api/') ||
          path.startsWith('dashboard/') ||
          isReservedSlug(path)
        ) {
          return textResponse('Seite nicht gefunden.', 404);
        }

        const slug = cleanSlug(path);

        if (slug !== path) {
          return textResponse('Seite nicht gefunden.', 404);
        }

        const saved = await env.PAGES_KV.get(`page:${slug}`);

        if (saved !== null) {
          const pagesOrigin = getPagesOrigin(env, url);

          return redirect(
            `${pagesOrigin}/${encodeURIComponent(slug)}`,
            302
          );
        }

        // Unterstützung älterer gespeicherter Seiten

        const legacy = await env.PAGES_KV.get(slug);

        if (legacy !== null) {
          const pagesOrigin = getPagesOrigin(env, url);

          return redirect(
            `${pagesOrigin}/${encodeURIComponent(slug)}`,
            302
          );
        }
      }

      // ------------------------------------------------------
      // 404
      // ------------------------------------------------------

      return new Response(
        shell('404', `
<section class="card" style="text-align:center;padding:55px 20px">
<div style="font-size:64px;font-weight:900;color:#6d8dff">404</div>
<h1>Diese Seite wurde nicht gefunden.</h1>
<p class="muted">Die angeforderte Seite existiert nicht oder wurde verschoben.</p>
<a class="button" href="/">Zur Startseite</a>
</section>
`),
        {
          status: 404,
          headers: privateHeaders()
        }
      );

    } catch (error) {
      console.error(
        'Worker request failed:',
        error.name,
        error.message
      );

      return textResponse(
        'Interner Serverfehler. Bitte später erneut versuchen.',
        500
      );
    }
  }
};
