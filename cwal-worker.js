// Contrôle Wallonie — serveur d'alertes (Cloudflare Worker).
// Toutes les minutes (et sur POST /tick) : lit les nouveaux signalements dans Firebase
// et envoie une notification au sujet de la commune (« w_namur ») et à « w_all ».
// POST /report : signalement envoyé depuis le site, avec limitation par adresse IP.
// Secrets à définir dans Cloudflare : FIREBASE_DB (URL de la base), SA_JSON (compte de service Firebase, JSON complet).
// Stockage : KV lié sous le nom STATE (dernier signalement traité + compteurs).

// --- limitation des signalements venus du navigateur ---------------------
// Deux compteurs, parce qu'ils n'arrêtent pas la même chose :
//  - par appareil : contre le visiteur qui s'amuse (contournable en vidant le navigateur) ;
//  - par adresse IP : contre le script (volontairement plus large, voir la note ci-dessous).
// ⚠️ Les opérateurs mobiles belges partagent une même adresse IP publique entre
// des milliers d'abonnés. Une limite de 3 par IP bloquerait des voyageurs
// légitimes du même quartier : c'est pourquoi l'IP est plafonnée plus haut.
const MAX_DEV = 3;        // par appareil et par heure
const MAX_IP = 15;        // par adresse IP et par heure
const WINDOW = 3600;      // secondes

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
};
const JSONH = { 'Content-Type': 'application/json', ...CORS };

function topic(c) {
  return 'w_' + c.normalize('NFD').replace(/\p{M}+/gu, '').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
}

function b64url(buf) {
  const s = typeof buf === 'string' ? buf : String.fromCharCode(...new Uint8Array(buf));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function accessToken(env) {
  const sa = JSON.parse(env.SA_JSON);
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64url(JSON.stringify({
    iss: sa.client_email, scope: 'https://www.googleapis.com/auth/firebase.messaging',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600,
  }));
  const pem = sa.private_key.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(head + '.' + claim));
  const jwt = head + '.' + claim + '.' + b64url(sig);
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=' + jwt,
  });
  return { token: (await r.json()).access_token, project: sa.project_id };
}

async function tick(env) {
  const last = Number(await env.STATE.get('last') || Date.now() - 5 * 60 * 1000);
  const url = env.FIREBASE_DB + '/reports.json?orderBy=%22t%22&startAt=' + (last + 1) + '&limitToLast=50';
  const data = await (await fetch(url)).json();
  if (!data) return 0;
  const reps = Object.entries(data).map(([id, r]) => ({ id, ...r })).sort((a, b) => a.t - b.t);
  if (!reps.length) return 0;
  const { token, project } = await accessToken(env);
  for (const r of reps) {
    const cond = r.cm ? `'w_all' in topics || '${topic(r.cm)}' in topics` : `'w_all' in topics`;
    const msg = {
      message: {
        condition: cond,
        data: { id: r.id, sk: String(r.sk || ''), cm: String(r.cm || ''), ln: String(r.ln || ''),
                k: String(r.k || 'stop'), dev: String(r.dev || ''), t: String(r.t) },
        android: { priority: 'high', ttl: '1200s' },
      },
    };
    await fetch(`https://fcm.googleapis.com/v1/projects/${project}/messages:send`, {
      method: 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify(msg),
    });
  }
  await env.STATE.put('last', String(reps[reps.length - 1].t));
  return reps.length;
}

/* ---- Nouvelle version de l'appli --------------------------------------
   Lit version.json du site. Quand versionCode y augmente, envoie UNE
   notification « nouvelle version » au sujet w_updates.
   Le tri se fait sur le telephone : PushService.updateNotice() n'affiche
   rien si vc <= la version installee. Donc les installs Play (meme code)
   ne voient rien, seuls les APK plus anciens sont prevenus.
   Au tout premier passage on enregistre le code courant sans rien envoyer,
   pour ne pas notifier a l'installation du worker. */
const VERSION_URL = 'https://controlewallonie.be/version.json';
const VKEY = 'lastVc';

async function checkVersion(env) {
  let j;
  try {
    const r = await fetch(VERSION_URL + '?t=' + Math.floor(Date.now() / 60000));
    if (!r.ok) return 0;
    j = await r.json();
  } catch (e) { return 0; }

  const vc = Math.floor(Number(j.versionCode));
  if (!Number.isFinite(vc) || vc <= 0) return 0;

  const vu = await env.STATE.get(VKEY);
  if (vu === null) { await env.STATE.put(VKEY, String(vc)); return 0; }
  if (vc <= Number(vu)) return 0;

  const { token, project } = await accessToken(env);
  const msg = {
    message: {
      // w_updates : Push.sync() y abonne TOUS les telephones, quel que soit le reglage
      // des alertes. w_all ne couvre que le mode « toute la Wallonie » : ceux qui suivent
      // seulement leurs villes favorites sont sur w_namur, w_liege… et n'auraient rien recu.
      condition: "'w_updates' in topics",
      data: {
        type: 'update',
        vc: String(vc),
        vn: String(j.versionName || ''),
        notes: String(j.notes || ''),
      },
      // 7 jours : un telephone eteint recoit la notification a son reveil.
      android: { priority: 'normal', ttl: '604800s' },
    },
  };
  const r = await fetch(`https://fcm.googleapis.com/v1/projects/${project}/messages:send`, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(msg),
  });
  if (!r.ok) return 0;                 // echec : on retentera au prochain passage
  await env.STATE.put(VKEY, String(vc));
  return vc;
}

// --- signalement envoyé depuis le site ------------------------------------
const KINDS = ['stop', 'veh', 'late', 'miss', 'full', 'detour', 'block'];

/** Mêmes contrôles que firebase-rules.json : le worker ne doit rien laisser passer de plus. */
function bad(b) {
  if (typeof b !== 'object' || b === null) return 'corps';
  if (typeof b.sk !== 'string' || !b.sk || b.sk.length > 20) return 'sk';
  if (typeof b.cm !== 'string' || !b.cm || b.cm.length > 60) return 'cm';
  if (KINDS.indexOf(b.k) < 0) return 'k';
  if (typeof b.lat !== 'number' || !(b.lat > 49 && b.lat < 51.2)) return 'lat';
  if (typeof b.lon !== 'number' || !(b.lon > 2.4 && b.lon < 6.8)) return 'lon';
  if (typeof b.dev !== 'string' || !/^w[0-9a-f]{19}$/.test(b.dev)) return 'dev';
  if (b.ln !== undefined && (typeof b.ln !== 'string' || b.ln.length > 12)) return 'ln';
  if (b.dir !== undefined && (typeof b.dir !== 'string' || b.dir.length > 60)) return 'dir';
  return '';
}

/** Compteur glissant par heure ; la clé porte le numéro de la fenêtre. */
async function overQuota(env, kind, id, max) {
  const slot = Math.floor(Date.now() / (WINDOW * 1000));
  const key = 'q:' + kind + ':' + id + ':' + slot;
  const n = Number(await env.STATE.get(key) || 0);
  if (n >= max) return true;
  await env.STATE.put(key, String(n + 1), { expirationTtl: WINDOW * 2 });
  return false;
}

async function webReport(req, env) {
  let body;
  try { body = await req.json(); } catch (e) { return new Response('{"error":"json"}', { status: 400, headers: JSONH }); }
  const why = bad(body);
  if (why) return new Response(JSON.stringify({ error: 'champ', champ: why }), { status: 400, headers: JSONH });

  const ip = req.headers.get('CF-Connecting-IP') || '0';
  if (await overQuota(env, 'd', body.dev, MAX_DEV) || await overQuota(env, 'i', ip, MAX_IP))
    return new Response('{"error":"quota"}', { status: 429, headers: JSONH });

  // Écriture sans le compte de service : les règles Firebase valident une seconde fois.
  const rec = { sk: body.sk, cm: body.cm, k: body.k, lat: body.lat, lon: body.lon,
                t: { '.sv': 'timestamp' }, dev: body.dev };
  if (body.ln) rec.ln = body.ln;
  if (body.dir) rec.dir = body.dir;
  const r = await fetch(env.FIREBASE_DB + '/reports.json', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(rec),
  });
  if (!r.ok) return new Response('{"error":"base"}', { status: 502, headers: JSONH });
  const out = await r.json();
  await tick(env);                       // notification immédiate, sans attendre la minute
  return new Response(JSON.stringify({ id: out.name }), { headers: JSONH });
}

/* ---- Concurrence entre les offres (vues et clics) ----------------------
   Ces compteurs vivaient jusqu'ici dans le worker de Contrôle Bruxelles :
   les deux applis mélangeaient donc leurs statistiques de promo. Wallonie
   tient désormais les siennes ici.
   Contrat imposé par Promo.java, à ne pas changer sans rebâtir l'appli :
     GET  /adstats -> { "<id>": [vues, clics], ... }
     POST /ads     -> { "v": { "<id>": n, ... }, "c": { "<id>": n, ... } }
   KV est en cohérence différée : à ce volume (quelques écritures par
   minute au plus) une lecture-modification-écriture suffit. */
const ADKEY = 'adstats';
const AD_MAX_ID = 60;     // longueur maximale d'un identifiant d'offre
const AD_MAX_INC = 1000;  // garde-fou contre un corps aberrant

async function adsRead(env) {
  try {
    const o = JSON.parse(await env.STATE.get(ADKEY) || '{}');
    return (o && typeof o === 'object') ? o : {};
  } catch (e) { return {}; }
}

async function adsBump(req, env) {
  let b;
  try { b = JSON.parse(await req.text()); } catch (e) { b = null; }
  if (!b || typeof b !== 'object') return new Response('{}', { headers: JSONH });
  const cur = await adsRead(env);
  const ajoute = (obj, i) => {
    if (!obj || typeof obj !== 'object') return;
    for (const id in obj) {
      if (id.length > AD_MAX_ID) continue;
      const n = Math.floor(Number(obj[id]));
      if (!Number.isFinite(n) || n <= 0 || n > AD_MAX_INC) continue;
      if (!Array.isArray(cur[id])) cur[id] = [0, 0];
      cur[id][i] += n;
    }
  };
  ajoute(b.v, 0);   // affichages
  ajoute(b.c, 1);   // clics
  await env.STATE.put(ADKEY, JSON.stringify(cur));
  return new Response('{}', { headers: JSONH });
}

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (req.method === 'POST' && path === '/report') return webReport(req, env);
    if (req.method === 'GET' && path === '/adstats')
      return new Response(JSON.stringify(await adsRead(env)), { headers: JSONH });
    if (req.method === 'POST' && path === '/ads') return adsBump(req, env);
    if (req.method === 'POST' && path === '/tick') {
      const n = await tick(env);
      return new Response(JSON.stringify({ sent: n }), { headers: JSONH });
    }
    if (req.method === 'POST' && path === '/version-check') {
      const vc = await checkVersion(env);
      return new Response(JSON.stringify({ annonce: vc }), { headers: JSONH });
    }
    return new Response('Contrôle Wallonie – alertes', { status: 200 });
  },
  async scheduled(ev, env, ctx) {
    ctx.waitUntil(tick(env));
    // version.json toutes les 5 minutes : inutile de l'interroger 1 440 fois par jour.
    if (new Date(ev.scheduledTime).getUTCMinutes() % 5 === 0) ctx.waitUntil(checkVersion(env));
  },
};
