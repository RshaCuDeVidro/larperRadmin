(() => {
  'use strict';

  /* ---------- constantes ---------- */
  const THEMES = ['violeta', 'vidro', 'floresta', 'oceano', 'radar', 'terminal', 'grafite'];
  const ALIAS = { violet: 'violeta', glass: 'vidro', forest: 'floresta', ocean: 'oceano', graphite: 'grafite' };
  const TNAME = {
    en: { violeta: 'Violet', vidro: 'Glass', floresta: 'Forest', oceano: 'Ocean', radar: 'Radar', terminal: 'Terminal', grafite: 'Graphite' },
    pt: { violeta: 'Violeta', vidro: 'Vidro', floresta: 'Floresta', oceano: 'Oceano', radar: 'Radar', terminal: 'Terminal', grafite: 'Grafite' },
  };
  const GH = 'https://github.com/RshaCuDeVidro/larperRadmin';
  const CMD = {
    linux: 'curl -fsSL https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.sh | sh',
    windows: 'irm https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.ps1 | iex',
  };
  const TITLE = {
    en: 'larperRadmin — open-source client for Radmin VPN networks, on Linux and Windows',
    pt: 'larperRadmin — cliente de código aberto para as redes do Radmin VPN, no Linux e no Windows',
  };

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const root = document.documentElement;
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (_) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (_) { /* modo privado */ } },
  };
  const query = new URLSearchParams(location.search);
  const mqLight = window.matchMedia('(prefers-color-scheme: light)');
  const mqReduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  let reduced = mqReduce.matches;

  const normTheme = (t) => { t = String(t || '').toLowerCase(); t = ALIAS[t] || t; return THEMES.includes(t) ? t : 'violeta'; };
  let lang = String(query.get('lang') || '').toLowerCase();
  if (lang.startsWith('pt')) lang = 'pt';
  else if (lang.startsWith('en')) lang = 'en';
  else lang = store.get('lr-lang') || ((navigator.language || '').toLowerCase().startsWith('pt') ? 'pt' : 'en');
  if (lang !== 'pt') lang = 'en';
  let theme = normTheme(query.get('theme') || store.get('lr-theme'));
  let modePref = String(query.get('mode') || store.get('lr-mode') || 'system').toLowerCase();
  if (!['dark', 'light', 'system'].includes(modePref)) modePref = 'system';

  const T = (en, pt) => (lang === 'pt' ? pt : en);
  const cssVar = (n) => getComputedStyle(root).getPropertyValue(n).trim();
  const themeListeners = [];
  const langListeners = [];

  function toRgb(c) {
    c = String(c || '').trim();
    if (c[0] === '#') {
      let h = c.slice(1);
      if (h.length === 3) h = h.split('').map((x) => x + x).join('');
      const n = parseInt(h.slice(0, 6), 16);
      return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
    }
    const m = c.match(/[\d.]+/g);
    return m && m.length >= 3 ? [+m[0], +m[1], +m[2]] : [128, 128, 128];
  }
  const rgba = (c, a) => { const [r, g, b] = toRgb(c); return `rgba(${r},${g},${b},${a})`; };

  /* ---------- toast ---------- */
  let toastTimer = 0;
  function toast(en, pt) {
    const el = $('#toast');
    if (!el) return;
    el.innerHTML = `<i aria-hidden="true">●</i>${T(en, pt || en)}`;
    el.classList.add('on');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('on'), 2200);
  }

  /* ---------- tema (os 7 materiais do app) e modo claro/escuro ---------- */
  function applyTheme(next, opts = {}) {
    theme = normTheme(next);
    root.dataset.theme = theme;
    if (opts.save) store.set('lr-theme', theme);
    syncThemeUi();
    themeListeners.forEach((fn) => fn());
    if (opts.toast) toast(`Theme: ${TNAME.en[theme]}`, `Tema: ${TNAME.pt[theme]}`);
  }

  function syncThemeUi() {
    const name = TNAME[lang][theme];
    $$('[data-theme-name]').forEach((el) => { el.textContent = name; });
    $$('[data-next-theme]').forEach((b) => {
      const l = T(`Theme: ${name}. Next theme (F2)`, `Tema: ${name}. Próximo tema (F2)`);
      b.setAttribute('aria-label', l);
      b.title = l;
    });
    $$('.theme-card[data-theme-pick]').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.themePick === theme)));
    const meta = $('meta[name="theme-color"]');
    if (meta) {
      const bg = cssVar('--bg');
      if (bg) meta.setAttribute('content', bg);
    }
  }

  const effectiveMode = () => (modePref === 'system' ? (mqLight.matches ? 'light' : 'dark') : modePref);
  const MODE_ICON = {
    light: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    dark: '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
    system: '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5v17a8.5 8.5 0 0 0 0-17z" fill="currentColor"/>',
  };
  const MODE_NAME = { en: { dark: 'dark', light: 'light', system: 'system' }, pt: { dark: 'escuro', light: 'claro', system: 'sistema' } };

  function applyMode(pref, opts = {}) {
    modePref = ['dark', 'light', 'system'].includes(pref) ? pref : 'system';
    if (opts.save) store.set('lr-mode', modePref);
    root.dataset.mode = effectiveMode();
    syncModeUi();
    syncThemeUi();
    themeListeners.forEach((fn) => fn());
    if (opts.toast) toast(`Mode: ${MODE_NAME.en[modePref]}`, `Modo: ${MODE_NAME.pt[modePref]}`);
  }

  function syncModeUi() {
    $$('[data-mode-pick]').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.modePick === modePref)));
    $$('[data-mode-cycle]').forEach((b) => {
      const svg = $('svg', b);
      if (svg) svg.innerHTML = MODE_ICON[modePref];
      const l = T(`Color mode: ${MODE_NAME.en[modePref]}`, `Modo de cor: ${MODE_NAME.pt[modePref]}`);
      b.setAttribute('aria-label', l);
      b.title = l;
    });
  }

  mqLight.addEventListener('change', () => { if (modePref === 'system') applyMode('system'); });
  const nextTheme = (dir = 1) => applyTheme(THEMES[(THEMES.indexOf(theme) + dir + THEMES.length) % THEMES.length], { save: true, toast: true });

  /* ---------- idioma (EN / PT-BR) ---------- */
  function applyLang(next, opts = {}) {
    lang = next === 'pt' ? 'pt' : 'en';
    if (opts.save) store.set('lr-lang', lang);
    root.lang = lang === 'pt' ? 'pt-BR' : 'en';
    document.title = TITLE[lang];
    $$('[data-en][data-pt]').forEach((el) => { el.innerHTML = lang === 'pt' ? el.dataset.pt : el.dataset.en; });
    $$('[data-ph-en]').forEach((el) => { el.placeholder = lang === 'pt' ? el.dataset.phPt : el.dataset.phEn; });
    $$('[data-al-en]').forEach((el) => el.setAttribute('aria-label', lang === 'pt' ? el.dataset.alPt : el.dataset.alEn));
    $$('[data-alt-en]').forEach((el) => { el.alt = lang === 'pt' ? el.dataset.altPt : el.dataset.altEn; });
    $$('img[src*="images/"]').forEach((img) => {
      const src = img.getAttribute('src');
      const sw = src.replace(/-(en|pt)\.png$/, `-${lang}.png`);
      if (sw !== src) img.setAttribute('src', sw);
    });
    $$('[data-lang-toggle]').forEach((b) => {
      b.textContent = lang === 'pt' ? 'EN' : 'PT-BR';
      b.setAttribute('lang', lang === 'pt' ? 'en' : 'pt-BR');
      b.setAttribute('aria-label', lang === 'pt' ? 'Switch to English' : 'Mudar para português');
    });
    const al = (sel, en, pt) => $$(sel).forEach((el) => el.setAttribute('aria-label', T(en, pt)));
    al('[data-open-palette]', 'Open command palette', 'Abrir a paleta de comandos');
    al('.burger', 'Menu', 'Menu');
    al('.pill-btn.gh', 'larperRadmin on GitHub', 'larperRadmin no GitHub');
    al('#nav', 'Main', 'Principal');
    al('.demo-side', 'Peers', 'Peers');
    al('#filecard', 'Incoming file', 'Arquivo chegando');
    al('[data-lb-prev]', 'Previous', 'Anterior');
    al('[data-lb-next]', 'Next', 'Próxima');
    al('.chips', 'Filter features', 'Filtrar recursos');
    al('.theme-grid', 'Theme', 'Tema');
    al('.mode-seg', 'Color mode', 'Modo de cor');
    al('.keys', 'Keyboard shortcuts', 'Atalhos de teclado');
    syncThemeUi();
    syncModeUi();
    langListeners.forEach((fn) => fn());
  }

  /* ---------- fundo do tema: aurora, curvas de nível, ondas, radar (desenhado uma vez) ---------- */
  const bdCv = $('#backdrop-cv');
  let bdW = 0, bdH = 0, bdKey = '';

  function seeded(seed) {
    let s = seed >>> 0;
    return () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };
  }
  function valueNoise(seed) {
    const rnd = seeded(seed);
    const perm = Array.from({ length: 256 }, (_, i) => i);
    for (let i = 255; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [perm[i], perm[j]] = [perm[j], perm[i]]; }
    const P = new Uint8Array(512);
    for (let i = 0; i < 512; i++) P[i] = perm[i & 255];
    const V = Float32Array.from({ length: 256 }, () => rnd());
    const fade = (t) => t * t * (3 - 2 * t);
    return (x, y) => {
      const xi = Math.floor(x), yi = Math.floor(y), xf = x - xi, yf = y - yi;
      const X = xi & 255, Y = yi & 255;
      const a = V[P[X + P[Y]]], b = V[P[X + 1 + P[Y]]], c = V[P[X + P[Y + 1]]], d = V[P[X + 1 + P[Y + 1]]];
      const u = fade(xf), v = fade(yf);
      return a + (b - a) * u + (c - a) * v + (a - b - c + d) * u * v;
    };
  }

  function drawBackdrop(force) {
    if (!bdCv) return;
    const w = window.innerWidth, h = window.innerHeight;
    const key = `${theme}|${root.dataset.mode}`;
    // A barra de endereço do celular muda a altura o tempo todo: só redesenha se valer a pena.
    if (!force && key === bdKey && w === bdW && Math.abs(h - bdH) < 140) return;
    bdKey = key; bdW = w; bdH = h;
    bdCv.width = w; bdCv.height = h;
    const ctx = bdCv.getContext('2d');
    ctx.clearRect(0, 0, w, h);
    const acc = cssVar('--accent'), onl = cssVar('--online');
    const light = root.dataset.mode === 'light';
    if (theme === 'violeta') {
      const m = Math.max(w, h);
      const blob = (x, y, r, c, a) => {
        const g = ctx.createRadialGradient(x, y, 0, x, y, r);
        g.addColorStop(0, rgba(c, a)); g.addColorStop(1, rgba(c, 0));
        ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
      };
      blob(w * 0.14, h * 0.1, m * 0.55, acc, light ? 0.09 : 0.11);
      blob(w * 0.9, h * 0.4, m * 0.5, onl, 0.05);
      blob(w * 0.55, h * 1.05, m * 0.55, acc, 0.06);
    } else if (theme === 'floresta') {
      const noise = valueNoise(11);
      const cell = 10, gw = Math.ceil(w / cell) + 1, gh = Math.ceil(h / cell) + 1;
      const F = new Float32Array(gw * gh);
      let lo = Infinity, hi = -Infinity;
      for (let j = 0; j < gh; j++) for (let i = 0; i < gw; i++) {
        const x = i * cell, y = j * cell;
        const v = noise(x / 300, y / 300) * 0.68 + noise(x / 120 + 9, y / 120 + 4) * 0.32;
        F[j * gw + i] = v; if (v < lo) lo = v; if (v > hi) hi = v;
      }
      ctx.strokeStyle = rgba(acc, light ? 0.12 : 0.08);
      ctx.lineWidth = 1;
      const levels = 16;
      for (let k = 1; k < levels; k++) {
        const t = lo + ((hi - lo) * k) / levels;
        ctx.beginPath();
        for (let j = 0; j < gh - 1; j++) for (let i = 0; i < gw - 1; i++) {
          const a = F[j * gw + i], b = F[j * gw + i + 1], c = F[(j + 1) * gw + i + 1], d = F[(j + 1) * gw + i];
          const idx = (a > t ? 8 : 0) | (b > t ? 4 : 0) | (c > t ? 2 : 0) | (d > t ? 1 : 0);
          if (idx === 0 || idx === 15) continue;
          const x = i * cell, y = j * cell;
          const top = [x + cell * ((t - a) / (b - a)), y];
          const right = [x + cell, y + cell * ((t - b) / (c - b))];
          const bottom = [x + cell * ((t - d) / (c - d)), y + cell];
          const left = [x, y + cell * ((t - a) / (d - a))];
          const seg = (p, q) => { ctx.moveTo(p[0], p[1]); ctx.lineTo(q[0], q[1]); };
          switch (idx) {
            case 1: case 14: seg(left, bottom); break;
            case 2: case 13: seg(bottom, right); break;
            case 3: case 12: seg(left, right); break;
            case 4: case 11: seg(top, right); break;
            case 5: seg(left, top); seg(bottom, right); break;
            case 6: case 9: seg(top, bottom); break;
            case 7: case 8: seg(left, top); break;
            case 10: seg(left, bottom); seg(top, right); break;
            default: break;
          }
        }
        ctx.stroke();
      }
    } else if (theme === 'oceano') {
      const rnd = seeded(3);
      ctx.lineWidth = 1.5;
      for (let k = 0; k < 7; k++) {
        const y0 = h * (0.42 + k * 0.085), amp = 14 + k * 5 + rnd() * 8, fr = 0.004 + rnd() * 0.003, ph = rnd() * 6.28;
        ctx.strokeStyle = rgba(acc, (k % 2 ? 0.1 : 0.05) * (light ? 1.3 : 1));
        ctx.beginPath();
        for (let x = 0; x <= w + 8; x += 8) {
          const y = y0 + Math.sin(x * fr + ph) * amp + Math.sin(x * fr * 2.3 + ph * 1.7) * amp * 0.3;
          if (x === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }
        ctx.stroke();
      }
    } else if (theme === 'radar') {
      const cx = w * 0.86, cy = h * 0.82, R = Math.max(w, h) * 0.78;
      const a1 = light ? 0.11 : 0.07, a2 = light ? 0.14 : 0.1;
      ctx.lineWidth = 1;
      ctx.strokeStyle = rgba(acc, a1);
      for (let k = 1; k <= 6; k++) { ctx.beginPath(); ctx.arc(cx, cy, (R * k) / 6, 0, Math.PI * 2); ctx.stroke(); }
      ctx.strokeStyle = rgba(acc, a1 * 0.6);
      ctx.beginPath();
      for (let k = 0; k < 12; k++) { const an = (k * Math.PI) / 6; ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(an) * R, cy + Math.sin(an) * R); }
      ctx.stroke();
      const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, R);
      g.addColorStop(0, rgba(acc, a2)); g.addColorStop(1, rgba(acc, 0));
      ctx.fillStyle = g;
      ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, -2.55, -2.05); ctx.closePath(); ctx.fill();
    }
  }
  let bdTimer = 0;
  window.addEventListener('resize', () => { clearTimeout(bdTimer); bdTimer = setTimeout(() => drawBackdrop(false), 180); });
  themeListeners.push(() => drawBackdrop(true));

  /* ---------- o mapa da rede (demo do hero) ---------- */
  const mesh = (() => {
    const cv = $('#mesh-cv');
    if (!cv) return null;
    const ctx = cv.getContext('2d');
    const mapEl = cv.parentElement;
    const listEl = $('#mesh-list');
    const feedEl = $('#mesh-feed');
    const joinBtn = $('#mesh-join');
    const fileBtn = $('#mesh-file');
    const card = $('#filecard');
    const NET = 'lan-party-2026';

    const mk = (name, ip, st, base, extra = {}) => ({ name, ip, st, base, ms: base, x: 0, y: 0, vx: 0, vy: 0, nextPkt: 0, flash: 0, ring: 0, ...extra });
    const START = () => [
      mk('ana-notebook', '26.14.88.21', 'direct', 12),
      mk('bruno-desktop', '26.14.90.7', 'direct', 27),
      mk('servidor-mine', '26.14.91.130', 'relay', 64),
      mk('duda-laptop', '26.14.95.2', 'direct', 19),
      mk('lucas-gamer', '26.31.4.18', 'direct', 18),
      mk('biel', '26.31.7.200', 'relay', 88),
      mk('teteu', '26.31.9.61', 'direct', 35),
      mk('caio-pc', '26.14.93.44', 'offline', 22),
    ];
    const QUEUE = () => [
      { name: 'caio-pc' },
      { name: 'marina-pc', ip: '26.31.12.9', base: 31 },
      { name: 'nas-casa', ip: '26.52.0.10', base: 6 },
      { name: 'notebook-firma', ip: '26.14.97.15', base: 96, stay: true },
    ];
    const FEED0 = () => [
      { k: 'direct', en: 'ana-notebook: direct connection', pt: 'ana-notebook: conexão direta', ago: 2 },
      { k: 'relay', en: 'servidor-mine: connected through the relay', pt: 'servidor-mine: conectado pelo relay', ago: 6 },
      { k: 'join', en: `teteu joined ${NET}`, pt: `teteu entrou em ${NET}`, ago: 8 },
    ];
    const FILES = [
      { from: 'bruno-desktop', name: 'mundo-survival.zip', size: 16.4 },
      { from: 'lucas-gamer', name: 'print-do-boss.png', size: 2.8 },
    ];

    let peers = START();
    let queue = QUEUE();
    let feed = FEED0();
    const ME = { name: 'larper-pc', x: 0, y: 0, vx: 0, vy: 0 };
    const RELAY = { name: 'relay', x: 0, y: 0, vx: 0, vy: 0 };
    let W = 600, H = 440, dpr = 1, alpha = 1;
    let C = {};
    let grid = null;
    let packets = [];
    let hover = null, selected = null;
    let joinBusy = false, fileIdx = 0, xfer = null, xferTimer = 0;
    let visible = false, raf = 0, last = 0, lastPing = 0, slowTimer = 0;
    const timers = [];
    const later = (ms, fn) => { timers.push(setTimeout(fn, ms)); };

    const active = () => peers.filter((p) => p.st !== 'offline');
    const linked = () => peers.filter((p) => p.st === 'direct' || p.st === 'relay');
    const initials = (n) => { const p = n.split('-'); return (p.length > 1 ? p[0][0] + p[1][0] : p[0][0]).toUpperCase(); };
    const hue = (n) => { let h = 0; for (const ch of n) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return h % 360; };
    const stName = (st) => ({ direct: T('direct', 'direto'), relay: 'relay', offer: T('offer', 'oferta'), offline: 'offline' }[st]);
    const msText = (p) => (p.st === 'offer' ? T('offer…', 'oferta…') : p.st === 'offline' ? '—' : `${p.ms} ms`);

    function jitter(p) {
      const b = p.st === 'relay' ? (p.relayMs || p.base) : p.base;
      const j = p.st === 'relay' ? 0.12 : 0.09;
      const spike = Math.random() < 0.06 ? b * 0.35 : 0;
      return Math.max(1, Math.round(b * (1 - j + Math.random() * 2 * j) + spike));
    }

    function readColors() {
      C = {
        accent: cssVar('--accent'), online: cssVar('--online'), idle: cssVar('--idle'), text: cssVar('--text'),
        muted: cssVar('--muted'), faint: cssVar('--faint'), overlay: cssVar('--overlay'), surface: cssVar('--surface'),
        accentText: cssVar('--accent-text'), sans: cssVar('--sans') || 'sans-serif', mono: cssVar('--mono') || 'monospace',
      };
      buildGrid();
    }

    function buildGrid() {
      grid = document.createElement('canvas');
      grid.width = Math.max(1, Math.round(W * dpr)); grid.height = Math.max(1, Math.round(H * dpr));
      const g = grid.getContext('2d');
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.fillStyle = rgba(C.faint || '#888', 0.32);
      const s = 26, ox = (W / 2) % s, oy = (H / 2) % s;
      for (let y = oy; y < H; y += s) for (let x = ox; x < W; x += s) g.fillRect(x - 0.75, y - 0.75, 1.5, 1.5);
    }

    /* física: molas até "você" (direto) ou até o relay, repulsão entre todos */
    const linkLen = () => Math.max(70, Math.min(W, H * 1.5) * 0.27);
    const relayAnchor = () => ({ x: Math.min(W * 0.24, 230), y: -H * 0.22 });
    function step() {
      const L = linkLen(), K = L * L * 0.5;
      const ns = [ME, RELAY, ...active()];
      for (let i = 0; i < ns.length; i++) {
        for (let j = i + 1; j < ns.length; j++) {
          const a = ns[i], b = ns[j];
          let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy;
          if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
          const d = Math.sqrt(d2), f = (K / d2) * alpha, fx = (dx / d) * f, fy = (dy / d) * f;
          a.vx -= fx; a.vy -= fy; b.vx += fx; b.vy += fy;
        }
      }
      const spring = (a, b, len, k) => {
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
        const f = (d - len) * k * alpha, fx = (dx / d) * f, fy = (dy / d) * f;
        a.vx += fx; a.vy += fy; b.vx -= fx; b.vy -= fy;
      };
      spring(ME, RELAY, L * 0.9, 0.05);
      for (const p of active()) {
        if (p.st === 'relay') spring(RELAY, p, L * 0.6, 0.06);
        else spring(ME, p, p.st === 'offer' ? L * 1.15 : L, 0.05);
      }
      const an = relayAnchor();
      RELAY.vx += (an.x - RELAY.x) * 0.03 * alpha;
      RELAY.vy += (an.y - RELAY.y) * 0.03 * alpha;
      const bx = W / 2 - 58, by = H / 2 - 30;
      for (const n of ns) {
        if (n === ME) { n.x = 0; n.y = 0; n.vx = 0; n.vy = 0; continue; }
        n.vx *= 0.6; n.vy *= 0.6;
        n.x = Math.max(-bx, Math.min(bx, n.x + n.vx));
        n.y = Math.max(-by + 8, Math.min(by - 6, n.y + n.vy));
      }
      alpha = alpha * 0.985;
      if (alpha < 0.004) alpha = 0;
    }
    const reheat = (a) => { alpha = Math.max(alpha, a); };
    function settle(n = 260) { alpha = Math.max(alpha, 1); for (let i = 0; i < n && alpha > 0; i++) step(); }

    function placeStart() {
      const L = linkLen();
      const an = relayAnchor();
      RELAY.x = an.x; RELAY.y = an.y;
      const direct = peers.filter((p) => p.st === 'direct');
      direct.forEach((p, i) => {
        const a = Math.PI * 0.62 + (i / direct.length) * Math.PI * 1.55;
        p.x = Math.cos(a) * L; p.y = Math.sin(a) * L * 0.8;
      });
      peers.filter((p) => p.st === 'relay').forEach((p, i) => {
        p.x = an.x + 40 + i * 30; p.y = an.y + (i ? 40 : -30);
      });
      settle(320);
    }

    function enterFromEdge(p) {
      const a = -Math.PI * 0.9 + Math.random() * Math.PI * 1.1;
      p.x = Math.cos(a) * (W / 2 - 60); p.y = Math.sin(a) * (H / 2 - 30);
      p.vx = 0; p.vy = 0;
    }

    /* pacotes andando pelas linhas */
    function pathOf(p) { return p.st === 'relay' ? [ME, RELAY, p] : [ME, p]; }
    function along(pts, t) {
      let total = 0; const seg = [];
      for (let i = 0; i < pts.length - 1; i++) { const l = Math.hypot(pts[i + 1].x - pts[i].x, pts[i + 1].y - pts[i].y); seg.push(l); total += l; }
      let d = t * total;
      for (let i = 0; i < seg.length; i++) {
        if (d <= seg[i] || i === seg.length - 1) {
          const u = seg[i] ? Math.min(1, d / seg[i]) : 0;
          return { x: pts[i].x + (pts[i + 1].x - pts[i].x) * u, y: pts[i].y + (pts[i + 1].y - pts[i].y) * u };
        }
        d -= seg[i];
      }
      return { x: pts[0].x, y: pts[0].y };
    }

    function update(now, dt) {
      if (alpha > 0) step();
      for (const p of linked()) {
        const heavy = xfer && xfer.state === 'run' && xfer.peer === p;
        if (now >= p.nextPkt) {
          packets.push({ p, t: 0, dur: 240 + p.ms * 14, dir: heavy ? -1 : (Math.random() < 0.5 ? 1 : -1), kind: heavy ? 'heavy' : 'data' });
          p.nextPkt = now + (heavy ? 90 : 650 + Math.random() * 1300);
        }
      }
      for (const k of packets) k.t += dt / k.dur;
      const done = packets.filter((k) => k.t >= 1);
      packets = packets.filter((k) => k.t < 1 && k.p.st !== 'offline' && k.p.st !== 'offer');
      for (const k of done) {
        if (k.kind === 'ping') packets.push({ p: k.p, t: 0, dur: k.dur, dir: -1, kind: 'pong' });
        else if (k.kind === 'pong') { k.p.ms = jitter(k.p); k.p.flash = 1; updateMs(); }
      }
      for (const p of peers) { p.flash = Math.max(0, p.flash - dt / 900); p.ring = Math.max(0, p.ring - dt / 700); }
      if (now - lastPing > 1000) { lastPing = now; tickPing(); }
    }

    function tickPing() { for (const p of linked()) if (!p.flash) p.ms = jitter(p); updateMs(); }

    /* desenho */
    function pill(x, y, name, ms, msColor, strong) {
      ctx.font = `500 11px ${C.sans}`;
      const nw = ctx.measureText(name).width;
      ctx.font = `400 10.5px ${C.mono}`;
      const mw = ms ? ctx.measureText(ms).width + 7 : 0;
      const w = nw + mw + 14, h = 19;
      const x0 = Math.max(-W / 2 + 4, Math.min(W / 2 - 4 - w, x - w / 2));
      ctx.fillStyle = rgba(C.overlay, 0.88);
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(x0, y, w, h, 6); else ctx.rect(x0, y, w, h);
      ctx.fill();
      if (strong) { ctx.strokeStyle = rgba(C.accent, 0.7); ctx.lineWidth = 1; ctx.stroke(); }
      ctx.textBaseline = 'middle';
      ctx.textAlign = 'left';
      ctx.font = `500 11px ${C.sans}`;
      ctx.fillStyle = strong ? C.text : C.muted;
      ctx.fillText(name, x0 + 7, y + h / 2 + 0.5);
      if (ms) { ctx.font = `400 10.5px ${C.mono}`; ctx.fillStyle = msColor; ctx.fillText(ms, x0 + 7 + nw + 7, y + h / 2 + 0.5); }
    }

    function draw(now = performance.now()) {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      if (grid) ctx.drawImage(grid, 0, 0, W, H);
      ctx.save();
      ctx.translate(W / 2, H / 2);
      const act = active();
      const anyRelay = act.some((p) => p.st === 'relay');
      const focus = hover && hover !== ME && hover !== RELAY ? hover : selected;

      // linhas
      ctx.lineCap = 'round';
      if (anyRelay) {
        ctx.strokeStyle = rgba(C.idle, focus && focus.st === 'relay' ? 0.85 : 0.42);
        ctx.lineWidth = focus && focus.st === 'relay' ? 2.2 : 1.5;
        ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(RELAY.x, RELAY.y); ctx.stroke();
      }
      for (const p of act) {
        const on = p === focus;
        if (p.st === 'offer') {
          ctx.setLineDash([4, 5]);
          ctx.lineDashOffset = reduced ? 0 : -now / 40;
          ctx.strokeStyle = rgba(C.muted, 0.6); ctx.lineWidth = 1.3;
          ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(p.x, p.y); ctx.stroke();
          ctx.setLineDash([]);
          continue;
        }
        const col = p.st === 'relay' ? C.idle : C.online;
        ctx.strokeStyle = rgba(col, on ? 0.95 : 0.5);
        ctx.lineWidth = on ? 2.2 : 1.4;
        ctx.beginPath();
        if (p.st === 'relay') { ctx.moveTo(RELAY.x, RELAY.y); } else { ctx.moveTo(0, 0); }
        ctx.lineTo(p.x, p.y);
        ctx.stroke();
      }

      // pacotes
      if (!reduced) {
        for (const k of packets) {
          const pts = pathOf(k.p);
          const pos = along(pts, k.dir > 0 ? k.t : 1 - k.t);
          const col = k.kind === 'ping' || k.kind === 'pong' || k.kind === 'heavy' ? C.accent : (k.p.st === 'relay' ? C.idle : C.online);
          const r = k.kind === 'data' ? 2.2 : 3.2;
          ctx.fillStyle = rgba(col, 0.22);
          ctx.beginPath(); ctx.arc(pos.x, pos.y, r * 2.3, 0, Math.PI * 2); ctx.fill();
          ctx.fillStyle = col;
          ctx.beginPath(); ctx.arc(pos.x, pos.y, r, 0, Math.PI * 2); ctx.fill();
        }
      }

      // relay
      ctx.fillStyle = C.overlay;
      ctx.strokeStyle = rgba(C.idle, anyRelay ? 0.95 : 0.45);
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(RELAY.x - 11, RELAY.y - 11, 22, 22, 6); else ctx.rect(RELAY.x - 11, RELAY.y - 11, 22, 22);
      ctx.fill(); ctx.stroke();
      ctx.strokeStyle = rgba(C.idle, anyRelay ? 0.95 : 0.5);
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(RELAY.x - 5, RELAY.y - 3); ctx.lineTo(RELAY.x + 5, RELAY.y - 3);
      ctx.moveTo(RELAY.x - 5, RELAY.y + 3); ctx.lineTo(RELAY.x + 5, RELAY.y + 3);
      ctx.stroke();
      pill(RELAY.x, RELAY.y + 15, 'relay', '', '', false);

      // peers
      for (const p of act) {
        const col = p.st === 'direct' ? C.online : p.st === 'relay' ? C.idle : C.faint;
        if (p.ring > 0) {
          ctx.strokeStyle = rgba(C.accent, p.ring * 0.8); ctx.lineWidth = 1.5;
          ctx.beginPath(); ctx.arc(p.x, p.y, 8 + (1 - p.ring) * 18, 0, Math.PI * 2); ctx.stroke();
        }
        if (p === focus) {
          ctx.strokeStyle = C.accent; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(p.x, p.y, 10, 0, Math.PI * 2); ctx.stroke();
        }
        ctx.fillStyle = col;
        ctx.beginPath(); ctx.arc(p.x, p.y, 5.5, 0, Math.PI * 2); ctx.fill();
        const msCol = p.flash > 0 ? C.accent : (p.st === 'direct' ? C.online : p.st === 'relay' ? C.idle : C.faint);
        pill(p.x, p.y + 11, p.name, msText(p), msCol, p === focus);
      }

      // você
      ctx.fillStyle = rgba(C.accent, 0.14);
      ctx.beginPath(); ctx.arc(0, 0, 22, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = C.online; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(0, 0, 12.5, 0, Math.PI * 2); ctx.stroke();
      ctx.fillStyle = C.accent;
      ctx.beginPath(); ctx.arc(0, 0, 9, 0, Math.PI * 2); ctx.fill();
      pill(0, 18, `larper-pc · ${T('you', 'você')}`, '', '', true);
      ctx.restore();
    }

    /* lista lateral, atividade, contadores */
    function renderList() {
      if (!listEl) return;
      listEl.innerHTML = '';
      for (const p of peers) {
        const li = document.createElement('li');
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'peer' + (p === selected ? ' sel' : '');
        b.dataset.st = p.st;
        b.innerHTML = `<span class="av" style="--h:${hue(p.name)}" aria-hidden="true">${initials(p.name)}</span><span class="pn"><b>${p.name}</b><span>${p.ip}</span></span><span class="ms">${msText(p)}</span>`;
        b.addEventListener('click', () => ping(p));
        p.el = b;
        li.appendChild(b);
        listEl.appendChild(li);
      }
      updateMs();
      updateCounts();
    }

    function updateMs() {
      for (const p of peers) {
        if (!p.el) continue;
        const ms = $('.ms', p.el);
        const t = msText(p);
        if (ms.textContent !== t) ms.textContent = t;
        ms.classList.toggle('flash', p.flash > 0.5);
        const extra = p.st === 'direct' || p.st === 'relay' ? `, ${p.ms} ms` : '';
        p.el.setAttribute('aria-label', `${p.name}, ${stName(p.st)}${extra}. ${p.st === 'direct' || p.st === 'relay' ? T('Ping', 'Pingar') : ''}`);
      }
    }

    function updateCounts() {
      const on = peers.filter((p) => p.st !== 'offline').length;
      const d = peers.filter((p) => p.st === 'direct').length;
      const r = peers.filter((p) => p.st === 'relay').length;
      const set = (sel, txt) => $$(sel).forEach((el) => { el.textContent = txt; });
      set('[data-mesh-count]', `${on}/${peers.length}`);
      set('[data-mesh-online]', T(`${on} of ${peers.length} online`, `${on} de ${peers.length} online`));
      set('[data-mesh-meta]', T(`${active().length} peers · ${d} direct · ${r} relay`, `${active().length} peers · ${d} diretos · ${r} relay`));
    }

    const FICON = {
      direct: ['', '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>'],
      relay: ['r', '<rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/>'],
      join: ['', '<path d="M10 17l5-5-5-5M15 12H3M15 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"/>'],
      file: ['a', '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>'],
      no: ['m', '<path d="M6 6l12 12M18 6L6 18"/>'],
    };
    function renderFeed(fresh) {
      if (!feedEl) return;
      feedEl.innerHTML = feed.slice(0, 4).map((e, i) => {
        const [cls, svg] = FICON[e.k];
        const when = e.ago ? T(`${e.ago} min ago`, `há ${e.ago} min`) : T('now', 'agora');
        return `<li class="${fresh && i === 0 ? 'new' : ''}"><span class="fi ${cls}" aria-hidden="true"><svg viewBox="0 0 24 24">${svg}</svg></span><span>${T(e.en, e.pt)}</span><small>${when}</small></li>`;
      }).join('');
    }
    function pushFeed(k, en, pt) { feed.unshift({ k, en, pt, ago: 0 }); feed = feed.slice(0, 6); renderFeed(true); }

    /* ações */
    function ping(p) {
      if (p.st !== 'direct' && p.st !== 'relay') return;
      selected = p;
      $$('.peer', listEl).forEach((b) => b.classList.toggle('sel', b === p.el));
      p.ring = 1;
      if (reduced) { p.ms = jitter(p); p.flash = 1; updateMs(); draw(); setTimeout(() => { p.flash = 0; updateMs(); draw(); }, 900); }
      else packets.push({ p, t: 0, dur: 200 + p.ms * 10, dir: 1, kind: 'ping' });
      kick();
    }

    function setJoinLabel() {
      const span = $('[data-join-label]');
      if (!span) return;
      const done = !queue.length;
      span.dataset.en = done ? 'Reset map' : 'Peer joins';
      span.dataset.pt = done ? 'Resetar mapa' : 'Alguém entra';
      span.textContent = T(span.dataset.en, span.dataset.pt);
    }

    function changed(a) { reheat(a); if (reduced) { settle(); draw(); } renderList(); kick(); }

    function join() {
      if (joinBusy) return;
      if (!queue.length) { reset(); return; }
      const spec = queue.shift();
      let p = peers.find((x) => x.name === spec.name);
      if (!p) { p = mk(spec.name, spec.ip, 'offline', spec.base); peers.push(p); }
      joinBusy = true;
      if (joinBtn) joinBtn.disabled = true;
      p.st = 'offer'; p.relayMs = 0;
      enterFromEdge(p);
      pushFeed('join', `${p.name} joined ${NET}`, `${p.name} entrou em ${NET}`);
      changed(0.9);
      later(1500, () => {
        p.st = 'relay';
        p.relayMs = Math.round(p.base + 46 + Math.random() * 14);
        p.ms = jitter(p);
        pushFeed('relay', `${p.name}: connected through the relay`, `${p.name}: conectado pelo relay`);
        changed(0.7);
      });
      later(3700, () => {
        if (spec.stay) {
          pushFeed('relay', `${p.name}: no direct path, staying on the relay`, `${p.name}: sem caminho direto, fica no relay`);
        } else {
          p.st = 'direct';
          p.ms = jitter(p);
          pushFeed('direct', `${p.name}: direct connection`, `${p.name}: conexão direta`);
          changed(0.7);
        }
        joinBusy = false;
        if (joinBtn) joinBtn.disabled = false;
        setJoinLabel();
      });
    }

    function reset() {
      timers.splice(0).forEach(clearTimeout);
      joinBusy = false;
      if (joinBtn) joinBtn.disabled = false;
      peers = START(); queue = QUEUE(); feed = FEED0(); packets = []; selected = null; hover = null;
      placeStart();
      setJoinLabel();
      renderList(); renderFeed(false);
      if (reduced) draw();
      kick();
    }

    /* arquivo chegando: aceitar/recusar, .part, CRC32, recibo */
    const fmt = (mb) => `${mb.toFixed(1)} MB`;
    function cardText() {
      if (!xfer || !card) return;
      const { f } = xfer;
      const sub = $('[data-fc-sub]', card);
      $('[data-fc-name]', card).textContent = xfer.state === 'run' ? `${f.name}.part` : f.name;
      sub.className = 'fc-sub';
      if (xfer.state === 'offer') sub.textContent = T(`${f.from} wants to send you this · ${fmt(f.size)}`, `${f.from} quer te enviar · ${fmt(f.size)}`);
      else if (xfer.state === 'run') sub.textContent = T(`${fmt(xfer.done)} of ${fmt(f.size)} · ${xfer.rate.toFixed(1)} MB/s · ${f.from}`, `${fmt(xfer.done)} de ${fmt(f.size)} · ${xfer.rate.toFixed(1)} MB/s · ${f.from}`);
      else if (xfer.state === 'done') { sub.textContent = T(`Received from ${f.from} · CRC32 ok · receipt sent`, `Recebido de ${f.from} · CRC32 ok · recibo enviado`); sub.classList.add('ok'); }
      else if (xfer.state === 'declined') { sub.textContent = T('Declined. Nothing was written.', 'Recusado. Nada foi gravado.'); sub.classList.add('bad'); }
      const bar = $('[data-fc-bar]', card);
      bar.hidden = xfer.state !== 'run' && xfer.state !== 'done';
      $('i', bar).style.width = `${Math.min(100, (xfer.done / f.size) * 100).toFixed(1)}%`;
      $('[data-fc-act]', card).hidden = xfer.state !== 'offer';
      const rate = $('[data-mesh-rate]');
      if (rate) { rate.hidden = xfer.state !== 'run'; rate.textContent = `↓ ${xfer.rate.toFixed(1)} MB/s`; }
    }
    function hideCardSoon(ms) {
      const x = xfer;
      setTimeout(() => { if (xfer === x && card) { card.hidden = true; xfer = null; if (fileBtn) fileBtn.disabled = false; } }, ms);
    }
    function offerFile() {
      if (xfer) { const a = $('[data-fc-accept]', card); if (a && xfer.state === 'offer') a.focus(); return; }
      const f = FILES[fileIdx++ % FILES.length];
      const p = peers.find((x) => x.name === f.from && (x.st === 'direct' || x.st === 'relay'));
      if (!p || !card) return;
      xfer = { f, peer: p, done: 0, rate: 3.3, state: 'offer' };
      card.hidden = false;
      cardText();
      pushFeed('file', `${f.from} wants to send you ${f.name}`, `${f.from} quer te enviar ${f.name}`);
      const a = $('[data-fc-accept]', card);
      if (a) a.focus({ preventScroll: true });
    }
    function accept() {
      if (!xfer || xfer.state !== 'offer') return;
      xfer.state = 'run';
      if (fileBtn) fileBtn.disabled = true;
      cardText();
      let t0 = performance.now();
      clearInterval(xferTimer);
      xferTimer = setInterval(() => {
        const now = performance.now();
        xfer.rate = Math.max(2.6, Math.min(3.9, xfer.rate + (Math.random() - 0.5) * 0.3));
        xfer.done = Math.min(xfer.f.size, xfer.done + (xfer.rate * (now - t0)) / 1000);
        t0 = now;
        if (xfer.done >= xfer.f.size) {
          clearInterval(xferTimer);
          xfer.state = 'done';
          pushFeed('file', `Received from ${xfer.f.from}: ${xfer.f.name}`, `Recebido de ${xfer.f.from}: ${xfer.f.name}`);
          hideCardSoon(4200);
        }
        cardText();
      }, 200);
      kick();
    }
    function decline() {
      if (!xfer || xfer.state !== 'offer') return;
      xfer.state = 'declined';
      cardText();
      pushFeed('no', `You declined ${xfer.f.name}`, `Você recusou ${xfer.f.name}`);
      hideCardSoon(1600);
    }

    /* laço: só roda visível, com a aba aberta e sem "reduzir movimento"; ~30 fps */
    const running = () => visible && !document.hidden;
    function frame(now) {
      raf = 0;
      if (!running() || reduced) return;
      const dt = now - last;
      if (dt >= 30) { last = now; update(now, Math.min(dt, 80)); draw(now); }
      raf = requestAnimationFrame(frame);
    }
    function kick() {
      if (reduced) {
        clearInterval(slowTimer);
        if (running()) slowTimer = setInterval(() => { if (running()) { tickPing(); draw(); } }, 2500);
        draw();
        return;
      }
      clearInterval(slowTimer);
      if (running() && !raf) { last = performance.now(); raf = requestAnimationFrame(frame); }
    }

    function resize() {
      const r = mapEl.getBoundingClientRect();
      const nw = Math.max(200, Math.round(r.width)), nh = Math.max(200, Math.round(r.height));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      const first = W === 600 && H === 440 && !resize.done;
      W = nw; H = nh;
      cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
      buildGrid();
      if (first) { resize.done = true; placeStart(); } else { settle(120); }
      draw();
    }

    function hit(e) {
      const r = cv.getBoundingClientRect();
      const x = e.clientX - r.left - W / 2, y = e.clientY - r.top - H / 2;
      let best = null, bd = 20;
      for (const p of active()) { const d = Math.hypot(p.x - x, p.y - y); if (d < bd) { bd = d; best = p; } }
      if (!best && Math.hypot(x, y) < 16) best = ME;
      return best;
    }
    cv.addEventListener('pointermove', (e) => {
      const h = hit(e);
      if (h !== hover) { hover = h; cv.style.cursor = h && h !== ME ? 'pointer' : 'default'; if (reduced || !raf) draw(); }
    });
    cv.addEventListener('pointerleave', () => { hover = null; if (reduced || !raf) draw(); });
    cv.addEventListener('click', (e) => {
      const h = hit(e);
      if (h && h !== ME) ping(h);
      else if (h === ME) toast("That's you: larper-pc, 26.14.88.3", 'Esse é você: larper-pc, 26.14.88.3');
    });
    if (joinBtn) joinBtn.addEventListener('click', join);
    if (fileBtn) fileBtn.addEventListener('click', offerFile);
    if (card) {
      $('[data-fc-accept]', card).addEventListener('click', accept);
      $('[data-fc-decline]', card).addEventListener('click', decline);
    }

    if ('IntersectionObserver' in window) {
      new IntersectionObserver((es) => { visible = es[0].isIntersecting; kick(); }, { threshold: 0.02 }).observe(cv);
    } else visible = true;
    document.addEventListener('visibilitychange', kick);
    mqReduce.addEventListener('change', (e) => { reduced = e.matches; if (reduced) { if (raf) cancelAnimationFrame(raf); raf = 0; packets = []; settle(); } kick(); });
    if ('ResizeObserver' in window) new ResizeObserver(() => resize()).observe(mapEl);
    else window.addEventListener('resize', resize);

    readColors();
    resize();
    renderList();
    renderFeed(false);
    setJoinLabel();
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => draw());
    kick();

    return {
      recolor() { readColors(); draw(); },
      relabel() { setJoinLabel(); renderList(); renderFeed(false); cardText(); draw(); },
      join, offerFile,
    };
  })();
  if (mesh) { themeListeners.push(() => mesh.recolor()); langListeners.push(() => mesh.relabel()); }

  /* ---------- copiar ---------- */
  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return true; } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
      ta.remove();
      return ok;
    }
  }
  function initCopy() {
    $$('[data-copy], [data-copy-from]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const text = btn.dataset.copy || ($(btn.dataset.copyFrom) || {}).textContent || '';
        const ok = await copyText(text.trim());
        const prev = btn.innerHTML;
        btn.textContent = ok ? T('Copied!', 'Copiado!') : T('Select it', 'Selecione');
        if (ok) toast('Copied to the clipboard', 'Copiado para a área de transferência');
        setTimeout(() => { btn.innerHTML = prev; }, 1400);
      });
    });
    // O comando do hero segue o sistema de quem visita.
    if (/Windows/i.test(navigator.userAgent)) {
      const c = $('[data-fetch-cmd]'), o = $('[data-fetch-os]');
      if (c) c.textContent = CMD.windows;
      if (o) o.textContent = 'powershell';
    }
  }

  /* ---------- topo: tema, modo, idioma, menu, seção ativa ---------- */
  function initTop() {
    $$('[data-next-theme]').forEach((b) => b.addEventListener('click', () => nextTheme(1)));
    $$('.theme-card[data-theme-pick]').forEach((b) => b.addEventListener('click', () => applyTheme(b.dataset.themePick, { save: true, toast: true })));
    const tg = $('.theme-grid');
    if (tg) tg.addEventListener('keydown', (e) => {
      const cards = $$('.theme-card', tg);
      const i = cards.indexOf(document.activeElement);
      if (i < 0) return;
      const d = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0;
      if (!d) return;
      e.preventDefault();
      const n = cards[(i + d + cards.length) % cards.length];
      n.focus(); n.click();
    });
    $$('[data-mode-pick]').forEach((b) => b.addEventListener('click', () => applyMode(b.dataset.modePick, { save: true })));
    $$('[data-mode-cycle]').forEach((b) => b.addEventListener('click', () => {
      const order = ['system', 'dark', 'light'];
      applyMode(order[(order.indexOf(modePref) + 1) % 3], { save: true, toast: true });
    }));
    $$('[data-lang-toggle]').forEach((b) => b.addEventListener('click', () => applyLang(lang === 'pt' ? 'en' : 'pt', { save: true })));

    const burger = $('.burger'), nav = $('#nav');
    if (burger && nav) {
      const set = (open) => { nav.classList.toggle('open', open); burger.setAttribute('aria-expanded', String(open)); };
      burger.addEventListener('click', () => set(!nav.classList.contains('open')));
      $$('a', nav).forEach((a) => a.addEventListener('click', () => set(false)));
      document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && nav.classList.contains('open')) { set(false); burger.focus(); } });
      document.addEventListener('click', (e) => { if (nav.classList.contains('open') && !nav.contains(e.target) && !burger.contains(e.target)) set(false); });
    }

    if ('IntersectionObserver' in window) {
      const links = new Map($$('#nav a').map((a) => [a.getAttribute('href').slice(1), a]));
      const io = new IntersectionObserver((es) => {
        es.forEach((en) => {
          if (!en.isIntersecting) return;
          links.forEach((a, id) => { const on = id === en.target.id; a.classList.toggle('active', on); if (on) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); });
        });
      }, { rootMargin: '-45% 0px -50% 0px' });
      links.forEach((_, id) => { const s = document.getElementById(id); if (s) io.observe(s); });
    }
  }

  /* ---------- filtro de recursos ---------- */
  function initFeatures() {
    const chips = $$('[data-feat-cat]');
    chips.forEach((c) => c.addEventListener('click', () => {
      const cat = c.dataset.featCat;
      chips.forEach((x) => x.setAttribute('aria-pressed', String(x === c)));
      $$('.feat[data-cat]').forEach((f) => { f.hidden = cat !== 'all' && f.dataset.cat !== cat; });
    }));
  }

  /* ---------- cortina escuro/claro ---------- */
  function initCurtain() {
    $$('.curtain').forEach((el) => {
      const set = (pct) => {
        pct = Math.max(3, Math.min(97, pct));
        el.style.setProperty('--pos', `${pct.toFixed(1)}%`);
        el.setAttribute('aria-valuenow', String(Math.round(pct)));
      };
      const fromX = (x) => { const r = el.getBoundingClientRect(); set(((x - r.left) / r.width) * 100); };
      let drag = false;
      el.addEventListener('pointerdown', (e) => { drag = true; el.setPointerCapture(e.pointerId); fromX(e.clientX); });
      el.addEventListener('pointermove', (e) => { if (drag) fromX(e.clientX); });
      const stop = () => { drag = false; };
      el.addEventListener('pointerup', stop);
      el.addEventListener('pointercancel', stop);
      el.addEventListener('keydown', (e) => {
        const cur = Number(el.getAttribute('aria-valuenow')) || 50;
        const m = { ArrowLeft: -5, ArrowDown: -5, ArrowRight: 5, ArrowUp: 5, PageDown: -20, PageUp: 20 };
        if (e.key in m) { e.preventDefault(); set(cur + m[e.key]); }
        else if (e.key === 'Home') { e.preventDefault(); set(3); }
        else if (e.key === 'End') { e.preventDefault(); set(97); }
      });
    });
  }

  /* ---------- abas de instalação ---------- */
  function initTabs() {
    const tabs = $$('[role="tab"][data-os-tab]');
    const pick = (t, focus) => {
      tabs.forEach((x) => {
        const on = x === t;
        x.setAttribute('aria-selected', String(on));
        x.tabIndex = on ? 0 : -1;
        const p = document.getElementById(x.getAttribute('aria-controls'));
        if (p) p.hidden = !on;
      });
      if (focus) t.focus();
    };
    tabs.forEach((t, i) => {
      t.addEventListener('click', () => pick(t, false));
      t.addEventListener('keydown', (e) => {
        const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
        if (d) { e.preventDefault(); pick(tabs[(i + d + tabs.length) % tabs.length], true); }
        else if (e.key === 'Home') { e.preventDefault(); pick(tabs[0], true); }
        else if (e.key === 'End') { e.preventDefault(); pick(tabs[tabs.length - 1], true); }
      });
    });
    if (/Windows/i.test(navigator.userAgent)) { const w = tabs.find((t) => t.dataset.osTab === 'windows'); if (w) pick(w, false); }
  }

  /* ---------- lightbox ---------- */
  const lb = (() => {
    const modal = $('#lightbox'), img = $('#lb-img'), cap = $('#lb-cap');
    if (!modal) return null;
    const btns = $$('[data-lightbox]');
    let idx = 0, back = null;
    const show = (i) => {
      idx = (i + btns.length) % btns.length;
      const b = btns[idx], im = $('img', b);
      img.src = im.getAttribute('src');
      img.alt = im.alt;
      cap.textContent = T(b.dataset.lbEn, b.dataset.lbPt);
    };
    const open = (i) => { back = document.activeElement; show(i); modal.classList.add('open'); $('[data-lb-close]', modal).focus(); };
    const close = () => { modal.classList.remove('open'); if (back) back.focus(); };
    btns.forEach((b, i) => b.addEventListener('click', () => open(i)));
    modal.addEventListener('click', (e) => { if (e.target === modal) close(); });
    $('[data-lb-close]', modal).addEventListener('click', close);
    $('[data-lb-prev]', modal).addEventListener('click', () => show(idx - 1));
    $('[data-lb-next]', modal).addEventListener('click', () => show(idx + 1));
    modal.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { e.preventDefault(); close(); }
      else if (e.key === 'ArrowLeft') show(idx - 1);
      else if (e.key === 'ArrowRight') show(idx + 1);
      else if (e.key === 'Tab') {
        const f = $$('button', modal); const first = f[0], lastB = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); lastB.focus(); }
        else if (!e.shiftKey && document.activeElement === lastB) { e.preventDefault(); first.focus(); }
      }
    });
    return { isOpen: () => modal.classList.contains('open'), close };
  })();

  /* ---------- paleta Ctrl+K ---------- */
  const palette = (() => {
    const modal = $('#palette'), inp = $('#pal-in'), list = $('#pal-list');
    if (!modal) return null;
    let sel = 0, items = [], back = null;
    const norm = (s) => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
    const go = (id) => () => { const el = document.getElementById(id); if (el) el.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth' }); };
    function build() {
      const s = [
        ['mesh', 'Network map (demo)', 'Mapa da rede (demo)'], ['inside', 'Inside: two programs', 'Por dentro: dois programas'],
        ['features', 'Features', 'Recursos'], ['status', 'Status: what is tested', 'Estado: o que foi testado'],
        ['themes', 'Themes', 'Temas'], ['shots', 'Screenshots', 'Telas'], ['install', 'Install', 'Instalar'],
      ].map(([id, en, pt]) => ({ t: T(en, pt), s: `#${id}`, run: go(id) }));
      const th = THEMES.map((k) => ({ t: `${T('Theme', 'Tema')}: ${TNAME[lang][k]}`, s: k === theme ? '✓' : 'F2', k: `${k} ${TNAME.en[k]}`, run: () => applyTheme(k, { save: true, toast: true }) }));
      const md = ['dark', 'light', 'system'].map((m) => ({ t: `${T('Mode', 'Modo')}: ${MODE_NAME[lang][m]}`, s: m === modePref ? '✓' : '', k: m, run: () => applyMode(m, { save: true, toast: true }) }));
      const act = [
        { t: T('Switch to Portuguese', 'Mudar para inglês'), s: 'EN ↔ PT-BR', k: 'language idioma', run: () => applyLang(lang === 'pt' ? 'en' : 'pt', { save: true }) },
        { t: T('Copy the Linux install command', 'Copiar o comando de instalação do Linux'), s: 'curl', run: async () => { if (await copyText(CMD.linux)) toast('Copied', 'Copiado'); } },
        { t: T('Copy the Windows install command', 'Copiar o comando de instalação do Windows'), s: 'irm', run: async () => { if (await copyText(CMD.windows)) toast('Copied', 'Copiado'); } },
        { t: T('Demo: a peer joins', 'Demo: alguém entra'), s: 'mesh', run: () => { go('mesh')(); if (mesh) mesh.join(); } },
        { t: T('Demo: incoming file', 'Demo: receber arquivo'), s: 'mesh', run: () => { go('mesh')(); if (mesh) mesh.offerFile(); } },
        { t: T('Open on GitHub', 'Abrir no GitHub'), s: '↗', run: () => window.open(GH, '_blank', 'noopener') },
        { t: 'Releases', s: '↗', run: () => window.open(`${GH}/releases`, '_blank', 'noopener') },
      ];
      const all = [...s, ...th, ...md, ...act];
      const q = norm(inp.value.trim());
      return q ? all.filter((it) => norm(`${it.t} ${it.s} ${it.k || ''}`).includes(q)) : all;
    }
    function render() {
      items = build();
      sel = Math.max(0, Math.min(sel, items.length - 1));
      if (!items.length) { list.innerHTML = `<li class="pal-empty">${T('Nothing found.', 'Nada encontrado.')}</li>`; inp.removeAttribute('aria-activedescendant'); return; }
      list.innerHTML = items.map((it, i) => `<li class="pal-it" role="option" id="pal-${i}" aria-selected="${i === sel}" data-i="${i}"><span>${it.t}</span><small>${it.s}</small></li>`).join('');
      inp.setAttribute('aria-activedescendant', `pal-${sel}`);
      const cur = $(`#pal-${sel}`);
      if (cur) cur.scrollIntoView({ block: 'nearest' });
    }
    function run(i) { const it = items[i]; close(); if (it) it.run(); }
    function open() { back = document.activeElement; modal.classList.add('open'); inp.value = ''; sel = 0; render(); setTimeout(() => inp.focus(), 0); }
    function close() { modal.classList.remove('open'); if (back && back.focus) back.focus(); }
    list.addEventListener('click', (e) => { const li = e.target.closest('[data-i]'); if (li) run(Number(li.dataset.i)); });
    list.addEventListener('mousemove', (e) => { const li = e.target.closest('[data-i]'); if (li && Number(li.dataset.i) !== sel) { sel = Number(li.dataset.i); render(); } });
    modal.addEventListener('click', (e) => { if (e.target === modal) close(); });
    inp.addEventListener('input', () => { sel = 0; render(); });
    inp.addEventListener('keydown', (e) => {
      const n = Math.max(1, items.length);
      if (e.key === 'ArrowDown') { e.preventDefault(); sel = (sel + 1) % n; render(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); sel = (sel - 1 + n) % n; render(); }
      else if (e.key === 'Enter') { e.preventDefault(); run(sel); }
      else if (e.key === 'Escape') { e.preventDefault(); close(); }
      else if (e.key === 'Tab') e.preventDefault();
    });
    $$('[data-open-palette]').forEach((b) => b.addEventListener('click', open));
    return { open, close, isOpen: () => modal.classList.contains('open'), refresh: () => { if (modal.classList.contains('open')) render(); } };
  })();
  if (palette) langListeners.push(palette.refresh);

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (!palette) return;
      if (palette.isOpen()) palette.close(); else palette.open();
    } else if (e.key === 'F2') {
      e.preventDefault();
      nextTheme(e.shiftKey ? -1 : 1);
      if (palette) palette.refresh();
    }
  });

  /* ---------- boot ---------- */
  root.dataset.theme = theme;
  root.dataset.mode = effectiveMode();
  initCopy();
  applyLang(lang);
  initTop();
  initFeatures();
  initCurtain();
  initTabs();
  drawBackdrop(true);
  if (mesh) mesh.recolor();
  void lb;
})();
