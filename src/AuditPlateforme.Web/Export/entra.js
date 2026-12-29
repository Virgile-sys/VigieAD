(function () {
  'use strict';
  // Rapport autonome Microsoft Entra ID : tout est construit avec textContent / createElement (jamais de HTML injecte).
  var D = JSON.parse(document.getElementById('donnees').textContent);
  var L = D.libelles, SVG = 'http://www.w3.org/2000/svg';
  var RANG = { CRITIQUE: 6, ELEVE: 5, MOYEN: 4, A_NETTOYER: 3, FAIBLE: 2, INFO: 1 };
  var ANOMALIE = { CRITIQUE: 1, ELEVE: 1, MOYEN: 1, A_NETTOYER: 1 };
  var selT = { m: true, i: true }, filtre = null, recherche = '', tous = false, ouverts = {}, tri = { col: 'cr', sens: -1 };

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; }
  function sv(tag, attrs, txt) { var e = document.createElementNS(SVG, tag); for (var k in attrs) e.setAttribute(k, attrs[k]); if (txt != null) e.textContent = txt; return e; }
  function vider(e) { while (e.firstChild) e.removeChild(e.firstChild); }
  function badge(cls, txt) { return el('span', 'badge ' + cls, txt); }
  function dansSelection(c) { return selT[c.inv ? 'i' : 'm']; }
  var FILTRES = {
    anomalies: function (c) { return ANOMALIE[c.cr] === 1; },
    CRITIQUE: function (c) { return c.cr === 'CRITIQUE'; },
    ELEVE: function (c) { return c.cr === 'ELEVE'; },
    MOYEN: function (c) { return c.cr === 'MOYEN'; },
    A_NETTOYER: function (c) { return c.cr === 'A_NETTOYER'; },
    sansMfa: function (c) { return c.a && c.mfa === 0; },
    admins: function (c) { return c.a && c.adm; },
    dormants: function (c) { return c.a && c.dor; }
  };
  function correspond(c) {
    if (!recherche) return true;
    return [c.u, c.n, c.ad].concat(c.r, c.li).some(function (v) { return v && v.toLowerCase().indexOf(recherche) >= 0; });
  }
  function lignes() {
    var f = filtre ? FILTRES[filtre] : (tous ? function () { return true; } : FILTRES.anomalies);
    return D.comptes.filter(function (c) { return dansSelection(c) && f(c) && correspond(c); });
  }

  function pastilles() {
    var z = $('pastilles'); vider(z);
    [['m', L.membres], ['i', L.invites]].forEach(function (t) {
      var b = el('button', 'puce' + (selT[t[0]] ? ' on' : ''), (selT[t[0]] ? '✓ ' : '○ ') + t[1]); b.type = 'button';
      b.addEventListener('click', function () { selT[t[0]] = !selT[t[0]]; tout(); });
      z.appendChild(b);
    });
    var c = el('label', 'puce' + (tous ? ' on' : '')); var cb = el('input'); cb.type = 'checkbox'; cb.checked = tous;
    cb.addEventListener('change', function () { tous = cb.checked; tout(); });
    c.appendChild(cb); c.appendChild(document.createTextNode(' ' + L.sansAnomalie)); z.appendChild(c);
  }

  function compteurs() {
    var base = D.comptes.filter(function (c) { return dansSelection(c) && correspond(c); });
    var z = $('tuiles'); vider(z);
    [['anomalies', L.anomalies], ['CRITIQUE', L.crit.CRITIQUE], ['ELEVE', L.crit.ELEVE], ['MOYEN', L.crit.MOYEN], ['A_NETTOYER', L.crit.A_NETTOYER],
     ['sansMfa', L.sansMfa], ['admins', L.admins], ['dormants', L.dormants]].forEach(function (t) {
      if ((t[0] === 'sansMfa' && !D.mfaDisponible) || (t[0] === 'dormants' && !D.connexionsDisponibles)) return;
      var n = base.filter(FILTRES[t[0]]).length;
      var b = el('button', 'tuile' + (filtre === t[0] ? ' on' : '')); b.type = 'button';
      b.appendChild(el('b', null, String(n))); b.appendChild(el('span', null, t[1]));
      b.addEventListener('click', function () { filtre = filtre === t[0] ? null : t[0]; tout(); });
      z.appendChild(b);
    });
  }

  function plafond(max) {
    var brut = Math.max(1, max) / 4, p = Math.pow(10, Math.floor(Math.log10(brut)));
    var f = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10];
    for (var i = 0; i < f.length; i++) { var s = f[i] * p; if (s >= brut && s >= 1 && Math.abs(s - Math.round(s)) < 1e-9) return Math.round(s) * 4; }
    return Math.ceil(brut) * 4;
  }
  function courbe() {
    var js = D.mesures.map(function (m) { return m.j; }), v = D.mesures.map(function (m) { return m.n; });
    if (js.length < 2) {
      // Une seule mesure (ou aucune) : la courbe se construit au fil des audits quotidiens.
      var c1 = el('div', 'carte pleine'), t1 = el('h2', null, D.locataire); t1.appendChild(el('span', 'doux', ' ' + L.courbe)); c1.appendChild(t1);
      c1.appendChild(el('p', null, js.length ? L.unePoint.replace('{0}', v[0]).replace('{1}', js[0]) : L.aucunPoint));
      return c1;
    }
    var W = 1100, H = 240, Lm = 44, R = 112, T = 12, B = 26, w = W - Lm - R, h = H - T - B, n = js.length;
    var max = 0; v.forEach(function (x) { if (x > max) max = x; });
    var top = plafond(max);
    function X(i) { return Lm + w * i / (n - 1); }
    function Y(x) { return T + h - h * x / top; }
    var carte = el('div', 'carte pleine'), h2 = el('h2', null, D.locataire); h2.appendChild(el('span', 'doux', ' ' + L.courbe)); carte.appendChild(h2);
    var g = el('div', 'graphe'), svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': L.courbe });
    for (var k = 0; k <= 4; k++) { var y = top * k / 4; svg.appendChild(sv('line', { 'class': 'grille', x1: Lm, x2: W - R, y1: Y(y), y2: Y(y) })); svg.appendChild(sv('text', { 'class': 'axe', x: Lm - 6, y: Y(y) + 4, 'text-anchor': 'end' }, String(y))); }
    [0, Math.floor(n / 2), n - 1].filter(function (x, i, a) { return a.indexOf(x) === i; }).forEach(function (i) {
      svg.appendChild(sv('text', { 'class': 'axe', x: X(i), y: H - 8, 'text-anchor': i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle' }, js[i].slice(8, 10) + '/' + js[i].slice(5, 7)));
    });
    var d = '';
    v.forEach(function (x, i) { d += (i === 0 ? 'M' : 'L') + X(i).toFixed(1) + ',' + Y(x).toFixed(1) + ' '; });
    svg.appendChild(sv('path', { 'class': 'trace c3', d: d }));
    var der = v[n - 1];
    svg.appendChild(sv('circle', { 'class': 'point c3', cx: X(n - 1), cy: Y(der), r: 4 }));
    svg.appendChild(sv('text', { 'class': 'etiquette', x: W - R + 10, y: Y(der) + 4 }, der + ' ' + L.courbe));
    var ret = sv('line', { 'class': 'reticule', x1: 0, x2: 0, y1: T, y2: H - B }); svg.appendChild(ret);
    var zone = sv('rect', { 'class': 'zone', x: Lm, y: T, width: w, height: h }); svg.appendChild(zone);
    var bulle = el('div', 'bulle'); bulle.hidden = true;
    zone.addEventListener('pointerleave', function () { ret.style.visibility = 'hidden'; bulle.hidden = true; });
    zone.addEventListener('pointermove', function (ev) {
      var pt = svg.createSVGPoint(); pt.x = ev.clientX; pt.y = ev.clientY; var p = pt.matrixTransform(svg.getScreenCTM().inverse());
      var i = Math.max(0, Math.min(n - 1, Math.round((p.x - Lm) / w * (n - 1))));
      ret.setAttribute('x1', X(i)); ret.setAttribute('x2', X(i)); ret.style.visibility = 'visible';
      vider(bulle); bulle.appendChild(el('strong', null, js[i].split('-').reverse().join('/')));
      var l = el('div'); l.appendChild(el('i', 'pastille c3')); l.appendChild(el('b', null, String(v[i]))); l.appendChild(document.createTextNode(' ' + L.courbe)); bulle.appendChild(l);
      bulle.hidden = false;
      var r = g.getBoundingClientRect(), px = ev.clientX - r.left;
      bulle.style.left = (px + 12 + bulle.offsetWidth > r.width ? px - 12 - bulle.offsetWidth : px + 12) + 'px';
      bulle.style.top = (ev.clientY - r.top - 10) + 'px';
    });
    g.appendChild(svg); g.appendChild(bulle); carte.appendChild(g);
    return carte;
  }

  // Anomalies du locataire (nombre d'administrateurs generaux...) et donnees indisponibles faute de licence.
  var haut = el('div');
  if (D.locataireAnomalies.length || D.manques.length) {
    var cl = el('div', 'carte pleine'); cl.appendChild(el('h2', null, L.locataireTitre));
    D.locataireAnomalies.forEach(function (a) { var p = el('p'); p.appendChild(badge(a.cr, L.crit[a.cr] || a.cr)); p.appendChild(document.createTextNode(' ' + a.r)); cl.appendChild(p); });
    D.manques.forEach(function (m) { var p = el('p'); p.appendChild(badge('info', L.indisponible)); p.appendChild(document.createTextNode(' ' + m)); cl.appendChild(p); });
    haut.appendChild(cl);
  }
  $('graphiques').appendChild(haut);
  var section = el('details', 'section'); section.open = true;
  var sm = el('summary'); sm.appendChild(el('h2', 'titre-section', L.secCourbes)); section.appendChild(sm);
  var corpsCourbe = el('div'); section.appendChild(corpsCourbe); $('graphiques').appendChild(section);
  function graphiques() { vider(corpsCourbe); var c = courbe(); if (c) corpsCourbe.appendChild(c); section.hidden = !c; }

  var COLS = [
    ['cr', L.col.criticite, function (c) { return (RANG[c.cr] || 0) * 1000 + c.s; }],
    ['u', L.col.upn, function (c) { return c.u.toLowerCase(); }],
    ['n', L.col.nom, function (c) { return (c.n || '').toLowerCase(); }],
    ['t', L.col.type, function (c) { return c.t; }],
    ['e', L.col.etat, function (c) { return c.e; }],
    ['dc', L.col.connexion, function (c) { return c.dc || ''; }],
    ['mfa', L.col.mfa, function (c) { return c.mfa == null ? -1 : c.mfa; }],
    ['r', L.col.roles, function (c) { return c.r.length; }],
    ['li', L.col.licences, function (c) { return c.li.length; }],
    ['s', L.col.score, function (c) { return c.s; }]
  ];
  function detail(c) {
    var tr = el('tr', 'detail'), td = el('td'); td.colSpan = COLS.length;
    var dl = el('dl');
    function ligne(k, v) { if (v == null || v === '') return; dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', null, v)); }
    ligne(L.raisons, c.ra.join(' ; '));
    ligne(L.col.roles, c.r.join(', '));
    ligne(L.methodes, c.me.join(', '));
    ligne(L.ad, c.ad);
    ligne(L.cree, c.cre);
    ligne(L.mdp, c.mdp);
    td.appendChild(dl); tr.appendChild(td);
    return tr;
  }
  function tableau(ls) {
    var col = COLS.filter(function (c) { return c[0] === tri.col; })[0];
    ls.sort(function (a, b) { var x = col[2](a), y = col[2](b); return (x < y ? -1 : x > y ? 1 : (a.u < b.u ? -1 : 1)) * tri.sens; });
    var t = $('tableau'); vider(t);
    var tr = el('tr');
    COLS.forEach(function (c) {
      var th = el('th'), b = el('button', 'tri', c[1] + (tri.col === c[0] ? (tri.sens > 0 ? ' ▲' : ' ▼') : '')); b.type = 'button';
      b.addEventListener('click', function () { if (tri.col === c[0]) tri.sens = -tri.sens; else { tri.col = c[0]; tri.sens = (c[0] === 'cr' || c[0] === 's' || c[0] === 'r' || c[0] === 'li' || c[0] === 'dc') ? -1 : 1; } rendreTableau(); });
      th.appendChild(b); tr.appendChild(th);
    });
    var thead = el('thead'); thead.appendChild(tr); t.appendChild(thead);
    var tb = el('tbody');
    ls.slice(0, 5000).forEach(function (c) {
      var r = el('tr', 'cliquable' + (ouverts[c.u] ? ' ouvert' : ''));
      var tc = el('td'); tc.appendChild(ANOMALIE[c.cr] ? badge(c.cr, L.crit[c.cr] || c.cr) : badge('oui', L.crit[c.cr] || c.cr)); r.appendChild(tc);
      var tu = el('td'); tu.appendChild(el('code', null, c.u)); if (c.ra.length) tu.appendChild(el('div', 'doux', c.ra[0])); r.appendChild(tu);
      r.appendChild(el('td', null, c.n || ''));
      r.appendChild(el('td', null, c.t));
      r.appendChild(el('td', null, c.e));
      r.appendChild(el('td', null, c.dcl));
      var tm = el('td'); if (c.res) tm.textContent = '–'; else tm.appendChild(badge(c.mfa === 0 ? 'CRITIQUE' : c.mfa === 1 ? 'MOYEN' : c.mfa === 2 ? 'oui' : 'info', c.mfal)); r.appendChild(tm);
      r.appendChild(el('td', null, c.r.length ? c.r.join(', ') : '–'));
      r.appendChild(el('td', null, licences(c)));
      r.appendChild(el('td', null, String(c.s)));
      r.addEventListener('click', function () { if (ouverts[c.u]) delete ouverts[c.u]; else ouverts[c.u] = true; rendreTableau(); });
      tb.appendChild(r);
      if (ouverts[c.u]) tb.appendChild(detail(c));
    });
    t.appendChild(tb);
  }

  function csv(ls) {
    function champ(v) { v = v == null ? '' : String(v); if (v.length && '=+-@\t\r'.indexOf(v[0]) >= 0) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; }
    var out = [D.csvEntetes.map(champ).join(';')];
    ls.forEach(function (c) {
      out.push([c.u, c.n, c.t, c.e, c.dcl, c.mfal, c.me.join(', '), c.r.join(', '), c.ad, licences(c), L.crit[c.cr] || c.cr, c.s, c.ra.join(' ; ')].map(champ).join(';'));
    });
    var s = '\ufeff' + out.join('\r\n') + '\r\n';
    return 'data:text/csv;charset=utf-8;base64,' + btoa(unescape(encodeURIComponent(s)));
  }

  function licences(c) { return c.li.length ? c.li.join(', ') : c.lic ? L.oui : '–'; }
  function rendreTableau() {
    var ls = lignes();
    $('compte').textContent = L.resultats.replace('{0}', ls.length) + ' · ' + L.cliquer;
    tableau(ls);
    $('csv').href = csv(ls);
  }
  function tout() { pastilles(); compteurs(); graphiques(); rendreTableau(); }

  $('recherche').addEventListener('input', function (e) { recherche = e.target.value.trim().toLowerCase(); compteurs(); rendreTableau(); });
  $('interactif').hidden = false;
  tout();
})();
