(function () {
  'use strict';
  // Rapport autonome des serveurs de fichiers : tout est construit avec textContent / createElement (jamais de HTML injecte).
  var D = JSON.parse(document.getElementById('donnees').textContent);
  var L = D.libelles, SVG = 'http://www.w3.org/2000/svg';
  var RANG = { CRITIQUE: 3, ELEVE: 2, MOYEN: 1 };
  var selS = {}, selP = {}, filtre = null, recherche = '', tous = false, ouverts = {}, tri = { col: 'cr', sens: -1 };
  D.serveurs.forEach(function (s, i) { selS[i] = true; });

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; }
  function sv(tag, attrs, txt) { var e = document.createElementNS(SVG, tag); for (var k in attrs) e.setAttribute(k, attrs[k]); if (txt != null) e.textContent = txt; return e; }
  function vider(e) { while (e.firstChild) e.removeChild(e.firstChild); }
  function badge(cls, txt) { return el('span', 'badge ' + cls, txt); }
  function unServeur() { var n = 0, i0 = -1; Object.keys(selS).forEach(function (k) { if (selS[k]) { n++; i0 = +k; } }); return n === 1 ? i0 : -1; }
  function partageOk(d) { var aucun = true; for (var k in selP) if (selP[k]) aucun = false; return aucun || selP[d.p] === true; }
  function dansSelection(d) { return selS[d.s] && (unServeur() < 0 || partageOk(d)); }
  var FILTRES = {
    explicites: function () { return true; },
    anomalies: function (d) { return d.an > 0; },
    CRITIQUE: function (d) { return d.cr === 'CRITIQUE'; },
    ELEVE: function (d) { return d.cr === 'ELEVE'; },
    MOYEN: function (d) { return d.cr === 'MOYEN'; },
    coupes: function (d) { return d.h; }
  };
  function correspond(d) {
    if (!recherche) return true;
    if (d.c.toLowerCase().indexOf(recherche) >= 0) return true;
    return d.a.some(function (a) { return a.c.toLowerCase().indexOf(recherche) >= 0; });
  }
  function lignes() {
    var f = FILTRES[filtre || (tous ? 'explicites' : 'anomalies')];
    return D.dossiers.filter(function (d) { return dansSelection(d) && f(d) && (tous || filtre === 'coupes' || filtre === 'explicites' || d.an > 0) && correspond(d); });
  }

  // ---------- Pastilles : serveurs, puis partages quand un seul serveur est coche
  function pastilles() {
    var z = $('pastilles'); vider(z);
    D.serveurs.forEach(function (s, i) {
      var b = el('button', 'puce' + (selS[i] ? ' on' : ''), (selS[i] ? '✓ ' : '○ ') + s.n); b.type = 'button';
      b.addEventListener('click', function () { selS[i] = !selS[i]; selP = {}; tout(); });
      z.appendChild(b);
    });
    var u = unServeur();
    if (u >= 0 && D.serveurs[u].partages.length > 1) {
      z.appendChild(el('span', 'separateur', '|'));
      D.serveurs[u].partages.forEach(function (p) {
        var on = selP[p.n] === true;
        var b = el('button', 'puce' + (on ? ' on' : ''), (on ? '✓ ' : '○ ') + p.n); b.type = 'button';
        b.addEventListener('click', function () { selP[p.n] = !on; tout(); });
        z.appendChild(b);
      });
    }
    var c = el('label', 'puce' + (tous ? ' on' : '')); var cb = el('input'); cb.type = 'checkbox'; cb.checked = tous;
    cb.addEventListener('change', function () { tous = cb.checked; if (!tous && filtre === 'explicites') filtre = null; tout(); });
    c.appendChild(cb); c.appendChild(document.createTextNode(' ' + L.sansAnomalie)); z.appendChild(c);
  }

  // ---------- Compteurs cliquables
  function compteurs() {
    var base = D.dossiers.filter(function (d) { return dansSelection(d) && correspond(d); });
    var z = $('tuiles'); vider(z);
    [['explicites', L.explicites], ['anomalies', L.anomalies], ['CRITIQUE', L.crit.CRITIQUE], ['ELEVE', L.crit.ELEVE], ['MOYEN', L.crit.MOYEN], ['coupes', L.coupes]].forEach(function (t) {
      var n = base.filter(FILTRES[t[0]]).length;
      var b = el('button', 'tuile' + (filtre === t[0] ? ' on' : '')); b.type = 'button';
      b.appendChild(el('b', null, String(n))); b.appendChild(el('span', null, t[1]));
      b.addEventListener('click', function () { filtre = filtre === t[0] ? null : t[0]; if (filtre === 'explicites') tous = true; tout(); });
      z.appendChild(b);
    });
  }

  // ---------- Courbe : somme des serveurs selectionnes (derniere valeur connue reprise)
  function plafond(max) {
    var brut = Math.max(1, max) / 4, p = Math.pow(10, Math.floor(Math.log10(brut)));
    var f = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10];
    for (var i = 0; i < f.length; i++) { var s = f[i] * p; if (s >= brut && s >= 1 && Math.abs(s - Math.round(s)) < 1e-9) return Math.round(s) * 4; }
    return Math.ceil(brut) * 4;
  }
  function courbe() {
    var noms = D.serveurs.filter(function (s, i) { return selS[i]; }).map(function (s) { return s.n; });
    var parS = {}, dates = {};
    D.mesures.forEach(function (m) { if (noms.indexOf(m.d) < 0) return; (parS[m.d] = parS[m.d] || {})[m.j] = m.n; dates[m.j] = true; });
    var js = Object.keys(dates).sort(); if (js.length < 2) return null;
    var v = js.map(function () { return null; });
    Object.keys(parS).forEach(function (s) { var dern = null; js.forEach(function (j, i) { if (parS[s][j] != null) dern = parS[s][j]; if (dern != null) v[i] = (v[i] || 0) + dern; }); });
    var W = 1100, H = 240, Lm = 44, R = 112, T = 12, B = 26, w = W - Lm - R, h = H - T - B, n = js.length;
    var max = 0; v.forEach(function (x) { if (x != null && x > max) max = x; });
    var top = plafond(max);
    function X(i) { return Lm + w * i / (n - 1); }
    function Y(x) { return T + h - h * x / top; }
    var carte = el('div', 'carte pleine'), h2 = el('h2', null, L.tous); h2.appendChild(el('span', 'doux', ' ' + L.courbe)); carte.appendChild(h2);
    var g = el('div', 'graphe'), svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': L.courbe });
    for (var k = 0; k <= 4; k++) { var y = top * k / 4; svg.appendChild(sv('line', { 'class': 'grille', x1: Lm, x2: W - R, y1: Y(y), y2: Y(y) })); svg.appendChild(sv('text', { 'class': 'axe', x: Lm - 6, y: Y(y) + 4, 'text-anchor': 'end' }, String(y))); }
    [0, Math.floor(n / 2), n - 1].filter(function (x, i, a) { return a.indexOf(x) === i; }).forEach(function (i) {
      svg.appendChild(sv('text', { 'class': 'axe', x: X(i), y: H - 8, 'text-anchor': i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle' }, js[i].slice(8, 10) + '/' + js[i].slice(5, 7)));
    });
    var d = '', debut = true;
    v.forEach(function (x, i) { if (x == null) { debut = true; return; } d += (debut ? 'M' : 'L') + X(i).toFixed(1) + ',' + Y(x).toFixed(1) + ' '; debut = false; });
    svg.appendChild(sv('path', { 'class': 'trace c3', d: d }));
    var der = v[n - 1];
    if (der != null) { svg.appendChild(sv('circle', { 'class': 'point c3', cx: X(n - 1), cy: Y(der), r: 4 })); svg.appendChild(sv('text', { 'class': 'etiquette', x: W - R + 10, y: Y(der) + 4 }, der + ' ' + L.courbe)); }
    var ret = sv('line', { 'class': 'reticule', x1: 0, x2: 0, y1: T, y2: H - B }); svg.appendChild(ret);
    var zone = sv('rect', { 'class': 'zone', x: Lm, y: T, width: w, height: h }); svg.appendChild(zone);
    var bulle = el('div', 'bulle'); bulle.hidden = true;
    zone.addEventListener('pointerleave', function () { ret.style.visibility = 'hidden'; bulle.hidden = true; });
    zone.addEventListener('pointermove', function (ev) {
      var pt = svg.createSVGPoint(); pt.x = ev.clientX; pt.y = ev.clientY; var p = pt.matrixTransform(svg.getScreenCTM().inverse());
      var i = Math.max(0, Math.min(n - 1, Math.round((p.x - Lm) / w * (n - 1))));
      ret.setAttribute('x1', X(i)); ret.setAttribute('x2', X(i)); ret.style.visibility = 'visible';
      vider(bulle); bulle.appendChild(el('strong', null, js[i].split('-').reverse().join('/')));
      var l = el('div'); l.appendChild(el('i', 'pastille c3')); l.appendChild(el('b', null, v[i] == null ? '–' : String(v[i]))); l.appendChild(document.createTextNode(' ' + L.courbe)); bulle.appendChild(l);
      bulle.hidden = false;
      var r = g.getBoundingClientRect(), px = ev.clientX - r.left;
      bulle.style.left = (px + 12 + bulle.offsetWidth > r.width ? px - 12 - bulle.offsetWidth : px + 12) + 'px';
      bulle.style.top = (ev.clientY - r.top - 10) + 'px';
    });
    g.appendChild(svg); g.appendChild(bulle); carte.appendChild(g);
    return carte;
  }
  var section = el('details', 'section'); section.open = true;
  var sm = el('summary'); sm.appendChild(el('h2', 'titre-section', L.secCourbes)); section.appendChild(sm);
  var corpsCourbe = el('div'); section.appendChild(corpsCourbe); $('graphiques').appendChild(section);
  function graphiques() { vider(corpsCourbe); var c = courbe(); if (c) corpsCourbe.appendChild(c); section.hidden = !c; }

  // ---------- Tableau : une ligne par dossier, clic = detail des droits (qui, quels droits, pourquoi)
  function pire(d) { for (var i = 0; i < d.a.length; i++) if (d.a[i].cr === d.cr && d.a[i].l) return d.a[i]; return null; }
  var COLS = [
    ['cr', L.col.criticite, function (d) { return (RANG[d.cr] || 0) * 1000 + Math.min(d.an, 999); }],
    ['pb', L.col.probleme, function (d) { var p = pire(d); return p ? p.l : '~'; }],
    ['c', L.col.dossier, function (d) { return d.c.toLowerCase(); }],
    ['s', L.col.serveur, function (d) { return D.serveurs[d.s].n; }],
    ['p', L.col.partage, function (d) { return (d.p || '').toLowerCase(); }],
    ['n', L.col.entrees, function (d) { return d.a.length; }]
  ];
  function cle(d) { return d.s + '|' + d.c; }
  function detail(d) {
    var tr = el('tr', 'detail'), td = el('td'); td.colSpan = COLS.length;
    if (d.a.length === 0) { td.appendChild(el('p', 'doux', L.recopie)); tr.appendChild(td); return tr; }
    var t = el('table'), th = el('tr');
    [L.col.compte, L.col.droits, L.col.type, L.col.analyse].forEach(function (x) { th.appendChild(el('th', null, x)); });
    var thead = el('thead'); thead.appendChild(th); t.appendChild(thead);
    var tb = el('tbody');
    d.a.forEach(function (a) {
      var r = el('tr');
      var tc = el('td'); tc.appendChild(el('code', null, a.c)); r.appendChild(tc);
      r.appendChild(el('td', null, a.d));
      r.appendChild(el('td', null, a.t ? L.refuser : L.autoriser));
      var ta = el('td');
      if (a.cr) { ta.appendChild(badge(a.cr, L.crit[a.cr] || a.cr)); ta.appendChild(document.createTextNode(' ')); ta.appendChild(el('strong', null, a.l)); a.m.forEach(function (m) { ta.appendChild(el('div', 'doux', m)); }); }
      else ta.appendChild(el('span', 'doux', L.conforme));
      r.appendChild(ta); tb.appendChild(r);
    });
    t.appendChild(tb); td.appendChild(t); tr.appendChild(td);
    return tr;
  }
  function tableau(ls) {
    var col = COLS.filter(function (c) { return c[0] === tri.col; })[0];
    ls.sort(function (a, b) { var x = col[2](a), y = col[2](b); return (x < y ? -1 : x > y ? 1 : (a.c < b.c ? -1 : 1)) * tri.sens; });
    var t = $('tableau'); vider(t);
    var tr = el('tr');
    COLS.forEach(function (c) {
      var th = el('th'), b = el('button', 'tri', c[1] + (tri.col === c[0] ? (tri.sens > 0 ? ' ▲' : ' ▼') : '')); b.type = 'button';
      b.addEventListener('click', function () { if (tri.col === c[0]) tri.sens = -tri.sens; else { tri.col = c[0]; tri.sens = (c[0] === 'cr' || c[0] === 'n') ? -1 : 1; } rendreTableau(); });
      th.appendChild(b); tr.appendChild(th);
    });
    var thead = el('thead'); thead.appendChild(tr); t.appendChild(thead);
    var tb = el('tbody');
    ls.slice(0, 3000).forEach(function (d) {
      var r = el('tr', 'cliquable' + (ouverts[cle(d)] ? ' ouvert' : ''));
      var tc = el('td'); tc.appendChild(d.cr ? badge(d.cr, L.crit[d.cr] || d.cr) : badge('oui', L.conforme)); r.appendChild(tc);
      var tp = el('td'), p = pire(d);
      if (p) { tp.appendChild(el('strong', null, p.l)); tp.appendChild(el('div', 'doux', p.c + ' · ' + p.d)); }
      if (d.an > 1) tp.appendChild(el('div', 'doux', L.autres.replace('{0}', d.an - 1)));
      if (d.h) tp.appendChild(badge('info', L.heritage));
      r.appendChild(tp);
      var td = el('td'); td.appendChild(el('code', null, d.c)); r.appendChild(td);
      r.appendChild(el('td', null, D.serveurs[d.s].n));
      r.appendChild(el('td', null, d.p || ''));
      r.appendChild(el('td', null, String(d.a.length)));
      r.addEventListener('click', function () { var k = cle(d); if (ouverts[k]) delete ouverts[k]; else ouverts[k] = true; rendreTableau(); });
      tb.appendChild(r);
      if (ouverts[cle(d)]) tb.appendChild(detail(d));
    });
    t.appendChild(tb);
  }

  // ---------- CSV de la selection (une ligne par droit explicite)
  function csv(ls) {
    function champ(v) { v = v == null ? '' : String(v); if (v.length && '=+-@\t\r'.indexOf(v[0]) >= 0) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; }
    var out = [D.csvEntetes.map(champ).join(';')];
    ls.forEach(function (d) {
      d.a.forEach(function (a) {
        out.push([D.serveurs[d.s].n, d.p, d.c, d.h ? 'X' : '', a.c, a.d, a.t ? L.refuser : L.autoriser, a.cr ? (L.crit[a.cr] || a.cr) : L.conforme, a.l, a.m.join(' ; ')].map(champ).join(';'));
      });
    });
    var s = '\ufeff' + out.join('\r\n') + '\r\n';
    return 'data:text/csv;charset=utf-8;base64,' + btoa(unescape(encodeURIComponent(s)));
  }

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
