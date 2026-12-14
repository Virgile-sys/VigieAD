(function () {
  'use strict';
  // Export autonome du parc ou des comptes utilisateurs : tout est construit avec textContent / createElement (jamais de HTML injecte).
  var D = JSON.parse(document.getElementById('donnees').textContent);
  var L = D.libelles, SVG = 'http://www.w3.org/2000/svg';
  var sel = {}; D.domaines.forEach(function (d) { sel[d] = true; });
  // Pastilles de type (parc) : postes / serveurs, cochees comme sur la page au moment de l'export.
  var selType = { postes: true, serveurs: true };
  if (D.types) { selType = { postes: false, serveurs: false }; D.types.forEach(function (k) { selType[k] = true; }); }
  function typeOk(p) { return UTIL || selType[p.srv ? 'serveurs' : 'postes']; }
  var filtre = null, recherche = '', tri = { col: 'n', sens: 1 };
  var RANG = { CRITIQUE: 6, ELEVE: 5, MOYEN: 4, A_NETTOYER: 3, FAIBLE: 2, INFO: 1 };

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; }
  function sv(tag, attrs, txt) { var e = document.createElementNS(SVG, tag); for (var k in attrs) e.setAttribute(k, attrs[k]); if (txt != null) e.textContent = txt; return e; }
  function vider(e) { while (e.firstChild) e.removeChild(e.firstChild); }
  function etat(p) { return p.a ? p.u : 'Desactive'; }

  // Deux listes partagent ce script : le parc (ordinateurs) et les comptes utilisateurs.
  var UTIL = D.mode === 'utilisateurs';
  var DORMANT = { Inactif: 1, Obsolete: 1, 'Jamais utilise': 1 };
  var FILTRES = UTIL ? {
    tous: function () { return true; },
    actives: function (p) { return p.a; },
    privilegies: function (p) { return p.a && p.p; },
    dormants: function (p) { return p.a && DORMANT[p.u] === 1; },
    sansExpiration: function (p) { return p.a && p.nx; }
  } : {
    tous: function () { return true; },
    actives: function (p) { return p.a; },
    serveurs: function (p) { return p.srv; },
    sansCle: function (p) { return p.a && !p.srv && !p.bl; },
    obsoletes: function (p) { return p.a && p.obs; }
  };
  var TUILES = UTIL
    ? [['tous', L.comptes], ['actives', L.actives], ['privilegies', L.privilegies], ['dormants', L.dormants], ['sansExpiration', L.sansExpiration]]
    : [['tous', L.ordinateurs], ['actives', L.actives], ['serveurs', L.serveurs], ['sansCle', L.sansCle], ['obsoletes', L.obsoletes]];
  var CHAMPS = UTIL ? ['n', 'nom', 'upn', 'e', 'desc'] : ['n', 'dns', 's', 'e', 'desc'];
  function dansSelection(p) { return sel[p.d] && typeOk(p); }
  function correspond(p) {
    if (!recherche) return true;
    var r = recherche;
    return CHAMPS.some(function (k) { var v = p[k]; return v && v.toLowerCase().indexOf(r) >= 0; });
  }
  function lignes() {
    var f = FILTRES[filtre || 'tous'];
    return D.postes.filter(function (p) { return dansSelection(p) && f(p) && correspond(p); });
  }

  // ---------- Pastilles de domaines
  function pastilles() {
    var z = $('pastilles'); vider(z);
    D.domaines.forEach(function (d) {
      var b = el('button', 'puce' + (sel[d] ? ' on' : ''), (sel[d] ? '✓ ' : '○ ') + d);
      b.type = 'button';
      b.addEventListener('click', function () { sel[d] = !sel[d]; tout(); });
      z.appendChild(b);
    });
    if (UTIL) return;
    z.appendChild(el('span', 'separateur', '|'));
    ['postes', 'serveurs'].forEach(function (k) {
      var b = el('button', 'puce' + (selType[k] ? ' on' : ''), (selType[k] ? '✓ ' : '○ ') + L.typesLib[k]);
      b.type = 'button';
      b.addEventListener('click', function () { selType[k] = !selType[k]; tout(); });
      z.appendChild(b);
    });
  }

  // ---------- Compteurs cliquables
  function compteurs() {
    var base = D.postes.filter(dansSelection);
    var z = $('tuiles'); vider(z);
    TUILES.forEach(function (t) {
      var n = base.filter(FILTRES[t[0]]).length;
      var b = el('button', 'tuile' + ((filtre || 'tous') === t[0] ? ' on' : ''));
      b.type = 'button'; b.appendChild(el('b', null, String(n))); b.appendChild(el('span', null, t[1]));
      b.addEventListener('click', function () { filtre = (filtre === t[0] || t[0] === 'tous') ? null : t[0]; tout(); });
      z.appendChild(b);
    });
  }

  // ---------- Courbes (somme des domaines selectionnes ; derniere valeur connue reprise)
  function serie(domaines, cat) {
    var parDom = {}, dates = {};
    D.mesures.forEach(function (m) {
      if (m.cat !== cat || domaines.indexOf(m.d) < 0) return;
      (parDom[m.d] = parDom[m.d] || {})[m.j] = m.n; dates[m.j] = true;
    });
    var js = Object.keys(dates).sort();
    var vals = js.map(function () { return null; });
    Object.keys(parDom).forEach(function (d) {
      var dernier = null;
      js.forEach(function (j, i) { if (parDom[d][j] != null) dernier = parDom[d][j]; if (dernier != null) vals[i] = (vals[i] || 0) + dernier; });
    });
    return { dates: js, vals: vals };
  }
  function plafond(max) {
    var brut = Math.max(1, max) / 4, p = Math.pow(10, Math.floor(Math.log10(brut)));
    var f = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10];
    for (var i = 0; i < f.length; i++) { var s = f[i] * p; if (s >= brut && s >= 1 && Math.abs(s - Math.round(s)) < 1e-9) return Math.round(s) * 4; }
    return Math.ceil(brut) * 4;
  }
  function courbe(titre, domaines, large) {
    // Chaque export ne montre que ses propres anomalies : comptes utilisateurs ou ordinateurs.
    var cats = UTIL ? [['Utilisateurs', 'c1']] : [['Ordinateurs', 'c2']];
    var series = cats.map(function (c) { var s = serie(domaines, c[0]); s.nom = L.cat[c[0]]; s.cls = c[1]; return s; })
      .filter(function (s) { return s.dates.length > 0; });
    if (series.length === 0) return null;
    var dates = {}; series.forEach(function (s) { s.dates.forEach(function (d) { dates[d] = true; }); });
    dates = Object.keys(dates).sort();
    series.forEach(function (s) { var m = {}; s.dates.forEach(function (d, i) { m[d] = s.vals[i]; }); s.v = dates.map(function (d) { return m[d] != null ? m[d] : null; }); });
    var W = large ? 1100 : 640, H = large ? 260 : 200, Lm = 44, R = 112, T = 12, B = 26, w = W - Lm - R, h = H - T - B, n = dates.length;
    var max = 0; series.forEach(function (s) { s.v.forEach(function (v) { if (v != null && v > max) max = v; }); });
    var top = plafond(max);
    function X(i) { return n <= 1 ? Lm + w / 2 : Lm + w * i / (n - 1); }
    function Y(v) { return T + h - h * v / top; }
    var carte = el('div', 'carte' + (large ? ' pleine' : ''));
    var h2 = el('h2', null, titre); h2.appendChild(el('span', 'doux', ' ' + L.anomalies)); carte.appendChild(h2);
    var leg = el('div', 'legende');
    series.forEach(function (s) { var x = el('span'); x.appendChild(el('i', 'pastille ' + s.cls)); x.appendChild(document.createTextNode(s.nom)); leg.appendChild(x); });
    carte.appendChild(leg);
    var g = el('div', 'graphe'), svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': titre });
    for (var k = 0; k <= 4; k++) { var v = top * k / 4; svg.appendChild(sv('line', { 'class': 'grille', x1: Lm, x2: W - R, y1: Y(v), y2: Y(v) })); svg.appendChild(sv('text', { 'class': 'axe', x: Lm - 6, y: Y(v) + 4, 'text-anchor': 'end' }, String(v))); }
    [0, Math.floor(n / 2), n - 1].filter(function (x, i, a) { return a.indexOf(x) === i && x >= 0; }).forEach(function (i) {
      svg.appendChild(sv('text', { 'class': 'axe', x: X(i), y: H - 8, 'text-anchor': n > 1 && i === 0 ? 'start' : n > 1 && i === n - 1 ? 'end' : 'middle' }, dates[i].slice(8, 10) + '/' + dates[i].slice(5, 7)));
    });
    var etiq = [];
    series.forEach(function (s) {
      var d = '', debut = true;
      s.v.forEach(function (v, i) { if (v == null) { debut = true; return; } d += (debut ? 'M' : 'L') + X(i).toFixed(1) + ',' + Y(v).toFixed(1) + ' '; debut = false; });
      svg.appendChild(sv('path', { 'class': 'trace ' + s.cls, d: d }));
      for (var i = s.v.length - 1; i >= 0; i--) if (s.v[i] != null) { etiq.push({ s: s, i: i, y: Y(s.v[i]) }); break; }
    });
    etiq.sort(function (a, b) { return a.y - b.y; });
    var prec = null;
    etiq.forEach(function (e) {
      svg.appendChild(sv('circle', { 'class': 'point ' + e.s.cls, cx: X(e.i), cy: e.y, r: 4 }));
      var y = e.y + 4; if (prec != null && y - prec < 14) y = prec + 14; prec = y;
      svg.appendChild(sv('text', { 'class': 'etiquette', x: W - R + 10, y: y }, e.s.v[e.i] + ' ' + e.s.nom));
    });
    var ret = sv('line', { 'class': 'reticule', x1: 0, x2: 0, y1: T, y2: H - B }); svg.appendChild(ret);
    var zone = sv('rect', { 'class': 'zone', x: Lm, y: T, width: w, height: h }); svg.appendChild(zone);
    var bulle = el('div', 'bulle'); bulle.hidden = true;
    zone.addEventListener('pointerleave', function () { ret.style.visibility = 'hidden'; bulle.hidden = true; });
    zone.addEventListener('pointermove', function (ev) {
      var pt = svg.createSVGPoint(); pt.x = ev.clientX; pt.y = ev.clientY; var p = pt.matrixTransform(svg.getScreenCTM().inverse());
      var i = n <= 1 ? 0 : Math.max(0, Math.min(n - 1, Math.round((p.x - Lm) / w * (n - 1))));
      ret.setAttribute('x1', X(i)); ret.setAttribute('x2', X(i)); ret.style.visibility = 'visible';
      vider(bulle); bulle.appendChild(el('strong', null, dates[i].split('-').reverse().join('/')));
      series.forEach(function (s) { var l = el('div'); l.appendChild(el('i', 'pastille ' + s.cls)); l.appendChild(el('b', null, s.v[i] == null ? '–' : String(s.v[i]))); l.appendChild(document.createTextNode(' ' + s.nom)); bulle.appendChild(l); });
      bulle.hidden = false;
      var r = g.getBoundingClientRect(), px = ev.clientX - r.left;
      bulle.style.left = (px + 12 + bulle.offsetWidth > r.width ? px - 12 - bulle.offsetWidth : px + 12) + 'px';
      bulle.style.top = (ev.clientY - r.top - 10) + 'px';
    });
    g.appendChild(svg); g.appendChild(bulle); carte.appendChild(g);
    return carte;
  }

  // ---------- Camemberts (systemes d'exploitation des ordinateurs actifs)
  // Comptes actives par usage : couleur fixe par etat (la couleur suit l'entite, jamais le rang).
  function camembertUsage(titre, comptes) {
    var actifs = comptes.filter(function (p) { return p.a; });
    if (actifs.length === 0) return null;
    var parts = [['Actif', 'p1'], ['Inactif', 'p4'], ['Obsolete', 'p2'], ['Jamais utilise', 'pa']].map(function (x) {
      return { nom: L.usage[x[0]] || x[0], n: actifs.filter(function (p) { return p.u === x[0]; }).length, cls: x[1] };
    }).filter(function (x) { return x.n > 0; });
    return anneau(titre, L.repartition, parts, actifs.length, L.activesCourt);
  }
  function camembertSystemes(titre, postes) {
    var actifs = postes.filter(function (p) { return p.a && p.u === 'Actif'; });
    if (actifs.length === 0) return null;
    var cpt = {}, inconnus = 0;
    actifs.forEach(function (p) { if (!p.s) inconnus++; else cpt[p.s] = (cpt[p.s] || 0) + 1; });
    var parts = Object.keys(cpt).map(function (k) { return { nom: k, n: cpt[k] }; }).sort(function (a, b) { return b.n - a.n || (a.nom < b.nom ? -1 : 1); });
    var places = inconnus > 0 ? 5 : 6;
    if (parts.length > places) { var autres = parts.slice(places - 1).reduce(function (s, p) { return s + p.n; }, 0); parts = parts.slice(0, places - 1); parts.push({ nom: L.autres, n: autres, cls: 'pa' }); }
    if (inconnus > 0) parts.push({ nom: L.inconnu, n: inconnus, cls: 'pi' });
    parts.forEach(function (p, i) { if (!p.cls) p.cls = 'p' + (i + 1); });
    return anneau(titre, L.systemes, parts, actifs.length, L.actifs);
  }
  // BitLocker des postes de travail actifs (serveurs exclus, comme la regle d'audit et le tableau de bord).
  function camembertBitlocker(titre, postes) {
    var liste = postes.filter(function (p) { return p.a && p.u === 'Actif' && !p.srv; });
    if (liste.length === 0) return null;
    var parts = [{ nom: L.blAvec, n: liste.filter(function (p) { return p.bl; }).length, cls: 'p3' },
      { nom: L.blSans, n: liste.filter(function (p) { return !p.bl; }).length, cls: 'p2' }].filter(function (x) { return x.n > 0; });
    var carte = anneau(titre, 'BitLocker', parts, liste.length, L.postesCourt);
    if (parts.some(function (x) { return x.cls === 'p2'; })) {
      var b = el('button', 'lien', L.voirSansCle); b.type = 'button';
      b.addEventListener('click', function () {
        D.domaines.forEach(function (d) { sel[d] = postes.some(function (p) { return p.d === d; }); });
        selType.postes = true; filtre = 'sansCle'; tout(); $('section-liste').open = true; $('section-liste').scrollIntoView();
      });
      carte.appendChild(b);
    }
    return carte;
  }
  function anneau(titre, sousTitre, parts, total, centre) {
    var C = 100, R = 84, r = 54, a = 0;
    function pt(rr, an) { return (C + rr * Math.sin(an)).toFixed(1) + ',' + (C - rr * Math.cos(an)).toFixed(1); }
    var carte = el('div', 'carte'), h2 = el('h2', null, titre); h2.appendChild(el('span', 'doux', ' ' + sousTitre)); carte.appendChild(h2);
    var cont = el('div', 'camembert'), svg = sv('svg', { viewBox: '0 0 200 200', role: 'img', 'aria-label': titre });
    parts.forEach(function (p) {
      var t = p.nom + ' : ' + p.n + ' (' + (100 * p.n / total).toFixed(1) + ' %)', f;
      if (parts.length === 1) f = sv('circle', { 'class': p.cls + ' anneau', cx: 100, cy: 100, r: (R + r) / 2 });
      else { var b = a + 2 * Math.PI * p.n / total, gr = b - a > Math.PI ? 1 : 0; f = sv('path', { 'class': p.cls, d: 'M' + pt(R, a) + ' A' + R + ',' + R + ' 0 ' + gr + ' 1 ' + pt(R, b) + ' L' + pt(r, b) + ' A' + r + ',' + r + ' 0 ' + gr + ' 0 ' + pt(r, a) + ' Z' }); a = b; }
      f.appendChild(sv('title', {}, t)); svg.appendChild(f);
    });
    svg.appendChild(sv('text', { 'class': 'total', x: 100, y: 100, 'text-anchor': 'middle' }, String(total)));
    svg.appendChild(sv('text', { 'class': 'sous', x: 100, y: 120, 'text-anchor': 'middle' }, centre));
    cont.appendChild(svg);
    var ul = el('ul', 'parts');
    parts.forEach(function (p) { var li = el('li'); li.appendChild(el('i', 'carre ' + p.cls)); li.appendChild(el('span', null, p.nom)); li.appendChild(el('b', null, String(p.n))); li.appendChild(el('span', 'doux', (100 * p.n / total).toFixed(1) + ' %')); ul.appendChild(li); });
    cont.appendChild(ul); carte.appendChild(cont);
    return carte;
  }

  // ---------- Sections repliables (comme le tableau de bord) : creees une fois, leur contenu suit la selection.
  var SECTIONS = {};
  (UTIL ? [['courbes', L.secCourbes], ['usage', L.secUsage]]
        : [['courbes', L.secCourbes], ['systemes', L.secSystemes], ['bitlocker', 'BitLocker']]).forEach(function (x) {
    var d = el('details', 'section'); d.open = true; d.id = 'section-' + x[0];
    var s = el('summary'); s.appendChild(el('h2', 'titre-section', x[1])); d.appendChild(s);
    var corps = el('div'); d.appendChild(corps); $('graphiques').appendChild(d);
    SECTIONS[x[0]] = { d: d, corps: corps };
  });
  function remplir(id, fabrique, choisis, global) {
    var s = SECTIONS[id]; vider(s.corps);
    var grille = el('div', 'grille');
    if (global) { var c = fabrique(L.tousDomaines, D.postes.filter(dansSelection)); if (c) grille.appendChild(c); }
    if (choisis.length > 1 || !global) choisis.forEach(function (d) {
      var x = fabrique(d, D.postes.filter(function (p) { return p.d === d && typeOk(p); })); if (x) grille.appendChild(x);
    });
    if (grille.firstChild) s.corps.appendChild(grille);
  }
  function graphiques() {
    var choisis = D.domaines.filter(function (d) { return sel[d]; });
    var sc = SECTIONS.courbes; vider(sc.corps);
    if (choisis.length > 0) {
      var g = courbe(L.tousDomaines, choisis, true); if (g) sc.corps.appendChild(g);
      if (choisis.length > 1) {
        var g2 = el('div', 'grille');
        choisis.forEach(function (d) { var x = courbe(d, [d], false); if (x) g2.appendChild(x); });
        if (g2.firstChild) sc.corps.appendChild(g2);
      }
    }
    if (UTIL) remplir('usage', camembertUsage, choisis, true);
    else { remplir('systemes', camembertSystemes, choisis, true); remplir('bitlocker', camembertBitlocker, choisis, true); }
    Object.keys(SECTIONS).forEach(function (k) { SECTIONS[k].d.hidden = !SECTIONS[k].corps.firstChild; });
  }

  // ---------- Tableau triable
  var COLS_U = [
    ['d', L.col.domaine, function (p) { return p.d; }],
    ['n', L.col.identifiant, function (p) { return p.n.toLowerCase(); }],
    ['nom', L.col.nomAffiche, function (p) { return (p.nom || '').toLowerCase(); }],
    ['ty', L.col.type, function (p) { return p.ty || '~'; }],
    ['u', L.col.etat, function (p) { return etat(p); }],
    ['c', L.col.connexion, function (p) { return p.c || ''; }],
    ['mdp', L.col.mdp, function (p) { return p.mdp || ''; }],
    ['p', L.col.privilegie, function (p) { return p.p ? 1 : 0; }],
    ['cr', L.col.criticite, function (p) { return RANG[p.cr] || 0; }],
    ['sc', L.col.score, function (p) { return p.sc; }],
    ['e', L.col.emplacement, function (p) { return p.e.toLowerCase(); }],
    ['r', L.col.raisons, function (p) { return p.r; }]
  ];
  if (UTIL && !D.avecType) COLS_U = COLS_U.filter(function (c) { return c[0] !== 'ty'; });
  var COLS = UTIL ? COLS_U : [
    ['d', L.col.domaine, function (p) { return p.d; }],
    ['n', L.col.nom, function (p) { return p.n.toLowerCase(); }],
    ['s', L.col.systeme, function (p) { return (p.s || '').toLowerCase(); }],
    ['u', L.col.etat, function (p) { return etat(p); }],
    ['c', L.col.connexion, function (p) { return p.c || ''; }],
    ['bl', 'BitLocker', function (p) { return p.srv ? 2 : p.bl ? 1 : 0; }],
    ['cr', L.col.criticite, function (p) { return RANG[p.cr] || 0; }],
    ['sc', L.col.score, function (p) { return p.sc; }],
    ['e', L.col.emplacement, function (p) { return p.e.toLowerCase(); }],
    ['r', L.col.raisons, function (p) { return p.r; }]
  ];
  function badge(cls, txt) { return el('span', 'badge ' + cls, txt); }
  function tableau(ls) {
    var col = COLS.filter(function (c) { return c[0] === tri.col; })[0];
    ls.sort(function (a, b) { var x = col[2](a), y = col[2](b); return (x < y ? -1 : x > y ? 1 : (a.n < b.n ? -1 : 1)) * tri.sens; });
    var t = $('tableau'); vider(t);
    var tr = el('tr');
    COLS.forEach(function (c) {
      var th = el('th'), b = el('button', 'tri', c[1] + (tri.col === c[0] ? (tri.sens > 0 ? ' ▲' : ' ▼') : ''));
      b.type = 'button';
      b.addEventListener('click', function () { if (tri.col === c[0]) tri.sens = -tri.sens; else { tri.col = c[0]; tri.sens = (c[0] === 'c' || c[0] === 'sc' || c[0] === 'cr' || c[0] === 'p') ? -1 : 1; } rendreTableau(); });
      th.appendChild(b); tr.appendChild(th);
    });
    var thead = el('thead'); thead.appendChild(tr); t.appendChild(thead);
    var tb = el('tbody');
    ls.forEach(function (p) {
      var r = el('tr');
      if (UTIL) { tb.appendChild(ligneCompte(p)); return; }
      r.appendChild(el('td', null, p.d));
      var tn = el('td'); tn.appendChild(el('code', null, p.n)); if (p.srv) { tn.appendChild(document.createTextNode(' ')); tn.appendChild(badge('', L.serveur)); } r.appendChild(tn);
      var ts = el('td', null, p.s || '?'); if (p.obs) { ts.appendChild(document.createTextNode(' ')); ts.appendChild(badge('ELEVE', L.obsolete)); } r.appendChild(ts);
      r.appendChild(el('td', null, L.usage[etat(p)] || etat(p)));
      r.appendChild(el('td', null, p.c ? p.c.split('-').reverse().join('/') : L.jamais));
      var tbl = el('td'); if (p.srv) tbl.textContent = '–'; else tbl.appendChild(badge(p.bl ? 'oui' : 'non', p.bl ? L.oui : L.non)); r.appendChild(tbl);
      var tc = el('td'); tc.appendChild(badge(p.cr, L.crit[p.cr] || p.cr)); r.appendChild(tc);
      r.appendChild(el('td', null, String(p.sc)));
      var te = el('td'); te.appendChild(el('code', null, p.e)); r.appendChild(te);
      r.appendChild(el('td', null, p.r));
      tb.appendChild(r);
    });
    t.appendChild(tb);
  }

  function date(j) { return j ? j.split('-').reverse().join('/') : null; }
  function ligneCompte(p) {
    var r = el('tr');
    r.appendChild(el('td', null, p.d));
    var tn = el('td'); tn.appendChild(el('code', null, p.n)); if (p.spn) { tn.appendChild(document.createTextNode(' ')); tn.appendChild(badge('MOYEN', 'SPN')); } r.appendChild(tn);
    r.appendChild(el('td', null, p.nom || '\u2013'));
    if (D.avecType) { var tt = el('td'); tt.appendChild(badge('type-' + (p.ty || 'aucun'), L.types[p.ty || 'aucun'])); r.appendChild(tt); }
    r.appendChild(el('td', null, L.usage[etat(p)] || etat(p)));
    r.appendChild(el('td', null, date(p.c) || L.jamais));
    var tm = el('td', null, date(p.mdp) || '\u2013'); if (p.nx) { tm.appendChild(document.createTextNode(' ')); tm.appendChild(badge('ELEVE', L.nExpireJamais)); } r.appendChild(tm);
    var tp = el('td'); if (p.p) tp.appendChild(badge('ELEVE', L.oui)); else tp.textContent = '\u2013'; r.appendChild(tp);
    var tc = el('td'); tc.appendChild(badge(p.cr, L.crit[p.cr] || p.cr)); r.appendChild(tc);
    r.appendChild(el('td', null, String(p.sc)));
    var te = el('td'); te.appendChild(el('code', null, p.e)); r.appendChild(te);
    r.appendChild(el('td', null, p.r));
    return r;
  }

  // ---------- CSV de la selection (Excel : BOM, « ; », protection contre les formules)
  function csv(ls) {
    function champ(v) { v = v == null ? '' : String(v); if (v.length && '=+-@\t\r'.indexOf(v[0]) >= 0) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; }
    var out = [D.csvEntetes.map(champ).join(';')];
    ls.forEach(function (p) {
      if (UTIL) { out.push([p.d, p.n, p.nom, p.upn, p.a ? L.oui : L.non, L.usage[p.u] || p.u, p.cx || '', p.mdp || '', p.nx ? L.oui : L.non,
        p.p ? L.oui : L.non, p.spn ? L.oui : L.non, p.cree || '', L.crit[p.cr] || p.cr, p.sc, p.r, p.e, p.desc].concat(D.avecType ? [L.types[p.ty || 'aucun']] : []).map(champ).join(';')); return; }
      out.push([p.d, p.n, p.dns, p.s, p.v, p.srv ? L.serveur : L.poste, p.a ? L.oui : L.non, L.usage[p.u] || p.u, p.cx || '', p.cree || '', p.bl ? L.oui : L.non, L.crit[p.cr] || p.cr, p.sc, p.r, p.e, p.desc].map(champ).join(';'));
    });
    var s = '﻿' + out.join('\r\n') + '\r\n';
    return 'data:text/csv;charset=utf-8;base64,' + btoa(unescape(encodeURIComponent(s)));
  }

  function rendreTableau() {
    var ls = lignes();
    $('compte').textContent = L.resultats.replace('{0}', ls.length);
    tableau(ls);
    $('csv').href = csv(ls);
  }
  function tout() { pastilles(); compteurs(); graphiques(); rendreTableau(); }

  $('recherche').addEventListener('input', function (e) { recherche = e.target.value.trim().toLowerCase(); rendreTableau(); });
  $('interactif').hidden = false;
  tout();
})();
