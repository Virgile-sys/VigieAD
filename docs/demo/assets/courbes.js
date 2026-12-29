// VigieAD, démo interactive : tableau de bord et courbes (mêmes calculs que Courbes.cs, Index.cshtml.cs et leurs vues).
(function () {
  'use strict';
  var D = window.DEMO, E = D.E;
  function T(k) { return D.T(k); }
  var F1 = D.dec1;
  var UTIL = 'Utilisateurs', ORDI = 'Ordinateurs', PERM = 'Permissions', ENTRA = 'Entra ID';

  // Jours : nombre de jours depuis 1970 (aucun fuseau horaire en jeu).
  function jour(iso) { return Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)) / 864e5; }
  function dt(j) { return new Date(j * 864e5); }
  function groupe(j, pas) {
    var d = dt(j);
    if (pas === 'semaine') return j - (d.getUTCDay() + 6) % 7;
    if (pas === 'mois') return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 864e5;
    return j;
  }
  function libelle(j, pas) {
    var d = dt(j);
    if (pas === 'mois') return D.donnees.mois[D.langue][d.getUTCMonth()] + ' ' + d.getUTCFullYear();
    var deux = function (n) { return (n < 10 ? '0' : '') + n; };
    return deux(d.getUTCDate()) + '/' + deux(d.getUTCMonth() + 1);
  }
  function classe(c) { return c === UTIL ? 'serie-1' : c === ORDI ? 'serie-2' : 'serie-3'; }
  function classeServeur(r) { r = Math.max(0, r); return 'srv srv-' + (r % 8 + 1) + (r >= 8 ? ' pointille' : ''); }

  // Une cible : dernière valeur de chaque période.
  function une(cible, type, cats, pas, depuis) {
    var series = [], tous = {};
    cats.forEach(function (c) {
      var m = {}, vu = false;
      D.donnees.series.forEach(function (s) {
        if (s.c.toUpperCase() !== cible.toUpperCase() || s.g !== c) return;
        var j0 = jour(s.d);
        s.v.forEach(function (v, i) { if (v !== null && j0 + i >= depuis) { var g = groupe(j0 + i, pas); m[g] = v; tous[g] = 1; vu = true; } });
      });
      if (vu) series.push({ g: c, k: classe(c), m: m });
    });
    var dates = Object.keys(tous).map(Number).sort(D.num);
    return { cible: cible, type: type, dates: dates, series: series.map(function (s) { return { g: s.g, k: s.k, v: dates.map(function (d) { return d in s.m ? s.m[d] : null; }) }; }) };
  }
  function unir(gs) { var t = {}; gs.forEach(function (g) { g.dates.forEach(function (d) { t[d] = 1; }); }); return Object.keys(t).map(Number).sort(D.num); }
  function somme(titre, gs) {
    gs = gs.filter(function (g) { return g.dates.length; });
    if (!gs.length) return null;
    var dates = unir(gs), cats = [];
    gs.forEach(function (g) { g.series.forEach(function (s) { if (cats.indexOf(s.g) < 0) cats.push(s.g); }); });
    cats = D.trier(cats, [[classe, D.cult]]);
    return { cible: titre, type: 'Global', dates: dates, series: cats.map(function (c) {
      var v = dates.map(function () { return null; });
      gs.forEach(function (g) {
        var s = g.series.filter(function (x) { return x.g === c; })[0]; if (!s) return;
        var m = {}, dernier = null;
        g.dates.forEach(function (d, i) { if (s.v[i] !== null) m[d] = s.v[i]; });
        dates.forEach(function (d, i) { if (d in m) dernier = m[d]; if (dernier !== null) v[i] = (v[i] || 0) + dernier; });
      });
      return { g: c, k: classe(c), v: v };
    }) };
  }
  function fusion(titre, gs, cl) {
    gs = gs.filter(function (g) { return g.dates.length && g.series.length; });
    var dates = unir(gs);
    return { cible: titre, type: 'Serveurs', dates: dates, series: gs.map(function (g) {
      var m = {}; g.dates.forEach(function (d, i) { m[d] = g.series[0].v[i]; });
      return { g: g.cible, k: cl(g.cible), v: dates.map(function (d) { return d in m ? m[d] : null; }) };
    }) };
  }
  function plafond(max) {
    var brut = Math.max(1, max) / 4, p = Math.pow(10, Math.floor(Math.log10(brut))), fs = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10];
    for (var i = 0; i < fs.length; i++) { var s = fs[i] * p; if (s >= brut && s >= 1 && Math.abs(s - Math.round(s)) < 1e-9) return Math.round(s) * 4; }
    return Math.ceil(brut) * 4;
  }

  function graphique(g, pas, large, puces) {
    var L = 44, R = 112, Haut = 12, B = 26, W = large ? 1100 : 640, H = large ? 260 : 200, lw = W - L - R, lh = H - Haut - B, n = g.dates.length;
    var nom = function (s) { return g.type === 'Serveurs' ? s.g : T(s.g); };
    var max = 1; g.series.forEach(function (s) { s.v.forEach(function (v) { if (v !== null && v > max) max = v; }); });
    var pl = plafond(max);
    var X = function (i) { return n <= 1 ? L + lw / 2 : L + lw * i / (n - 1); }, Y = function (v) { return Haut + lh - lh * v / pl; };
    var txt = function (c, x, y, a, t) { return '<text class="' + c + '" x="' + F1(x) + '" y="' + F1(y) + '" text-anchor="' + a + '">' + E(t) + '</text>'; };
    var h = '<div class="graphe" data-dates="' + E(g.dates.map(function (d) { return libelle(d, pas); }).join('|')) + '">';
    if (puces && g.type === 'Serveurs') h += pucesServeurs(puces);
    else if (g.series.length > 1) h += '<div class="legende">' + g.series.map(function (s) { return '<span><i class="pastille ' + s.k + '"></i>' + E(T(s.g)) + '</span>'; }).join('') + '</div>';
    h += '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + E(T('Évolution des anomalies') + ' : ' + g.cible) + '">';
    for (var k = 0; k <= 4; k++) {
      var v = Math.floor(pl * k / 4), y = F1(Y(v));
      h += '<line class="grille-ligne" x1="' + L + '" x2="' + (W - R) + '" y1="' + y + '" y2="' + y + '"></line>' + txt('axe', L - 6, Y(v) + 4, 'end', v);
    }
    if (n) D.distincts([0, Math.floor(n / 2), n - 1]).forEach(function (i) { h += txt('axe', X(i), H - 8, i === 0 && n > 1 ? 'start' : i === n - 1 && n > 1 ? 'end' : 'middle', libelle(g.dates[i], pas)); });
    var fins = [];
    g.series.forEach(function (s) {
      var c = '', debut = true, der = -1;
      s.v.forEach(function (v, i) { if (v === null) { debut = true; return; } c += (debut ? 'M' : 'L') + F1(X(i)) + ',' + F1(Y(v)) + ' '; debut = false; der = i; });
      h += '<path class="trace ' + s.k + '" d="' + c + '" data-nom="' + E(nom(s)) + '" data-valeurs="' + s.v.map(function (v) { return v === null ? '' : v; }).join('|') + '"></path>';
      if (der >= 0) fins.push({ s: s, i: der, v: s.v[der] });
    });
    var av = null;
    D.trier(fins, [[function (e) { return Y(e.v); }, D.num]]).forEach(function (e) {
      var y = Y(e.v) + 4; if (av !== null && y - av < 14) y = av + 14; av = y;
      h += '<circle class="point ' + e.s.k + '" cx="' + F1(X(e.i)) + '" cy="' + F1(Y(e.v)) + '" r="4"></circle>' + txt('etiquette', W - R + 10, y, 'start', e.v + ' ' + nom(e.s));
    });
    return h + '<line class="reticule" x1="0" x2="0" y1="' + Haut + '" y2="' + (H - B) + '"></line><rect class="zone" x="' + L + '" y="' + Haut + '" width="' + lw + '" height="' + lh +
      '" data-l="' + L + '" data-w="' + lw + '" data-n="' + n + '"></rect></svg><div class="infobulle" hidden></div></div>';
  }
  function pucesServeurs(ps) {
    return '<div class="legende puces-series">' + ps.map(function (p) {
      return '<a class="puce-serie ' + (p.affiche ? '' : 'masquee') + '" href="' + E(p.lien) + '" aria-pressed="' + p.affiche + '" title="' + E(p.affiche ? T('Retirer du graphique') : T('Ajouter au graphique')) + '"><i class="pastille ' + p.k + '"></i>' + E(p.nom) + '</a>';
    }).join('') + '</div>';
  }
  function origine(o) { return '<span class="badge origine ' + (o === ENTRA ? 'origine-entra' : o === 'Serveur de fichiers' ? 'origine-fichiers' : 'origine-ad') + '">' + E(T(o)) + '</span>'; }

  function carteCourbe(g, pas, puces) {
    var gl = g.type === 'Global', srv = g.type === 'Serveurs', entra = g.series.some(function (s) { return s.g === ENTRA; });
    var lien = g.type === 'Locataire' ? '/EntraID' : srv ? '/ServeursFichiers' : g.type === 'Domaine' ? '/Anomalies?cible=' + encodeURIComponent(g.cible) : '/Anomalies';
    var h = '<div class="carte ' + (gl || srv ? 'pleine' : '') + '"><h2><a class="lien-titre" href="' + E(lien) + '">' + E(T(g.cible)) + '</a> ' + origine(g.type === 'Locataire' ? ENTRA : srv ? 'Serveur de fichiers' : 'Domaine AD');
    if (gl && entra) h += ' ' + origine(ENTRA);
    if (gl) h += '<span class="aide">' + E(entra ? T('Somme des domaines AD et du locataire Entra ID sélectionnés') : T('Somme des domaines sélectionnés')) + '</span>';
    h += '</h2>' + graphique(g, pas, gl || srv, puces) + '<div class="aide">' + E(T("Nombre d'anomalies (critique, élevé, moyen, à nettoyer).")) + ' ';
    if (pas !== 'jour') h += E(T('Valeur relevée en fin de période.')) + ' ';
    if (srv) h += '<a href="/ServeursFichiers">' + E(D.F('Détail : {0}', T('Serveurs de fichiers'))) + '</a>';
    else if (g.type === 'Locataire') h += '<a href="/EntraID">' + E(D.F('Détail : {0}', T(ENTRA))) + '</a>';
    else if (!gl) g.series.forEach(function (s) { h += '<a href="' + E(D.adresse('/Anomalies', [['cible', g.cible], ['categorie', s.g]])) + '">' + E(D.F('Détail : {0}', T(s.g))) + '</a>'; });
    h += '</div><details><summary>' + E(T('Voir les valeurs')) + '</summary><table class="compact"><thead><tr><th>' + E(T('Date')) + '</th>' + g.series.map(function (s) { return '<th>' + E(srv ? s.g : T(s.g)) + '</th>'; }).join('') + '</tr></thead><tbody>';
    for (var i = g.dates.length - 1; i >= 0; i--) h += '<tr><td>' + libelle(g.dates[i], pas) + '</td>' + g.series.map(function (s) { return '<td>' + (s.v[i] === null ? '–' : s.v[i]) + '</td>'; }).join('') + '</tr>';
    return h + '</tbody></table></details></div>';
  }

  function camembert(m) {
    var C = 100, R = 84, r = 54, total = Math.max(1, m.total), a = 0;
    var pt = function (ray, an) { return F1(C + ray * Math.sin(an)) + ',' + F1(C - ray * Math.cos(an)); };
    var cl = function (i) { var p = m.parts[i]; return p.k || (p.l === 'Autres' ? 'part-autres' : p.l === 'Inconnu' ? 'part-inconnu' : 'part-' + (i + 1)); };
    var h = '<div class="camembert"><svg viewBox="0 0 200 200" role="img" aria-label="' + E(T(m.sujet) + ' : ' + T(m.titre)) + '">';
    m.parts.forEach(function (p, i) {
      var titre = E(T(p.l) + ' : ' + p.n + ' (' + D.pct(100 * p.n / total) + ' %)'), f;
      if (m.parts.length === 1) f = '<circle class="' + cl(i) + '" cx="100" cy="100" r="69" fill="none" stroke-width="30"><title>' + titre + '</title></circle>';
      else {
        var a1 = a + 2 * Math.PI * p.n / total, gd = a1 - a > Math.PI ? 1 : 0;
        f = '<path class="' + cl(i) + '" d="M' + pt(R, a) + ' A84,84 0 ' + gd + ' 1 ' + pt(R, a1) + ' L' + pt(r, a1) + ' A54,54 0 ' + gd + ' 0 ' + pt(r, a) + ' Z"><title>' + titre + '</title></path>';
        a = a1;
      }
      h += '<a href="' + E(p.lien) + '" aria-label="' + titre + '">' + f + '</a>';
    });
    h += '<text class="total" x="100" y="100" text-anchor="middle">' + m.total + '</text><text class="sous-total" x="100" y="120" text-anchor="middle">' + E(T(m.centre)) + '</text></svg><ul class="legende-parts">' +
      m.parts.map(function (p, i) { return '<li><i class="carre ' + cl(i) + '"></i><span class="nom"><a href="' + E(p.lien) + '">' + E(T(p.l)) + '</a></span><b>' + p.n + '</b><span class="pct">' + D.pct(100 * p.n / total) + ' %</span></li>'; }).join('') + '</ul></div>';
    if (m.lien && m.parts.some(function (p) { return p.l === 'Sans clé BitLocker'; })) h += '<p class="aide"><a href="' + E(m.lien) + '">' + E(T('Voir les postes sans clé BitLocker')) + '</a></p>';
    return h;
  }
  function carteCam(m, aide) { return '<div class="carte"><h2><a class="lien-titre" href="' + E(m.lienTitre) + '">' + E(T(m.titre)) + '</a> ' + origine(m.origine || 'Domaine AD') + ' <span class="aide">' + E(T(aide)) + '</span></h2>' + camembert(m) + '</div>'; }
  function lienListe(page, doms, filtres) { return D.adresse(page, [['f', 'true']].concat(filtres, doms.map(function (d) { return ['c', d]; }))); }
  function compte(l, f) { return l.filter(f).length; }

  function usageComptes(titre, comptes, doms) {
    var actifs = comptes.filter(function (x) { return x.a; });
    return { titre: titre, total: actifs.length, sujet: 'Usage des comptes', centre: 'activés', lienTitre: lienListe('/Utilisateurs', doms, [['Masquer', 'true']]),
      parts: [['Actif', 'Actif', 'part-1', 'actifs'], ['Inactif', 'Inactif', 'part-4', 'inactifs'], ['Obsolete', 'Obsolète', 'part-2', 'obsoletes'], ['Jamais utilise', 'Jamais utilisé', 'part-autres', 'jamais'], ['Secours', 'Compte de secours', 'part-3', 'secours']]
        .map(function (u) { return { l: u[1], n: compte(actifs, function (c) { return c.s === u[0]; }), k: u[2], lien: lienListe('/Utilisateurs', doms, [['Etat', u[3]]]) }; }).filter(function (p) { return p.n; }) };
  }
  var CLASSES = { CRITIQUE: 'part-crit-critique', ELEVE: 'part-crit-eleve', MOYEN: 'part-crit-moyen', A_NETTOYER: 'part-crit-nettoyer' };
  function partAnomalies(titre, sujet, centre, liste, cat, page, doms) {
    var base = lienListe('/Anomalies', doms, [['Categorie', cat]]);
    var parts = D.ANOMALIES.map(function (c) { return { l: c, n: compte(liste, function (x) { return x.cr === c; }), k: CLASSES[c], lien: base + '&Criticite=' + c }; }).filter(function (p) { return p.n; });
    var sans = compte(liste, function (x) { return !D.estAnomalie(x.cr); });
    if (sans) parts.push({ l: 'Sans anomalie', n: sans, k: 'part-3', lien: lienListe(page, doms, [['Criticite', 'sans']]) });
    return { titre: titre, total: liste.length, parts: parts, sujet: sujet, centre: centre, lienTitre: base };
  }
  function repartition(titre, postes, doms) {
    var m = {}, inconnus = 0;
    postes.forEach(function (p) { var s = (p.os || '').trim(); if (!s) inconnus++; else m[s] = (m[s] || 0) + 1; });
    var gs = D.trier(Object.keys(m).map(function (k) { return { l: k, n: m[k] }; }), [[function (x) { return x.n; }, D.num, true], [function (x) { return x.l; }, D.cult]]);
    var places = inconnus ? 5 : 6;
    if (gs.length > places) gs = gs.slice(0, places - 1).concat([{ l: 'Autres', n: gs.slice(places - 1).reduce(function (t, x) { return t + x.n; }, 0) }]);
    if (inconnus) gs.push({ l: 'Inconnu', n: inconnus });
    var lien = lienListe('/Parc', doms, [['Etat', 'actifs']]);
    gs.forEach(function (x) { x.lien = x.l === 'Autres' ? lien : x.l === 'Inconnu' ? lien + '&Systeme=inconnu' : lien + '&Recherche=' + encodeURIComponent(x.l.slice(0, 100)); });
    return { titre: titre, total: postes.length, parts: gs, sujet: "Systèmes d'exploitation", centre: 'actifs', lienTitre: lien };
  }
  function bitlocker(titre, postes, doms) {
    var l = postes.filter(function (x) { return !x.srv; }), lien = lienListe('/Parc', doms, [['k', 'postes'], ['Etat', 'actifs']]);
    return { titre: titre, total: l.length, sujet: 'BitLocker', centre: 'postes', lien: lien + '&Bitlocker=non', lienTitre: lien, parts: [
      { l: 'Clé BitLocker présente', n: compte(l, function (x) { return x.b; }), k: 'part-3', lien: lien + '&Bitlocker=oui' },
      { l: 'Sans clé BitLocker', n: compte(l, function (x) { return !x.b; }), k: 'part-2', lien: lien + '&Bitlocker=non' }].filter(function (p) { return p.n; }) };
  }
  function parDomaine(l) { return D.trier(D.distincts(l.map(function (x) { return x.c; })), [[function (x) { return x; }, D.cult]]).map(function (c) { return [c, l.filter(function (x) { return x.c === c; })]; }); }

  D.graphique = graphique;
  D.courbeEntra = function (pas) { return une(D.donnees.locataire, 'Locataire', [ENTRA], pas, jour(D.donnees.jour) - 365); };

  // Rendu du tableau de bord : la page relevée sert de cadre, tout ce qui dépend des filtres est recalculé.
  D.pageTableau = function (main, q) {
    var d = D.donnees, periode = q.nombre('Periode', 90), pas = q.un('Pas') || 'jour';
    if ([30, 90, 365, 0].indexOf(periode) < 0) periode = 90;
    if (['jour', 'semaine', 'mois'].indexOf(pas) < 0) pas = 'jour';
    var cibles = d.domaines.concat(d.serveurs, [d.locataire]), sel = q.vrai('f') ? D.choix(q.tous('c'), cibles) : cibles;
    var estSel = function (x) { return D.dans(sel, x); }, depuis = periode ? jour(d.jour) - periode : 0;
    var form = main.querySelector('form.filtres');
    form.querySelector('[name=Periode]').value = periode; form.querySelector('[name=Pas]').value = pas;
    form.querySelectorAll('input[name=c]').forEach(function (i) { i.checked = estSel(i.value); });
    while (form.nextSibling) form.nextSibling.remove();
    var h = '';
    if (!sel.length) h = '<div class="alerte info">' + E(T('Cochez au moins un domaine ou un serveur.')) + '</div>';
    else {
      var tri = function (l) { return D.trier(l, [[function (x) { return x; }, D.cult]]); };
      var gs = tri(d.domaines).filter(estSel).map(function (x) { return une(x, 'Domaine', [UTIL, ORDI], pas, depuis); });
      var ordre = tri(d.serveurs), clSrv = function (n) { return classeServeur(ordre.indexOf(n)); };
      var srv = ordre.map(function (x) { return une(x, 'Serveur', [PERM], pas, depuis); }).filter(function (g) { return g.dates.length; });
      var puces = srv.map(function (g) {
        var choix = cibles.filter(function (x) { return estSel(x) !== (x === g.cible); });
        return { nom: g.cible, k: clSrv(g.cible), affiche: estSel(g.cible), lien: '/?Periode=' + periode + '&Pas=' + pas + '&f=true' + choix.map(function (x) { return '&c=' + encodeURIComponent(x); }).join('') + '#courbes-serveurs' };
      });
      var aff = srv.filter(function (g) { return estSel(g.cible); });
      if (aff.length) gs.push(fusion('Serveurs de fichiers', aff, clSrv));
      if (estSel(d.locataire)) gs.push(une(d.locataire, 'Locataire', [ENTRA], pas, depuis));
      var glob = gs.some(function (g) { return g.type === 'Domaine' && g.dates.length; }) ? somme('Tous les domaines sélectionnés', gs.filter(function (g) { return g.type === 'Domaine' || g.type === 'Locataire'; })) : null;

      var doms = d.domaines.filter(estSel), dansDoms = function (x) { return doms.indexOf(x.c) >= 0; };
      var postes = d.postes.filter(dansDoms), comptes = d.users.filter(dansDoms), actifs = postes.filter(function (x) { return x.a && x.s === 'Actif'; });
      var TOUS = 'Tous les domaines sélectionnés', cams = [];
      var anomEntra = estSel(d.locataire);
      var section = function (id, titre, corps) { return '<details class="section" id="' + id + '" open><summary><h2 class="titre-section">' + E(titre) + '</h2></summary>' + corps + '</details>'; };
      if (doms.length > 1 || anomEntra) {
        if (doms.length > 1 || (doms.length && anomEntra)) {
          if (comptes.length) cams.push(partAnomalies('Utilisateurs globaux', 'Anomalies des comptes', 'comptes', comptes, UTIL, '/Utilisateurs', doms));
          if (postes.length) cams.push(partAnomalies('Ordinateurs globaux', 'Anomalies des ordinateurs', 'ordinateurs', postes, ORDI, '/Parc', doms));
        }
        if (anomEntra) {
          var m = partAnomalies(d.locataire, 'Anomalies des comptes Entra ID', 'comptes', d.entra, ENTRA, '/EntraID', []);
          m.parts.forEach(function (p) { p.lien = p.l === 'Sans anomalie' ? '/EntraID?k=FAIBLE&k=INFO' : '/EntraID?k=' + p.l; });
          m.lienTitre = '/EntraID'; m.origine = ENTRA; cams.push(m);
        }
        h += section('section-globales', T('Statistiques globales'), (glob ? carteCourbe(glob, pas) : '') + (cams.length ? '<div class="graphes camemberts">' + cams.map(function (c) { return carteCam(c, 'avec et sans anomalie, au dernier audit'); }).join('') + '</div>' : ''));
      }
      var an = '';
      [['Domaine', 'AD local'], ['Locataire', 'Entra ID (Azure AD)']].forEach(function (t) {
        var l = gs.filter(function (g) { return g.type === t[0] && g.dates.length; });
        if (l.length) an += '<h3 class="sous-section">' + E(T(t[1])) + '</h3><div class="graphes par-source">' + l.map(function (g) { return carteCourbe(g, pas); }).join('') + '</div>';
      });
      if (puces.length) {
        an += '<h3 class="sous-section" id="courbes-serveurs">' + E(T('Serveurs de fichiers')) + '</h3>';
        var gsrv = gs.filter(function (g) { return g.type === 'Serveurs'; })[0];
        an += gsrv ? carteCourbe(gsrv, pas, puces) : '<div class="carte pleine"><p class="aide">' + E(T("Aucun serveur de fichiers affiché. Cliquez sur une pastille pour l'ajouter au graphique.")) + '</p>' + pucesServeurs(puces) + '</div>';
      }
      h += section('section-anomalies', T('Anomalies'), an);
      var tuile = function (lien, l, n, s) { return '<a class="tuile" href="' + E(lien) + '"><div class="libelle">' + E(l) + '</div><div class="nombre">' + n + '</div><div class="evolution">' + E(s) + '</div></a>'; };
      if (comptes.length) {
        var lu = function (f) { return lienListe('/Utilisateurs', doms, f); }, ca = comptes.filter(function (x) { return x.a; });
        var s = '<div class="carte pleine"><div class="grille compteurs">' + tuile(lu([]), T('Comptes'), comptes.length, D.F('dont {0} activés', ca.length)) +
          tuile(lu([['Type', 'privilegies'], ['Masquer', 'true']]), T('À privilèges'), compte(ca, function (x) { return x.p; }), T('comptes activés')) +
          tuile(lu([['Etat', 'dormants']]), T('Dormants'), compte(comptes, D.dormant), T('inactifs, obsolètes ou jamais utilisés')) +
          tuile(lu([['MotDePasse', 'sansexpiration'], ['Masquer', 'true']]), T('Mot de passe sans expiration'), compte(ca, function (x) { return x.x; }), T('comptes activés')) + '</div>';
        var ug = usageComptes(TOUS, comptes, doms);
        s += '<h3 class="sous-titre-carte"><a class="lien-titre" href="' + E(ug.lienTitre) + '">' + E(T('Usage des comptes activés')) + '</a></h3>' + camembert(ug) + '</div>';
        var pd = parDomaine(comptes);
        if (pd.length > 1) s += '<div class="graphes camemberts">' + pd.map(function (g) { return carteCam(usageComptes(g[0], g[1], [g[0]]), 'Usage des comptes activés'); }).join('') + '</div>';
        h += section('section-utilisateurs', T('Utilisateurs'), s);
      }
      if (postes.length) {
        var dq = doms.length === 1 ? 'domaine=' + encodeURIComponent(doms[0]) + '&' : '';
        var p = '<div class="carte pleine"><div class="grille compteurs">' + tuile('/Parc?' + dq + 'type=postes&etat=actifs', T('PC actifs'), compte(actifs, function (x) { return !x.srv; }), T('postes de travail')) +
          tuile('/Parc?' + dq + 'type=serveurs&etat=actifs', T('Serveurs actifs'), compte(actifs, function (x) { return x.srv; }), T('serveurs Windows et autres')) +
          tuile('/Parc' + (dq ? '?' + dq.slice(0, -1) : ''), T("Ordinateurs dans l'annuaire"), postes.length, T('y compris inactifs et désactivés')) + '</div>';
        var rg = repartition(TOUS, actifs, doms), pp = parDomaine(actifs);
        p += '<h3 class="sous-titre-carte"><a class="lien-titre" href="' + E(rg.lienTitre) + '">' + E(T("Systèmes d'exploitation des ordinateurs actifs")) + '</a></h3>' + camembert(rg) + '</div>';
        if (pp.length > 1) p += '<div class="graphes camemberts">' + pp.map(function (g) { return carteCam(repartition(g[0], g[1], [g[0]]), "Systèmes d'exploitation des ordinateurs actifs"); }).join('') + '</div>';
        h += section('section-parc', T('Parc informatique'), p);
        var bg = bitlocker(TOUS, actifs, doms);
        var b = '<div class="carte pleine"><h3 class="sous-titre-carte"><a class="lien-titre" href="' + E(bg.lienTitre) + '">' + E(T('BitLocker des postes de travail actifs')) + '</a></h3>' + camembert(bg) + '</div>';
        if (pp.length > 1) b += '<div class="graphes camemberts">' + pp.map(function (g) { return carteCam(bitlocker(g[0], g[1], [g[0]]), 'BitLocker des postes de travail actifs'); }).join('') + '</div>';
        h += section('section-bitlocker', 'BitLocker', b);
      }
    }
    form.insertAdjacentHTML('afterend', h);
  };
})();
