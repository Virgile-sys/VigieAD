// VigieAD, démo interactive : listes (filtres, tris, pages). La page relevée avec toutes ses lignes sert de modèle ;
// ces fonctions choisissent les lignes, les colonnes et les liens selon les mêmes règles que l'application.
(function () {
  'use strict';
  var D = window.DEMO;
  function $(e, s) { return e.querySelector(s); }
  function $$(e, s) { return Array.prototype.slice.call(e.querySelectorAll(s)); }
  function id(x) { return x; }

  // Lignes du modèle, associées aux enregistrements (une fois par langue).
  var cache = {};
  function lignes(nom, main, donnees, cleLigne, cleDonnee) {
    var k = D.langue + nom;
    if (cache[k]) return cache[k];
    var m = {};
    $$(main, 'table tbody tr').forEach(function (tr) { if (tr.closest('.table-serveurs')) return; var c = cleLigne(tr); (m[c] = m[c] || []).push(tr); });
    return cache[k] = donnees.map(function (x) { var l = m[cleDonnee(x)]; return l && l.shift(); });
  }
  function txt(e) { return e ? e.textContent.trim() : ''; }

  // Remplit le corps du tableau, l'en-tête, la pagination et le choix du nombre de lignes.
  function tableau(main, o) {
    var table = $(main, 'table.triable, table.table-ntfs, .carte > table'), carte = table.parentNode;
    var parPage = o.tailles.indexOf(o.n) >= 0 ? o.n : 100, taille = parPage === 0 ? o.plafond || 10000 : parPage;
    var pages = Math.max(1, Math.ceil(o.liste.length / taille)), p = Math.min(Math.max(o.p, 1), pages);
    var corps = table.tBodies[0]; corps.textContent = '';
    o.liste.slice((p - 1) * taille, p * taille).forEach(function (x) { var tr = o.lignes[x.i]; if (tr) corps.appendChild(tr.cloneNode(true)); });
    if (o.tris) $$(table, 'thead th a').forEach(function (a, i) {
      var col = o.tris[i], actif = o.tri === col;
      a.setAttribute('href', o.lien(1, col, actif ? (o.sens === 'asc' ? 'desc' : 'asc') : o.premier(col)));
      a.textContent = a.textContent.replace(/ [▼▲]$/, '') + (actif ? (o.sens === 'desc' ? ' ▼' : ' ▲') : '');
      if (o.ariaTri) { if (actif) a.parentNode.setAttribute('aria-sort', o.sens === 'desc' ? 'descending' : 'ascending'); else a.parentNode.removeAttribute('aria-sort'); }
    });
    // Colonnes absentes selon les filtres
    var cols = (o.masquees || []).slice().sort(function (a, b) { return b - a; });
    cols.forEach(function (c) { $$(table, 'tr').forEach(function (tr) { if (tr.cells[c]) tr.deleteCell(c); }); });
    $$(carte, '.pagination').forEach(function (e) { e.remove(); });
    if (pages > 1) {
      var pag = document.createElement('p'); pag.className = 'pagination';
      pag.innerHTML = (p > 1 ? '<a href="' + D.E(o.lien(p - 1, o.tri, o.sens)) + '">‹ ' + D.E(D.T('Précédente')) + '</a> ' : '') + '<span>' + D.E(D.F('Page {0} sur {1}', p, pages)) + '</span>' +
        (p < pages ? ' <a href="' + D.E(o.lien(p + 1, o.tri, o.sens)) + '">' + D.E(D.T('Suivante')) + ' ›</a>' : '');
      table.parentNode.insertBefore(pag, table.nextSibling);
    }
    var sel = $(carte, '.par-page select'); if (sel) valeur(sel, parPage);
    return { p: p, n: parPage };
  }
  function valeur(sel, v) {
    v = v == null ? '' : String(v);
    $$(sel, 'option').forEach(function (o) { var on = o.value === v && v !== ''; if (on) o.setAttribute('selected', 'selected'); else o.removeAttribute('selected'); });
    sel.value = $$(sel, 'option').some(function (o) { return o.value === v; }) ? v : sel.options[0].value;
  }
  function cases(main, nom, sel) { $$(main, 'input[type=checkbox][name="' + nom + '"]').forEach(function (i) { var on = D.dans(sel, i.value); i.checked = on; if (on) i.setAttribute('checked', 'checked'); else i.removeAttribute('checked'); }); }
  function champ(main, nom, v) { var i = $(main, 'form.filtres input[name="' + nom + '"]'); if (i) { i.value = v || ''; if (v) i.setAttribute('value', v); else if (i.type === 'hidden') i.setAttribute('value', ''); else i.removeAttribute('value'); } }
  function apresSens(main, i) { $(main, '#filtres input[name=Sens]').insertAdjacentElement('afterend', i); }
  function message(main, texte, garder) {
    var c = $(main, 'form.filtres ~ .carte') || main.querySelector('.carte');
    if (!garder) c.textContent = '';
    var p = document.createElement('p'); p.textContent = texte; c.appendChild(p); return p;
  }
  function exportsLiens(main, lien, total) {
    $$(main, '.filtres a.bouton').forEach(function (a) { if (!total) a.remove(); else a.setAttribute('href', lien(/handler=Html/.test(a.getAttribute('href')) ? 'Html' : 'Csv')); });
  }
  function indexer(l) { l.forEach(function (x, i) { x.i = i; }); return l; }
  function court(r) { return r && r.length > 100 ? r.slice(0, 100) : r; }
  function vide(v) { return !v || !v.trim(); }

  // ---------- Utilisateurs et Parc ----------
  function inventaire(main, q, c) {
    var tous = c.donnees, rows = lignes(c.nom, main, tous, function (tr) { return txt(tr.cells[0].querySelector('code')) + '|' + txt(tr.cells[1]); }, function (x) { return x.k + '|' + x.c; });
    var doms = D.trier(D.distincts(tous.map(function (x) { return x.c; })), [[id, D.cult]]);
    var sel = D.choix(q.vrai('f') ? q.tous('c') : c.domaine && q.un('Domaine') ? [q.un('Domaine')] : doms, doms);
    var tri = c.tris.indexOf(q.un('Tri')) >= 0 ? q.un('Tri') : c.tris[0], sens = q.un('Sens') === 'desc' ? 'desc' : 'asc';
    var f = {}; c.champs.forEach(function (k) { f[k] = q.un(k); }); f.Recherche = court(f.Recherche);
    var masquer = q.vrai('Masquer'), n = q.nombre('n', 100); if (c.tailles.indexOf(n) < 0) n = 100;
    var types = c.types ? D.distincts(q.tous('k').filter(function (k) { return c.types.indexOf(k) >= 0; })) : null;
    if (types && !types.length) types = c.types.indexOf(q.un('Type')) >= 0 ? [q.un('Type')] : c.types;
    if (types) f.Type = null;
    var base = tous.filter(function (x) { return D.dans(sel, x.c); });
    var l = base.filter(function (x) { return (!masquer || x.a) && c.filtre(x, f, types); });
    if (!vide(f.Recherche)) { var r = f.Recherche.trim(); l = l.filter(function (x) { return c.cherche(x).some(function (v) { return D.contient(v, r); }); }); }
    var ct = c.cles[tri];
    l = D.trier(l, [[ct[0], ct[1], sens === 'desc'], [function (x) { return x.k; }, D.ord]]);

    var lien = function (p, t, s, h) {
      var qs = [['f', 'true']].concat(sel.map(function (x) { return ['c', x]; })), aj = function (k, v) { if (v) qs.push([k, v]); };
      if (types) types.forEach(function (k) { aj('k', k); });
      c.ordre.forEach(function (k) { if (k === 'Masquer') aj('Masquer', masquer ? 'true' : ''); else aj(k, f[k]); });
      if (n !== 100) aj('n', String(n));
      aj('Tri', t); aj('Sens', s); if (p > 1) aj('p', String(p)); aj('handler', h);
      return D.adresse(c.page, qs);
    };
    c.champs.forEach(function (k) { var e = $(main, 'form.filtres select[name="' + k + '"]'); if (e) valeur(e, f[k]); });
    champ(main, 'Recherche', f.Recherche); champ(main, 'Tri', tri); champ(main, 'Sens', sens);
    cases(main, 'c', sel); cases(main, 'Masquer', masquer ? ['true'] : []); if (types) cases(main, 'k', types);
    if (f.Systeme === 'inconnu') { var hid = document.createElement('input'); hid.type = 'hidden'; hid.name = 'Systeme'; hid.setAttribute('value', 'inconnu'); apresSens(main, hid); }
    exportsLiens(main, function (h) { return lien(1, tri, sens, h); }, l.length);
    if (!sel.length) { var cat = $(main, 'select[name=Categorie]'); if (cat) cat.closest('label').remove(); return message(main, D.T('Cochez au moins un domaine.')); }
    var carte = $(main, 'table').parentNode, ps = $$(carte, ':scope > p'), audit = $(ps[0], '.aide');
    ps[0].textContent = c.resume(base) + ' '; if (audit) ps[0].appendChild(audit);
    remplacerTexte(ps[1], D.F('{0} résultat(s) avec ces filtres', l.length));
    var uneSeule = sel.length < 2;
    tableau(main, { liste: l, lignes: rows, n: n, p: q.nombre('p', 1), tailles: c.tailles, tris: c.colonnes, tri: tri, sens: sens, masquees: uneSeule ? [1] : [],
      premier: function (col) { return c.desc.indexOf(col) >= 0 ? 'desc' : 'asc'; }, lien: lien });
  }
  function remplacerTexte(p, t) { var n = p.firstChild; if (n && n.nodeType === 3) n.nodeValue = t; else p.insertBefore(document.createTextNode(t), n); }
  function nb(l, f) { return l.filter(f).length; }
  function ouSans(cr, x) { return !cr || (cr === 'sans' ? !D.estAnomalie(x.cr) : x.cr === cr); }
  var TAILLES = [50, 100, 250, 500, 1000, 0], MIN = -1e15;
  function date(v) { return v == null ? MIN : v; }

  D.pageUtilisateurs = function (main, q) {
    var ilYaUnAn = D.donnees.maintenant - 365 * 86400;
    indexer(D.donnees.users);
    return inventaire(main, q, {
      nom: 'u', page: '/Utilisateurs', donnees: D.donnees.users, tailles: TAILLES,
      tris: ['identifiant', 'domaine', 'nom', 'type', 'etat', 'connexion', 'motdepasse', 'privilegie', 'criticite', 'score'],
      colonnes: ['identifiant', 'domaine', 'nom', 'type', 'etat', 'connexion', 'motdepasse', 'privilegie', 'criticite', 'score'],
      desc: ['connexion', 'score', 'criticite', 'privilegie'],
      champs: ['Type', 'Categorie', 'Etat', 'MotDePasse', 'Criticite', 'Recherche'], ordre: ['Type', 'Categorie', 'Etat', 'Masquer', 'MotDePasse', 'Criticite', 'Recherche'],
      cherche: function (x) { return [x.k, x.n, x.u, x.o, x.d]; },
      filtre: function (x, f) {
        if (f.Type === 'privilegies' && !x.p || f.Type === 'standard' && x.p) return false;
        if (f.Categorie === 'aucun' && x.t !== '' || ['Administrateur', 'Service', 'Utilisateur'].indexOf(f.Categorie) >= 0 && x.t !== f.Categorie) return false;
        var u = { actifs: 'Actif', secours: 'Secours', inactifs: 'Inactif', obsoletes: 'Obsolete', jamais: 'Jamais utilise' }[f.Etat];
        if (u && !(x.a && x.s === u) || f.Etat === 'dormants' && !D.dormant(x) || f.Etat === 'desactives' && x.a) return false;
        if (f.MotDePasse === 'sansexpiration' && !x.x || f.MotDePasse === 'ancien' && !(x.mc == null || x.mc < ilYaUnAn) || f.MotDePasse === 'spn' && !x.spn) return false;
        return ouSans(f.Criticite, x);
      },
      cles: {
        identifiant: [function (x) { return x.k; }, D.ord], domaine: [function (x) { return x.c; }, D.ord], nom: [function (x) { return x.n || ''; }, D.ord],
        type: [function (x) { return x.t === '' ? '~' : x.t; }, D.ord], etat: [function (x) { return x.a ? x.s : 'Desactive'; }, D.ord], connexion: [function (x) { return date(x.dc); }, D.num],
        motdepasse: [function (x) { return date(x.mc); }, D.num], privilegie: [function (x) { return x.p ? 1 : 0; }, D.num], criticite: [function (x) { return D.rang(x.cr); }, D.num], score: [function (x) { return x.sc; }, D.num]
      },
      resume: function (l) {
        return [D.F('{0} comptes dont {1} activés', l.length, nb(l, function (x) { return x.a; })), D.F('{0} comptes actifs à privilèges', nb(l, function (x) { return x.a && x.p; })),
          D.F('{0} comptes actifs dormants', nb(l, D.dormant)), D.F('{0} mots de passe sans expiration', nb(l, function (x) { return x.a && x.x; }))].join(' · ');
      }
    });
  };

  D.pageParc = function (main, q) {
    indexer(D.donnees.postes);
    var rang = { CRITIQUE: 5, ELEVE: 4, MOYEN: 3, FAIBLE: 2, INFO: 1 };
    return inventaire(main, q, {
      nom: 'p', page: '/Parc', donnees: D.donnees.postes, tailles: TAILLES, domaine: true, types: ['postes', 'serveurs'],
      tris: ['nom', 'domaine', 'systeme', 'etat', 'connexion', 'bitlocker', 'criticite', 'score'], colonnes: ['nom', 'domaine', 'systeme', 'etat', 'connexion', 'bitlocker', 'criticite', 'score'],
      desc: ['connexion', 'score', 'criticite'],
      champs: ['Etat', 'Bitlocker', 'Criticite', 'Recherche', 'Systeme'], ordre: ['Etat', 'Masquer', 'Bitlocker', 'Criticite', 'Recherche', 'Systeme'],
      cherche: function (x) { return [x.k, x.dns, x.os, x.o, x.d]; },
      filtre: function (x, f, types) {
        if (types.length === 1 && x.srv !== (types[0] === 'serveurs')) return false;
        var u = { actifs: 'Actif', inactifs: 'Inactif', obsoletes: 'Obsolete' }[f.Etat];
        if (u && !(x.a && x.s === u) || f.Etat === 'desactives' && x.a) return false;
        if (f.Bitlocker === 'oui' && !x.b || f.Bitlocker === 'non' && (x.b || x.srv)) return false;
        if (f.Systeme === 'inconnu' && !vide(x.os)) return false;
        return ouSans(f.Criticite, x);
      },
      cles: {
        nom: [function (x) { return x.k; }, D.ord], domaine: [function (x) { return x.c; }, D.ord], systeme: [function (x) { return x.os || ''; }, D.ord], etat: [function (x) { return x.a ? x.s : 'Desactive'; }, D.ord],
        connexion: [function (x) { return date(x.dc); }, D.num], bitlocker: [function (x) { return x.srv ? 2 : x.b ? 1 : 0; }, D.num], criticite: [function (x) { return rang[x.cr] || 0; }, D.num], score: [function (x) { return x.sc; }, D.num]
      },
      resume: function (l) {
        return [D.F('{0} ordinateurs dont {1} activés, {2} serveurs', l.length, nb(l, function (x) { return x.a; }), nb(l, function (x) { return x.srv; })),
          D.F('{0} postes actifs sans clé BitLocker', nb(l, function (x) { return x.a && !x.srv && !x.b; })), D.F('{0} systèmes obsolètes', nb(l, function (x) { return x.a && x.ob; }))].join(' · ');
      }
    });
  };

  // ---------- Anomalies ----------
  D.pageAnomalies = function (main, q) {
    var tous = indexer(D.donnees.anomalies), cats = D.trier(D.distincts(D.donnees.series.map(function (s) { return s.g; })), [[id, D.cult]]);
    var rows = lignes('a', main, tous, function (tr) { return [txt(tr.cells[2]), txt(tr.cells[3]), txt(tr.cells[5]), txt(tr.cells[1])].join('|'); }, function (x) { return [x.c, D.T(x.g), x.k, x.sc].join('|'); });
    var cibles = D.trier(D.distincts(D.donnees.series.map(function (s) { return s.c; })), [[id, D.cult]]);
    var cat = q.un('Categorie'), cr = q.un('Criticite'), rech = court(q.un('Recherche'));
    var sel = D.choix(q.vrai('f') ? q.tous('c') : q.un('Cible') ? [q.un('Cible')] : cibles, cibles);
    if (cats.indexOf(cat) < 0) cat = null;
    if (!D.estAnomalie(cr)) cr = null;
    var TRIS = ['criticite', 'score', 'cible', 'categorie', 'type', 'objet', 'connexion', 'raisons'], tri = TRIS.indexOf(q.un('Tri')) >= 0 ? q.un('Tri') : 'criticite', desc = q.un('Sens') !== 'asc', sens = desc ? 'desc' : 'asc';
    var dansSel = function (x) { return D.dans(sel, x.c); };
    var avecObjets = cat !== 'Permissions' && (D.donnees.users.some(dansSel) || D.donnees.postes.some(dansSel));
    var l = tous.filter(function (x) { return dansSel(x) && (!cat || x.g === cat) && (!cr || x.cr === cr); });
    if (!vide(rech)) { var r = rech.trim(); l = l.filter(function (x) { return D.contient(x.k, r) || D.contient(x.r, r); }); }
    var cle = { score: [function (x) { return x.sc; }, D.num], objet: [function (x) { return x.k; }, D.ord], cible: [function (x) { return x.c; }, D.cult], categorie: [function (x) { return x.g; }, D.cult],
      connexion: [function (x) { return avecObjets ? date(x.dc) : MIN; }, D.num], type: [function (x) { return x.tl || ''; }, D.cult], raisons: [function (x) { return x.r; }, D.cult], criticite: [function (x) { return D.rang(x.cr); }, D.num] }[tri];
    l = D.trier(l, [[cle[0], cle[1], desc], [function (x) { return x.sc; }, D.num, true], [function (x) { return x.k; }, D.cult]]);
    var lien = function (p, t, s, h) {
      return D.adresse('/Anomalies', [['f', 'true']].concat(sel.map(function (x) { return ['c', x]; }), cat ? [['Categorie', cat]] : [], cr ? [['Criticite', cr]] : [], vide(rech) ? [] : [['Recherche', rech]], [['Tri', t], ['Sens', s]], h ? [['handler', h]] : []));
    };
    valeur($(main, 'select[name=Categorie]'), cat); valeur($(main, 'select[name=Criticite]'), cr);
    champ(main, 'Recherche', rech); champ(main, 'Tri', tri); champ(main, 'Sens', sens); cases(main, 'c', sel);
    exportsLiens(main, function (h) { return lien(1, tri, sens, h); }, l.length);
    if (!sel.length) return message(main, D.T('Cochez au moins une cible.'));
    remplacerTexte($(main, 'table').parentNode.querySelector('p'), D.F('{0} anomalie(s)', l.length) + ' ');
    if (cat === 'Permissions') { var th = $$(main, 'thead th a')[5]; th.textContent = D.T('Dossier'); }
    tableau(main, { liste: l, lignes: rows, n: 0, p: 1, tailles: [0], plafond: 2000, tris: TRIS, tri: tri, sens: sens, masquees: [].concat(sel.length < 2 ? [2] : [], cat ? [3] : [], avecObjets ? [] : [4, 6]),
      premier: function () { return 'desc'; }, lien: lien });
  };

  // ---------- Entra ID ----------
  D.pageEntra = function (main, q) {
    var tous = indexer(D.donnees.entra), rows = lignes('e', main, tous, function (tr) { return txt(tr.cells[1].querySelector('code')); }, function (x) { return x.k; });
    var TRIS = ['criticite', 'upn', 'nom', 'type', 'etat', 'connexion', 'mfa', 'roles', 'licences', 'score'];
    var tri = TRIS.indexOf(q.un('Tri')) >= 0 ? q.un('Tri') : 'criticite', sens = q.un('Sens');
    if (sens !== 'asc' && sens !== 'desc') sens = ['criticite', 'score', 'connexion'].indexOf(tri) >= 0 ? 'desc' : 'asc';
    var complet = q.vrai('Tous'), crit = complet ? D.CRITS : D.distincts(q.tous('k').filter(function (c) { return D.CRITS.indexOf(c) >= 0; }));
    if (!crit.length) crit = D.ANOMALIES;
    var f = { Type: q.un('Type'), Etat: q.un('Etat'), Mfa: q.un('Mfa'), Recherche: court(q.un('Recherche')) }, pas = q.un('Pas'), n = q.nombre('n', 100);
    if (['jour', 'semaine', 'mois'].indexOf(pas) < 0) pas = 'jour';
    if (TAILLES.indexOf(n) < 0) n = 100;
    var dormant = function (x) { return D.dormant(x) && !x.res; };
    var parType = { membres: function (x) { return !x.inv; }, utilisateurs: function (x) { return !x.inv && !x.res; }, partagees: function (x) { return x.tb === 'shared'; }, salles: function (x) { return x.tb === 'room' || x.tb === 'equipment'; },
      invites: function (x) { return x.inv; }, admins: function (x) { return x.p; }, synchronises: function (x) { return x.sy; }, cloud: function (x) { return !x.sy && !x.inv; } }[f.Type];
    var parEtat = { actifs: function (x) { return x.a && x.s === 'Actif'; }, dormants: dormant, jamais: function (x) { return x.a && x.s === 'Jamais utilise'; }, desactives: function (x) { return !x.a; }, ouvertes: function (x) { return x.a && x.res; }, urgence: function (x) { return x.urg; } }[f.Etat];
    var parMfa = { sans: function (x) { return x.mfa === false && !x.res; }, faible: function (x) { return x.mfa === true && x.m === 'Faible'; }, fort: function (x) { return x.mfa === true && x.m !== 'Faible'; } }[f.Mfa];
    var l = tous.filter(function (x) { return crit.indexOf(x.cr) >= 0 && (!parType || parType(x)) && (!parEtat || parEtat(x)) && (!parMfa || parMfa(x)); });
    if (!vide(f.Recherche)) { var r = f.Recherche.trim(); l = l.filter(function (x) { return [x.k, x.n, x.ad].concat(x.r, x.l).some(function (v) { return D.contient(v, r); }); }); }
    var cle = { nom: [function (x) { return x.n || ''; }, D.ord], type: [function (x) { return x.t; }, D.ord], etat: [function (x) { return x.e; }, D.ord], connexion: [function (x) { return date(x.dc); }, D.num],
      mfa: [function (x) { return x.mfa == null ? -1 : !x.mfa ? 0 : x.m === 'Faible' ? 1 : 2; }, D.num], roles: [function (x) { return x.r.length; }, D.num], licences: [function (x) { return x.l.length; }, D.num],
      criticite: [function (x) { return D.rang(x.cr); }, D.num], score: [function (x) { return x.sc; }, D.num], upn: [function (x) { return x.k; }, D.ord] }[tri];
    l = D.trier(l, [[cle[0], cle[1], sens === 'desc'], [function (x) { return x.sc; }, D.num, true], [function (x) { return x.k; }, D.ord]]);
    var lien = function (p, t, s, h) {
      var qs = complet ? [['Tous', 'true']] : crit.map(function (c) { return ['k', c]; }), aj = function (k, v) { if (v) qs.push([k, v]); };
      ['Type', 'Etat', 'Mfa', 'Recherche'].forEach(function (k) { aj(k, f[k]); });
      if (pas !== 'jour') aj('Pas', pas); if (n !== 100) aj('n', String(n));
      aj('Tri', t); aj('Sens', s); if (p > 1) aj('p', String(p)); aj('handler', h);
      return D.adresse('/EntraID', qs);
    };
    var fp = $(main, 'form.pas');
    $$(fp, 'input[name=k]').forEach(function (i) { i.remove(); });
    crit.slice().reverse().forEach(function (c) { var i = document.createElement('input'); i.type = 'hidden'; i.name = 'k'; i.setAttribute('value', c); fp.insertBefore(i, fp.firstChild); });
    valeur($(fp, 'select'), pas);
    var g = $(main, '.graphe'); g.outerHTML = D.graphique(D.courbeEntra(pas), pas, true);
    if (pas !== 'jour') { var hp = document.createElement('input'); hp.type = 'hidden'; hp.name = 'Pas'; hp.setAttribute('value', pas); apresSens(main, hp); }
    ['Type', 'Etat', 'Mfa'].forEach(function (k) { valeur($(main, '#filtres select[name=' + k + ']'), f[k]); });
    champ(main, 'Recherche', f.Recherche); champ(main, 'Tri', tri); champ(main, 'Sens', sens); cases(main, 'k', crit);
    exportsLiens(main, function (h) { return lien(1, tri, sens, h); }, l.length);
    remplacerTexte($(main, 'table').parentNode.querySelector('p'), D.F('{0} résultat(s) avec ces filtres', l.length));
    tableau(main, { liste: l, lignes: rows, n: n, p: q.nombre('p', 1), tailles: TAILLES, tris: TRIS, tri: tri, sens: sens, premier: function (c) { return ['connexion', 'score', 'criticite', 'roles'].indexOf(c) >= 0 ? 'desc' : 'asc'; }, lien: lien });
  };

  // ---------- Serveurs de fichiers ----------
  D.pageServeurs = function (main, q) {
    var d = D.donnees, tous = indexer(d.dossiers), rows = lignes('f', main, tous, function (tr) { return tr.getAttribute('data-id'); }, function (x) { return x.id; });
    var noms = D.trier(d.serveurs, [[id, D.cult]]), sel = D.choix(q.vrai('f') ? q.tous('c') : noms, noms);
    var partages = sel.length === 1 ? d.partages[sel[0]] || [] : [], sh = D.choix(q.tous('sh'), partages);
    var TRIS = ['criticite', 'chemin', 'probleme', 'serveur', 'entrees'], tri = TRIS.concat(['partage', 'anomalies']).indexOf(q.un('Tri')) >= 0 ? q.un('Tri') : 'criticite', sens = q.un('Sens');
    if (sens !== 'asc' && sens !== 'desc') sens = ['criticite', 'anomalies', 'entrees'].indexOf(tri) >= 0 ? 'desc' : 'asc';
    var cr = q.un('Criticite'), rech = court(q.un('Recherche')), complet = q.vrai('Tous') || cr === 'sans' && sel.length > 0, nv = q.vrai('nv'), n = q.nombre('n', 100), T5 = [50, 100, 250, 500, 0], ouvert = q.un('d');
    if (T5.indexOf(n) < 0) n = 100;
    var base = tous.filter(function (x) { return D.dans(sel, x.s) && (complet || x.n > 0); });
    if (!vide(rech)) { var r = rech.trim(); base = base.filter(function (x) { return D.contient(x.p, r) || x.q.some(function (v) { return D.contient(v, r); }); }); }
    var nbNouveaux = nb(base, function (x) { return x.nv > 0; });
    if (nv) base = base.filter(function (x) { return x.nv > 0; });
    var ok = function (x, c) { return c === 'CRITIQUE' || c === 'ELEVE' || c === 'MOYEN' ? x.cr === c : c === 'sans' ? x.n === 0 : true; };
    var dans = base.filter(function (x) { return !sh.length || D.dans(sh, x.sh); }), l = dans.filter(function (x) { return ok(x, cr); });
    var rg = { CRITIQUE: 3, ELEVE: 2, MOYEN: 1 };
    var cle = { chemin: [function (x) { return x.p; }, D.ord], probleme: [function (x) { return x.l || '\uffff'; }, D.cultSansCasse], serveur: [function (x) { return x.s; }, D.ord], partage: [function (x) { return x.sh; }, D.ord],
      anomalies: [function (x) { return x.n; }, D.num], entrees: [function (x) { return x.ac; }, D.num], criticite: [function (x) { return (rg[x.cr] || 0) * 1000 + Math.min(x.n, 999); }, D.num] }[tri];
    l = D.trier(l, [[cle[0], cle[1], sens === 'desc'], [function (x) { return x.p; }, D.ord]]);
    var page = 1;
    var lien = function (p, t, s, h, o) {
      o = o || {};
      var qs = [['f', 'true']].concat((o.serveurs || sel).map(function (x) { return ['c', x]; }), (o.partages || sh).map(function (x) { return ['sh', x]; })), aj = function (k, v) { if (v) qs.push([k, v]); };
      aj('Criticite', o.criticite != null ? o.criticite : cr); aj('Recherche', rech); if (complet) aj('Tous', 'true'); if (nv) aj('nv', 'true');
      if (n !== 100) aj('n', String(n)); aj('Tri', t || tri); aj('Sens', s || sens); if (p > 1) aj('p', String(p)); aj('handler', h);
      return D.adresse('/ServeursFichiers', qs) + (h ? '' : '#tableau-ntfs');
    };
    var lienDossier = function (i) { return lien(page).replace(/#.*/, '') + '&d=' + i; };
    $$(main, 'tr.ligne-serveur').forEach(function (tr) {
      var a = $(tr, 'td a'), nom = txt(a), h = lien(1, null, null, null, { serveurs: [nom], partages: [] });
      a.setAttribute('href', h); tr.setAttribute('data-lien', h); tr.setAttribute('aria-selected', sel.length === 1 && sel[0] === nom ? 'true' : 'false');
    });
    var form = $(main, '#filtres');
    champ(main, 'Recherche', rech); champ(main, 'Tri', tri); champ(main, 'Sens', sens); champ(main, 'Criticite', cr);
    cases(main, 'c', sel); cases(main, 'nv', nv ? ['true'] : []); cases(main, 'Tous', complet ? ['true'] : []);
    sh.forEach(function (x) { var i = document.createElement('input'); i.type = 'hidden'; i.name = 'sh'; i.setAttribute('value', x); form.insertBefore(i, $(form, '.ligne-ntfs')); });
    $(form, 'input[name=nv]').parentNode.querySelector('.aide').textContent = '(' + nbNouveaux + ')';
    var seg = $$(form, '.segments a'), codes = ['', 'CRITIQUE', 'ELEVE', 'MOYEN', 'sans'];
    seg.forEach(function (a, i) {
      var c = codes[i]; if (c === 'sans' && !complet) return a.remove();
      a.setAttribute('href', lien(1, null, null, null, { criticite: c })); $(a, 'span').textContent = sel.length ? nb(dans, function (x) { return ok(x, c || null); }) : 0;
      if ((cr || '') === c) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
    });
    if (partages.length > 1) {
      var pp = base.filter(function (x) { return ok(x, cr); }), nav = document.createElement('nav');
      nav.className = 'onglets-partages'; nav.setAttribute('aria-label', D.T('Partages'));
      nav.innerHTML = '<a href="' + D.E(lien(1, null, null, null, { partages: [] })) + '"' + (sh.length ? '' : ' aria-current="true"') + '>' + D.E(D.T('Tous les partages')) + ' <span>' + pp.length + '</span></a>' + partages.map(function (x) {
        return '<a href="' + D.E(lien(1, null, null, null, { partages: [x] })) + '"' + (sh.length === 1 && D.dans(sh, x) ? ' aria-current="true"' : '') + '>' + D.E(x) + ' <span>' + nb(pp, function (y) { return y.sh.toUpperCase() === x.toUpperCase(); }) + '</span></a>';
      }).join('');
      form.appendChild(nav);
    }
    var liste = $(main, '.liste-ntfs');
    if (!sel.length || !l.length) { liste.innerHTML = '<p' + (sel.length ? ' class="vide"' : '') + '>' + D.E(D.T(sel.length ? 'Aucun dossier avec ces filtres.' : 'Cochez au moins un serveur.')) + '</p>'; }
    else {
      remplacerTexte($(liste, 'p'), D.F('{0} dossier(s) avec ces filtres', l.length) + ' · ' + D.T('Clic sur un dossier : détail à droite. Flèches haut et bas : dossier suivant.'));
      page = tableau(liste, { liste: l, lignes: rows, n: n, p: q.nombre('p', 1), tailles: T5, plafond: 5000, tris: TRIS, tri: tri, sens: sens, ariaTri: true, masquees: sel.length < 2 ? [3] : [],
        premier: function (c) { return c === 'criticite' || c === 'entrees' ? 'desc' : 'asc'; }, lien: lien }).p;
      $$(liste, 'tr.ligne-dossier').forEach(function (tr) { var i = tr.getAttribute('data-id'); $(tr, 'a.chemin-ntfs').setAttribute('href', lienDossier(i)); });
    }
    // Panneau de détail : fragment relevé, liens recalculés avec les filtres actuels.
    D.fragmentDossier = function (i) {
      var h = D.contenu().dossiers[i]; if (!h) return null;
      var t = document.createElement('template'); t.innerHTML = h;
      var te = $(t.content, '.panneau-tete'); te.setAttribute('data-lien', lienDossier(i));
      $$(t.content, 'a[data-detail]').forEach(function (a) { a.setAttribute('href', lienDossier(a.getAttribute('data-detail'))); });
      return t.innerHTML;
    };
    var x = ouvert && tous.filter(function (y) { return y.id === ouvert && D.dans(sel, y.s); })[0];
    if (x) {
      var pan = $(main, '#panneau-ntfs'); pan.innerHTML = D.fragmentDossier(ouvert); pan.classList.add('ouvert');
      $$(liste, 'tr.ligne-dossier').forEach(function (tr) { if (tr.getAttribute('data-id') === ouvert) tr.setAttribute('aria-selected', 'true'); });
    }
  };

  // ---------- Journal ----------
  D.pageJournal = function (main, q) {
    var tous = indexer(D.donnees.journal), i0 = 0, rows = lignes('j', main, tous, function () { return i0++; }, function (x) { return x.i; });
    var rech = q.un('q'), n = q.nombre('n', 100), iso = function (v) { return v && /^\d{4}-\d\d-\d\d$/.test(v) ? v : null; }, du = iso(q.un('du')), au = iso(q.un('au')), T5 = [50, 100, 250, 500, 1000];
    if (rech && rech.length > 200) rech = rech.slice(0, 200);
    if (T5.indexOf(n) < 0) n = 100;
    var l = tous.filter(function (x) { return (!du || x.j >= du) && (!au || x.j <= au); });
    if (!vide(rech)) {
      var ts = rech.split(' ').map(function (t) { return t.trim().toLowerCase(); }).filter(Boolean);
      l = l.filter(function (x) { var t = (x.q + ' ' + $$(rows[x.i], 'td').slice(1).map(txt).join(' ')).toLowerCase(); return ts.every(function (m) { return t.indexOf(m) >= 0; }); });
    }
    var lien = function (p) {
      var qs = []; if (!vide(rech)) qs.push(['q', rech]); if (du) qs.push(['du', du]); if (au) qs.push(['au', au]); if (n !== 100) qs.push(['n', n]); if (p > 1) qs.push(['p', p]);
      return qs.length ? D.adresse('/Journal', qs) : '/Journal';
    };
    champ(main, 'q', rech); champ(main, 'du', du); champ(main, 'au', au);
    if (!vide(rech) || du || au) { var a = document.createElement('a'); a.className = 'bouton secondaire'; a.setAttribute('href', '/Journal'); a.textContent = D.T('Effacer les filtres'); $(main, '.filtres .boutons button').insertAdjacentElement('afterend', a); }
    var aide = $(main, 'form.filtres + .aide'); remplacerTexte(aide, D.F('{0} entrée(s) correspondent aux filtres.', l.length) + ' ' + D.T("L'export CSV reprend les filtres."));
    if (!l.length) { while (aide.nextSibling) aide.nextSibling.remove(); var p = document.createElement('p'); p.className = 'vide'; p.textContent = D.T('Aucun événement.'); return aide.parentNode.appendChild(p); }
    tableau(main, { liste: l, lignes: rows, n: n, p: q.nombre('p', 1), tailles: T5, lien: function (p) { return lien(p); } });
  };
})();
