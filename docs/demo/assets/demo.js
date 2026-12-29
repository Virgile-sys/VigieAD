// VigieAD, démo interactive : navigation sans serveur, formulaires, exports, bandeau et visite guidée.
// Aucune requête vers un service externe : tout vient des fichiers de ce dossier.
(function () {
  'use strict';
  var D = window.DEMO, E = D.E, HOTE = 'https://vigiead.contoso.local';
  var UI = {
    en: {
      demo: 'Interactive demo', fictif: 'Fictional data (Contoso, Fabrikam). Nothing is saved or sent.', visite: 'Guided tour', depot: 'Source on GitHub',
      post: 'This is a demo: nothing is saved or sent. In VigieAD, this button would act on your own configuration.',
      actualiser: 'This is a demo: no scan is started. In VigieAD, the server\'s agent picks up the request in less than 5 minutes.',
      telecharger: 'This file is not part of the demo.', lien: 'Link copied. It points to this folder in the demo.', lienKo: 'Link to this folder:',
      fermer: 'Close', enregistrer: 'Download', rapport: 'Interactive report', csv: 'CSV export', lignes: 'rows',
      complet: 'The demo shows the export of the full list. In VigieAD, the export follows the filters of the page.', completFichiers: 'The demo shows the report of all servers. In VigieAD, you can pick one server.', copie: 'Copy',
      suivant: 'Next', precedent: 'Back', fin: 'Finish', passer: 'Close the tour', chargement: 'Loading…', erreur: 'The demo files could not be loaded.',
      titre: 'Interactive demo', connexion: 'Demo: any button on this page signs you in as the fictional administrator Alex Morgan. No password is needed or requested.'
    },
    fr: {
      demo: 'Démo interactive', fictif: 'Données fictives (Contoso, Fabrikam). Rien n\'est enregistré ni envoyé.', visite: 'Visite guidée', depot: 'Source sur GitHub',
      post: 'Ceci est une démo : rien n\'est enregistré ni envoyé. Dans VigieAD, ce bouton agirait sur votre propre configuration.',
      actualiser: 'Ceci est une démo : aucun scan n\'est lancé. Dans VigieAD, l\'agent du serveur prend la demande en charge en moins de 5 minutes.',
      telecharger: 'Ce fichier ne fait pas partie de la démo.', lien: 'Lien copié. Il ouvre ce dossier dans la démo.', lienKo: 'Lien vers ce dossier :',
      fermer: 'Fermer', enregistrer: 'Télécharger', rapport: 'Rapport interactif', csv: 'Export CSV', lignes: 'lignes',
      complet: 'La démo montre l\'export de la liste complète. Dans VigieAD, l\'export suit les filtres de la page.', completFichiers: 'La démo montre le rapport de tous les serveurs. Dans VigieAD, vous pouvez choisir un serveur.', copie: 'Copier',
      suivant: 'Suivant', precedent: 'Retour', fin: 'Terminer', passer: 'Fermer la visite', chargement: 'Chargement…', erreur: 'Les fichiers de la démo n\'ont pas pu être chargés.',
      titre: 'Démo interactive', connexion: 'Démo : chaque bouton de cette page vous connecte en tant qu\'Alex Morgan, administrateur fictif. Aucun mot de passe n\'est nécessaire ni demandé.'
    }
  };
  var VISITE = [
    ['/', '.compteurs', 'The dashboard', 'Two Active Directory domains, one Entra ID tenant and three file servers are audited every night. Every number and every chart slice is a link to the matching list.', 'Le tableau de bord', 'Deux domaines Active Directory, un locataire Entra ID et trois serveurs de fichiers sont audités chaque nuit. Chaque nombre et chaque part de graphique mène à la liste correspondante.'],
    ['/#section-anomalies', '#section-anomalies .graphes', 'Is it getting better?', 'Each audit adds one point per source. Hover a chart to read a day, or change the period and the step at the top of the page.', 'Est-ce que ça s\'améliore ?', 'Chaque audit ajoute un point par source. Survolez une courbe pour lire une journée, ou changez la période et le pas en haut de la page.'],
    ['/Anomalies', 'table.triable', 'What to fix first', 'All anomalies, most critical first, with the reasons in plain words. Filter by source or severity, sort by any column.', 'Quoi corriger en premier', 'Toutes les anomalies, les plus critiques d\'abord, avec leurs raisons en clair. Filtrez par source ou criticité, triez par n\'importe quelle colonne.'],
    ['/Utilisateurs?f=true&c=contoso.local&c=fabrikam.local&Etat=dormants', '#filtres', 'Users and computers', 'The full inventory, not only the anomalies. Here, the dormant accounts. Open "Details" on a row, or try the exports.', 'Utilisateurs et ordinateurs', 'Tout l\'inventaire, pas seulement les anomalies. Ici, les comptes dormants. Ouvrez « Détails » sur une ligne, ou essayez les exports.'],
    ['/EntraID', '.compteurs', 'Microsoft Entra ID', 'Missing or weak MFA, admin roles, guests and gaps with the on-premises directory. The audit is read-only.', 'Microsoft Entra ID', 'MFA absent ou faible, rôles d\'administration, invités et écarts avec l\'annuaire local. L\'audit se fait en lecture seule.'],
    ['/ServeursFichiers?f=true&c=srv-files01#tableau-ntfs', '.liste-ntfs', 'File server permissions', 'Click a folder: its problem, who has access, and the PowerShell commands to fix it. VigieAD never runs them itself.', 'Permissions des serveurs de fichiers', 'Cliquez sur un dossier : son problème, qui y a accès et les commandes PowerShell pour le corriger. VigieAD ne les exécute jamais.', '#tableau-ntfs'],
    ['/Configuration/ComptesUtilisateurs', 'main .carte', 'Your own rules', 'Thresholds, organizational units and points decide the severity. Everything is set in the application, no script to edit.', 'Vos propres règles', 'Les seuils, les unités d\'organisation et les points décident de la criticité. Tout se règle dans l\'application, sans script à modifier.'],
    ['/Journal', 'main table', 'Everything is logged', 'Sign-ins, changes, audits and exports are kept in the log, which can be sent to Graylog or another Syslog or GELF server.', 'Tout est journalisé', 'Connexions, modifications, audits et exports sont gardés dans le journal, qui peut être envoyé vers Graylog ou un autre serveur Syslog ou GELF.']
  ];
  var CONFIG = { '/': 'index', '/index': 'index', '/anomalies': 'anomalies', '/parc': 'parc', '/utilisateurs': 'utilisateurs', '/entraid': 'entraid', '/serveursfichiers': 'serveursfichiers', '/journal': 'journal' };
  var RENDU = { index: 'pageTableau', anomalies: 'pageAnomalies', parc: 'pageParc', utilisateurs: 'pageUtilisateurs', entraid: 'pageEntra', serveursfichiers: 'pageServeurs', journal: 'pageJournal' };
  var EXPORTS = {
    '/utilisateurs|html': 'users.html', '/parc|html': 'computers.html', '/entraid|html': 'entra-id.html', '/serveursfichiers|rapport': 'file-servers.html',
    '/utilisateurs|csv': 'utilisateurs', '/parc|csv': 'parc', '/entraid|csv': 'entra', '/anomalies|csv': 'anomalies', '/journal|csv': 'journal'
  };
  var app = document.getElementById('app'), route = '/', ecouteurs = [], etape = -1, connecte = true, retourFocus = null;
  function u(k) { return UI[D.langue][k]; }
  D.contenu = function () { return D.langues[D.langue]; };

  function decouper(r) { var h = r.indexOf('#'), a = h < 0 ? '' : r.slice(h + 1); r = h < 0 ? r : r.slice(0, h); var i = r.indexOf('?'); return { chemin: (i < 0 ? r : r.slice(0, i)) || '/', q: i < 0 ? '' : r.slice(i + 1), ancre: a }; }
  function cle(r) { var d = decouper(r); return d.chemin.replace(/(.)\/$/, '$1').toLowerCase(); }

  // ---------- Scripts d'origine : exécutés tels quels, avec une adresse et des requêtes simulées ----------
  function nettoyer() { ecouteurs.forEach(function (e) { document.removeEventListener(e[0], e[1], e[2]); }); ecouteurs = []; }
  var faux = new Proxy(document, { get: function (o, k) {
    if (k === 'addEventListener') return function (t, f, c) { ecouteurs.push([t, f, c]); document.addEventListener(t, f, c); };
    var v = o[k]; return typeof v === 'function' ? v.bind(o) : v;
  } });
  var fausseAdresse = { get href() { return HOTE + route; }, set href(v) { aller(v.replace(HOTE, '')); }, reload: function () { rendre(); } };
  var fausseHistoire = { replaceState: function (a, b, l) { route = l; ecrireAdresse(); majRetour(); } };
  function fauxFetch(url) {
    var q = new D.Params(decouper(url).q), h = q.un('handler') === 'Detail' ? D.fragmentDossier(q.un('id')) : null;
    if (h === null && /handler=Suivi/.test(url)) { var t = document.createElement('template'); t.innerHTML = D.contenu().pages['/configuration/audits'].main; h = t.content.querySelector('#suivi-audits').innerHTML; }
    return Promise.resolve({ ok: h !== null, status: h === null ? 404 : 200, redirected: false, text: function () { return Promise.resolve(h); } });
  }
  var fauxNavigateur = { get clipboard() { return { writeText: function (t) {
    if (t.indexOf(HOTE) === 0) t = lienReel(t.slice(HOTE.length));
    return navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject(new Error('presse-papiers indisponible'));
  } }; } };
  var fausseFenetre = new Proxy(window, { get: function (o, k) {
    if (k === 'location') return fausseAdresse; if (k === 'confirm') return function () { return true; }; if (k === 'prompt') return function (a, l) { note(u('lienKo') + ' ' + lienReel(String(l).replace(HOTE, ''))); };
    var v = o[k]; return typeof v === 'function' && !/^[A-Z]/.test(k) ? v.bind(o) : v;
  } });
  function lancer(nom) { D.scripts[nom](fausseFenetre, faux, fausseAdresse, fausseHistoire, fauxFetch, fauxNavigateur); }
  function lienReel(r) { return location.href.replace(/#.*/, '') + '#' + r; }

  // ---------- Adresse : dans le fragment, quand le navigateur l'autorise ----------
  var ecrite = null;
  function ecrireAdresse(ajouter) {
    ecrite = '#' + route;
    try { if (location.hash !== ecrite) history[ajouter ? 'pushState' : 'replaceState'](null, '', ecrite); } catch (e) { }
  }
  function lireAdresse() { var h = location.hash; return h.indexOf('#/') === 0 ? h.slice(1) : null; }
  window.addEventListener('popstate', function () { var r = lireAdresse(); if (r && r !== route) { route = r; rendre(true); } });
  window.addEventListener('hashchange', function () { var r = lireAdresse(); if (r && r !== route) { route = r; rendre(true); } });

  function aller(r) {
    if (r.charAt(0) === '?' || r.charAt(0) === '#') { var d = decouper(route); r = d.chemin + (r.charAt(0) === '#' ? (d.q ? '?' + d.q : '') : '') + r; }
    var q = new D.Params(decouper(r).q), h = q.un('handler');
    if (h) { exporter(cle(r) + '|' + h.toLowerCase()); return; }
    var memePage = cle(r) === cle(route), y = window.scrollY;
    if (!connecte && cle(r) !== '/connexion') connecte = true;
    route = r; ecrireAdresse(true); rendre();
    var a = decouper(r).ancre, e = a && document.getElementById(a);
    if (e) e.scrollIntoView(); else window.scrollTo(0, memePage ? y : 0);
  }

  // ---------- Rendu ----------
  function majRetour() { var i = app.querySelector('.langue input[name=retour]'); if (i) i.value = decouper(route).q ? route.replace(/#.*/, '') : decouper(route).chemin; }
  function rendre(remonter) {
    var c = D.contenu(), k = cle(route), nom = CONFIG[k], d = decouper(route), q = new D.Params(d.q), page;
    nettoyer(); document.body.classList.remove('menu-ouvert'); document.getElementById('demo-note').hidden = true;
    document.documentElement.lang = D.langue;
    if (nom) page = c.pages[nom];
    else if (!connecte || k === '/connexion') { connecte = false; page = c.pages.connexion; }
    else page = (q.un('id') && c.pages[k + '?id=' + q.un('id')]) || c.pages[k] || (route = '/', nom = 'index', c.pages.index);
    var ent = connecte ? c.entete : c.enteteConnexion;
    app.innerHTML = ent + '<div class="cadre">' + (connecte ? c.menu : '') + '<main class="contenu"></main></div>';
    var t = document.createElement('template'); t.innerHTML = page.main;
    var main = app.querySelector('main');
    main.appendChild(t.content);
    if (nom) D[RENDU[nom]](main, q);
    app.querySelectorAll('nav.menu a').forEach(function (a) {
      var h = a.getAttribute('href').toLowerCase(), k2 = nom === 'index' ? '/' : k, crit = /^\/configuration\/(criticite|comptesutilisateurs)/;
      a.className = h === k2 || (h !== '/' && k2.indexOf(h + '/') === 0) || (h === '/configuration/comptesutilisateurs' && crit.test(k2)) ? 'actif' : '';
    });
    majRetour();
    if (!connecte) main.querySelectorAll('input:not([type=hidden])').forEach(function (i) { i.disabled = true; }); // aucun mot de passe à saisir dans une démo
    if (!connecte) main.insertAdjacentHTML('afterbegin', '<div class="alerte info demo-connexion">' + E(u('connexion')) + '</div>');
    // Ouvrir dans un nouvel onglet doit rester possible : les liens internes portent l'adresse de la démo.
    app.querySelectorAll('a[href]').forEach(function (a) { var h = a.getAttribute('href'); if (h.charAt(0) === '/') a.setAttribute('href', '#' + h); else if (h.charAt(0) === '?') a.setAttribute('href', '#' + d.chemin + h); });
    document.title = page.titre.replace(/VigieAD$/, 'VigieAD (' + u('titre') + ')');
    if (D.essai) return; // comparaison avec l'application : rendu seul
    lancer('site'); if (nom === 'serveursfichiers') lancer('serveursFichiers');
    if (remonter) window.scrollTo(0, 0);
  }

  // ---------- Liens et formulaires ----------
  function lienInterne(a) {
    var h = a.getAttribute('href') || '';
    if (h.indexOf('#/') === 0) return h.slice(1);
    if (h.charAt(0) === '/' || h.charAt(0) === '?') return h;
    return null;
  }
  window.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('#app a[href]');
    if (!a || e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey) return;
    var h = lienInterne(a);
    if (h !== null) { e.preventDefault(); aller(h); return; }
    h = a.getAttribute('href');
    if (h.charAt(0) === '#') { e.preventDefault(); var c = document.getElementById(h.slice(1)); if (c) { if (c.tagName === 'DETAILS') c.open = true; c.scrollIntoView(); } }
  });
  function soumettre(f, bouton) {
    if ((f.getAttribute('method') || 'get').toLowerCase() === 'get') {
      var d = new FormData(f), qs = []; d.forEach(function (v, k) { if (typeof v === 'string') qs.push([k, v]); });
      if (bouton && bouton.name) qs.push([bouton.name, bouton.value]);
      aller(D.adresse(decouper(route).chemin, qs)); return;
    }
    var act = f.getAttribute('action') || '';
    if (f.classList.contains('langue')) { changerLangue(bouton ? bouton.value : D.langue); return; }
    if (/^\/Deconnexion/i.test(act)) { connecte = false; route = '/Connexion'; ecrireAdresse(true); rendre(true); return; }
    if (!connecte) { connecte = true; aller('/'); return; }
    note(u(/handler=Actualiser/.test(act) && cle(route) === '/serveursfichiers' ? 'actualiser' : 'post'));
  }
  // Certains cadres intégrés bloquent l'envoi des formulaires : le clic sur le bouton suffit (Entrée produit aussi un clic).
  window.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('#app button, #app input[type=submit]');
    if (!b || e.defaultPrevented || b.type !== 'submit' || !b.form) return;
    e.preventDefault();
    if (b.formNoValidate || b.form.noValidate || b.form.reportValidity()) soumettre(b.form, b);
  });
  window.addEventListener('submit', function (e) { if (e.defaultPrevented) return; e.preventDefault(); if (app.contains(e.target)) soumettre(e.target, e.submitter); });
  HTMLFormElement.prototype.submit = function () { if (app.contains(this)) soumettre(this, null); };

  function charger(f, ok) { var s = document.createElement('script'); s.src = f; s.onload = ok; s.onerror = function () { app.textContent = u('erreur'); }; document.head.appendChild(s); }
  function changerLangue(l) {
    if (l !== 'fr') l = 'en';
    var suite = function () { D.langue = l; try { localStorage.setItem('vigiead-demo-langue', l); } catch (e) { } barre(); fermerFenetre(); rendre(); if (etape >= 0) montrerEtape(false); };
    if (D.langues[l]) suite(); else charger('assets/' + l + '.js', suite);
  }

  // ---------- Message bref, exports ----------
  var minuterie;
  function note(t) {
    var n = document.getElementById('demo-note'); n.textContent = t; n.hidden = false;
    clearTimeout(minuterie); minuterie = setTimeout(function () { n.hidden = true; }, 6500);
  }
  function exporter(k) {
    var f = EXPORTS[k]; if (!f) { note(u('telecharger')); return; }
    var csv = !/\.html$/.test(f), w = document.getElementById('demo-fenetre'), chemin = 'reports/' + D.langue + '/' + f, texte = csv ? D.contenu().csv[f] : null, nom = csv ? 'vigiead-demo-' + f + '.csv' : 'vigiead-demo-' + f;
    w.querySelector('h2').textContent = csv ? u('csv') : u('rapport');
    w.querySelector('.demo-aide').textContent = u(k.indexOf('/serveursfichiers') === 0 ? 'completFichiers' : 'complet');
    var c = w.querySelector('.demo-corps'), t = w.querySelector('.demo-telecharger'); c.textContent = '';
    if (csv) {
      var l = lireCsv(texte), tb = document.createElement('table'); tb.className = 'compact';
      l.forEach(function (r, i) { var tr = tb.insertRow(); r.forEach(function (v) { var x = document.createElement(i ? 'td' : 'th'); x.textContent = v; tr.appendChild(x); }); });
      w.querySelector('h2').textContent += ' · ' + (l.length - 1) + ' ' + u('lignes'); c.appendChild(tb);
      t.href = URL.createObjectURL(new Blob(['\ufeff' + texte], { type: 'text/csv' }));
    } else { var fr = document.createElement('iframe'); fr.src = chemin; fr.title = u('rapport'); c.appendChild(fr); t.href = chemin; }
    t.download = nom; t.textContent = u('enregistrer'); t.hidden = window.self !== window.top; // le téléchargement est bloqué dans une page intégrée
    w.querySelector('.demo-fermer').textContent = u('fermer');
    retourFocus = document.activeElement; w.hidden = false; w.querySelector('.demo-fermer').focus();
  }
  function fermerFenetre() { var w = document.getElementById('demo-fenetre'); if (w.hidden) return; w.hidden = true; w.querySelector('.demo-corps').textContent = ''; if (retourFocus && retourFocus.isConnected) retourFocus.focus(); }
  function lireCsv(t) {
    var l = [], r = [], v = '', g = false;
    for (var i = 0; i < t.length; i++) {
      var c = t.charAt(i);
      if (g) { if (c === '"') { if (t.charAt(i + 1) === '"') { v += '"'; i++; } else g = false; } else v += c; }
      else if (c === '"') g = true; else if (c === ';') { r.push(v); v = ''; } else if (c === '\n') { r.push(v.replace(/\r$/, '')); l.push(r); r = []; v = ''; } else if (c !== '\r') v += c;
    }
    if (v || r.length) { r.push(v); l.push(r); }
    return l;
  }

  // ---------- Bandeau et visite guidée ----------
  function barre() {
    var b = document.getElementById('demo-barre');
    b.innerHTML = '<strong>' + E(u('demo')) + '</strong><span>' + E(u('fictif')) + '</span><span class="demo-actions"><button type="button" data-visite>' + E(u('visite')) + '</button><a href="https://github.com/Virgile-sys/VigieAD" target="_blank" rel="noopener noreferrer">' + E(u('depot')) + '</a></span>';
  }
  function effacerCible() { document.querySelectorAll('.demo-cible').forEach(function (x) { x.classList.remove('demo-cible'); }); }
  function montrerEtape(naviguer) {
    var v = document.getElementById('demo-visite'); effacerCible();
    if (etape < 0 || etape >= VISITE.length) { etape = -1; v.hidden = true; return; }
    var s = VISITE[etape], fr = D.langue === 'fr';
    if (naviguer) aller(s[0]);
    v.innerHTML = '<p class="demo-etape">' + (etape + 1) + ' / ' + VISITE.length + '</p><h2>' + E(s[fr ? 4 : 2]) + '</h2><p>' + E(s[fr ? 5 : 3]) + '</p><div class="demo-boutons"><button type="button" class="lien" data-fin>' + E(u('passer')) + '</button>' +
      (etape ? '<button type="button" class="secondaire" data-pas="-1">' + E(u('precedent')) + '</button>' : '') + '<button type="button" data-pas="1">' + E(u(etape === VISITE.length - 1 ? 'fin' : 'suivant')) + '</button></div>';
    v.hidden = false;
    var c = app.querySelector(s[1]);
    if (c) { c.classList.add('demo-cible'); if (naviguer) { var y = (s[6] ? app.querySelector(s[6]) : c).getBoundingClientRect().top + window.scrollY - (s[6] ? 10 : 90); window.scrollTo(0, Math.max(0, y)); } }
    if (naviguer) v.querySelector('[data-pas="1"]').focus({ preventScroll: true });
  }
  window.addEventListener('click', function (e) {
    var t = e.target.closest && e.target.closest('[data-visite], [data-pas], [data-fin], .demo-fermer');
    if (!t) return;
    if (t.hasAttribute('data-visite')) { etape = 0; montrerEtape(true); }
    else if (t.hasAttribute('data-pas')) { etape += +t.getAttribute('data-pas'); montrerEtape(true); }
    else if (t.hasAttribute('data-fin')) { etape = -1; montrerEtape(); }
    else fermerFenetre();
  });
  window.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !document.getElementById('demo-fenetre').hidden) { e.stopImmediatePropagation(); fermerFenetre(); } }, true);

  // ---------- Démarrage : anglais par défaut, français au choix ----------
  document.documentElement.classList.add('js');
  var l = (/[?&]lang=(fr|en)\b/.exec(location.search) || [])[1];
  try { l = l || localStorage.getItem('vigiead-demo-langue'); } catch (e) { }
  route = lireAdresse() || '/';
  D.aller = aller;
  changerLangue(l === 'fr' ? 'fr' : 'en');
})();
