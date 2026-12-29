// VigieAD, démo interactive : fonctions communes (textes, paramètres d'adresse, formats, tris).
// Les règles reprennent celles des pages de l'application ; l'outil de vérification compare les deux rendus.
(function () {
  'use strict';
  var D = window.DEMO = window.DEMO || { langues: {} };
  D.langue = 'en';
  var ACCENTS = { ELEVE: 'ÉLEVÉ', A_NETTOYER: 'À NETTOYER' }; // codes enregistrés sans accent, comme dans Traducteur.cs
  D.T = function (fr) { return D.langue === 'fr' ? ACCENTS[fr] || fr : (D.donnees.textes[fr] || fr); };
  D.F = function (fr) { var a = arguments; return D.T(fr).replace(/\{(\d+)\}/g, function (_, i) { return a[+i + 1]; }); };
  D.E = function (s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); };

  // Paramètres d'adresse : liste de couples, noms sans casse, valeur vide = absente (comme ASP.NET).
  function Params(chaine) {
    this.l = [];
    var self = this;
    (chaine || '').replace(/^\?/, '').split('&').forEach(function (p) {
      if (!p) return;
      var i = p.indexOf('='), dec = function (x) { try { return decodeURIComponent(x.replace(/\+/g, ' ')); } catch (e) { return x; } };
      self.l.push([dec(i < 0 ? p : p.slice(0, i)), i < 0 ? '' : dec(p.slice(i + 1))]);
    });
  }
  Params.prototype.tous = function (n) { n = n.toLowerCase(); return this.l.filter(function (x) { return x[0].toLowerCase() === n && x[1] !== ''; }).map(function (x) { return x[1]; }); };
  Params.prototype.un = function (n) { var v = this.tous(n); return v.length ? v[0] : null; };
  Params.prototype.vrai = function (n) { return String(this.un(n)).toLowerCase() === 'true'; };
  Params.prototype.nombre = function (n, defaut) { var v = this.un(n); return v !== null && /^-?\d+$/.test(v) ? parseInt(v, 10) : defaut; };
  D.Params = Params;
  D.adresse = function (page, couples) {
    return page + '?' + couples.map(function (c) { return encodeURIComponent(c[0]) + '=' + encodeURIComponent(c[1]); }).join('&');
  };

  // Comparaisons : ordinale sans casse, ou selon la langue (comme les pages d'origine).
  D.ord = function (a, b) { a = a.toUpperCase(); b = b.toUpperCase(); return a < b ? -1 : a > b ? 1 : 0; };
  D.num = function (a, b) { return a - b; };
  D.cult = function (a, b) { return (D.collateurs[D.langue] = D.collateurs[D.langue] || new Intl.Collator(D.langue)).compare(a, b); };
  D.cultSansCasse = function (a, b) { return D.cult(a.toLowerCase(), b.toLowerCase()); };
  D.collateurs = {};
  // criteres : [cle, comparateur, decroissant]
  D.trier = function (liste, criteres) {
    return liste.map(function (x) { return [x, criteres.map(function (c) { return c[0](x); })]; }).sort(function (a, b) {
      for (var i = 0; i < criteres.length; i++) { var r = criteres[i][1](a[1][i], b[1][i]); if (r) return criteres[i][2] ? -r : r; }
      return 0;
    }).map(function (x) { return x[0]; });
  };
  D.contient = function (v, r) { return v != null && String(v).toUpperCase().indexOf(r.toUpperCase()) >= 0; };
  D.distincts = function (l) { return l.filter(function (x, i) { return l.indexOf(x) === i; }); };
  // Choix parmi une liste connue, sans casse, dans l'ordre demandé.
  D.choix = function (demandes, connus) {
    var vus = {};
    return demandes.filter(function (x) {
      var k = x.toUpperCase();
      if (vus[k] || !connus.some(function (y) { return y.toUpperCase() === k; })) return false;
      return vus[k] = true;
    });
  };
  D.dans = function (l, x) { x = x.toUpperCase(); return l.some(function (y) { return y.toUpperCase() === x; }); };

  // Format « 0.# » de .NET : 15 chiffres significatifs, demi vers le haut.
  D.dec1 = function (v) {
    var s = Number(v.toPrecision(15)), n = s < 0, t = Math.abs(s).toFixed(12), i = t.indexOf('.');
    var ent = parseInt(t.slice(0, i), 10) * 10 + parseInt(t.charAt(i + 1), 10) + (t.charCodeAt(i + 2) >= 53 ? 1 : 0);
    var r = Math.floor(ent / 10) + (ent % 10 ? '.' + ent % 10 : '');
    return (n && ent ? '-' : '') + r;
  };
  D.pct = function (v) { var s = D.dec1(v); return D.langue === 'fr' ? s.replace('.', ',') : s; };

  D.CRITS = ['CRITIQUE', 'ELEVE', 'MOYEN', 'A_NETTOYER', 'FAIBLE', 'INFO'];
  D.ANOMALIES = D.CRITS.slice(0, 4);
  D.estAnomalie = function (c) { return D.ANOMALIES.indexOf(c) >= 0; };
  D.rang = function (c) { var i = D.CRITS.indexOf(c); return i < 0 ? 0 : 6 - i; };
  D.dormant = function (x) { return x.a && ['Inactif', 'Obsolete', 'Jamais utilise'].indexOf(x.s) >= 0; };
})();
