// Scripts d'origine de VigieAD, sans modification : chacun est placé dans une fonction qui reçoit l'adresse simulée de la démo.
DEMO.scripts = {};
DEMO.scripts.site = function (window, document, location, history, fetch, navigator) {
// Aucun script en ligne (CSP stricte) : les confirmations passent par data-confirmer.
document.addEventListener('submit', function (e) {
    var btn = e.submitter;
    var msg = (btn && btn.getAttribute('data-confirmer')) || e.target.getAttribute('data-confirmer');
    if (msg && !window.confirm(msg)) { e.preventDefault(); }
});

// Listes de filtres : envoi automatique du formulaire au changement.
document.addEventListener('change', function (e) {
    if (e.target.classList && e.target.classList.contains('auto-envoi')) e.target.form.submit();
});

// Courbes : reticule + infobulle listant toutes les series a la date survolee (texte uniquement, jamais de HTML).
document.querySelectorAll('.graphe').forEach(function (g) {
    var svg = g.querySelector('svg'), zone = g.querySelector('.zone'), ret = g.querySelector('.reticule'), bulle = g.querySelector('.infobulle');
    if (!svg || !zone) return;
    var dates = (g.getAttribute('data-dates') || '').split('|');
    var series = Array.prototype.map.call(g.querySelectorAll('.trace'), function (t) {
        return { nom: t.getAttribute('data-nom'), valeurs: (t.getAttribute('data-valeurs') || '').split('|'), classe: Array.prototype.filter.call(t.classList, function (c) { return c !== 'trace'; }).join(' ') };
    });
    var l = parseFloat(zone.getAttribute('data-l')), w = parseFloat(zone.getAttribute('data-w')), n = parseInt(zone.getAttribute('data-n'), 10);
    function masquer() { ret.style.visibility = 'hidden'; bulle.hidden = true; }
    zone.addEventListener('pointerleave', masquer);
    zone.addEventListener('pointermove', function (ev) {
        var pt = svg.createSVGPoint(); pt.x = ev.clientX; pt.y = ev.clientY;
        var p = pt.matrixTransform(svg.getScreenCTM().inverse());
        var i = n <= 1 ? 0 : Math.round((p.x - l) / w * (n - 1));
        i = Math.max(0, Math.min(n - 1, i));
        var x = n <= 1 ? l + w / 2 : l + w * i / (n - 1);
        ret.setAttribute('x1', x); ret.setAttribute('x2', x); ret.style.visibility = 'visible';
        while (bulle.firstChild) bulle.removeChild(bulle.firstChild);
        var titre = document.createElement('strong'); titre.textContent = dates[i]; bulle.appendChild(titre);
        series.forEach(function (s) {
            var ligne = document.createElement('div');
            var pastille = document.createElement('i'); pastille.className = 'pastille ' + s.classe; ligne.appendChild(pastille);
            var v = document.createElement('b'); v.textContent = s.valeurs[i] === '' ? '–' : s.valeurs[i]; ligne.appendChild(v);
            ligne.appendChild(document.createTextNode(' ' + s.nom));
            bulle.appendChild(ligne);
        });
        bulle.hidden = false;
        var r = g.getBoundingClientRect(), px = ev.clientX - r.left;
        bulle.style.left = (px + 12 + bulle.offsetWidth > r.width ? px - 12 - bulle.offsetWidth : px + 12) + 'px';
        bulle.style.top = (ev.clientY - r.top - 10) + 'px';
    });
});

// Boutons « Copier » : copie le texte de l'element designe par data-cible.
document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('button.copier');
    if (!b) return;
    var cible = document.getElementById(b.getAttribute('data-cible'));
    if (!cible) return;
    var avant = b.getAttribute('data-avant') || b.textContent; b.setAttribute('data-avant', avant);
    function afficher(t) { b.textContent = t; setTimeout(function () { b.textContent = avant; }, 2500); }
    // Repli sans presse-papiers (navigateur ancien, page non HTTPS) : le texte est selectionne pour Ctrl+C. Seul le pre est selectionne, jamais la marge des numeros.
    function selectionner() {
        var r = document.createRange(); r.selectNodeContents(cible);
        var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r);
        var ok = false; try { ok = document.execCommand('copy'); } catch (x) { }
        afficher(ok ? (b.getAttribute('data-ok') || 'OK') : (b.getAttribute('data-ctrlc') || 'Ctrl+C'));
    }
    if (!navigator.clipboard) { selectionner(); return; }
    navigator.clipboard.writeText(cible.textContent).then(function () { afficher(b.getAttribute('data-ok') || 'OK'); }, selectionner);
});

// Tableau de bord : memorise l'etat ouvert/ferme de chaque section repliable (stockage local du navigateur).
document.querySelectorAll('details.section[id]').forEach(function (d) {
    var cle = 'section:' + d.id;
    try { var v = localStorage.getItem(cle); if (v === 'ferme') d.open = false; else if (v === 'ouvert') d.open = true; } catch (e) { }
    d.addEventListener('toggle', function () { try { localStorage.setItem(cle, d.open ? 'ouvert' : 'ferme'); } catch (e) { } });
});

// Bouton « Actualiser » : recharge un fragment de page (meme origine) et le remplace, en gardant les details ouverts.
document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('button[data-actualiser]');
    if (!b) return;
    var cible = document.getElementById(b.getAttribute('data-cible'));
    var url = b.getAttribute('data-actualiser');
    if (!cible || !url || url.charAt(0) !== '/') return;
    var ouverts = Array.prototype.map.call(cible.querySelectorAll('details[open][data-id]'), function (d) { return d.getAttribute('data-id'); });
    b.disabled = true;
    fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'text/html' } })
        .then(function (r) { if (!r.ok || r.redirected) throw new Error(r.status); return r.text(); })
        .then(function (html) {
            var doc = new DOMParser().parseFromString(html, 'text/html');
            cible.replaceChildren.apply(cible, Array.prototype.slice.call(doc.body.childNodes));
            ouverts.forEach(function (id) { var d = cible.querySelector('details[data-id="' + CSS.escape(id) + '"]'); if (d) d.open = true; });
        })
        .catch(function () { window.location.reload(); })
        .finally(function () { b.disabled = false; });
});

// Criticites : boutons d'OU relevees. Un clic ajoute l'OU a la liste choisie (et la retire des autres listes de la ligne) ;
// un second clic la retire. L'etat des boutons suit le contenu des listes (texte insere comme valeur, jamais comme HTML).
(function () {
    var boutons = Array.prototype.slice.call(document.querySelectorAll('button[data-ajouter-ou]'));
    if (!boutons.length) return;
    function lignes(zone) { return zone.value.split('\n').map(function (l) { return l.trim(); }).filter(function (l) { return l; }); }
    function contient(zone, ou) { return lignes(zone).some(function (l) { return l.toLowerCase() === ou.toLowerCase(); }); }
    function retirer(zone, ou) { zone.value = lignes(zone).filter(function (l) { return l.toLowerCase() !== ou.toLowerCase(); }).join('\n'); }
    function ajouter(zone, ou) { if (!contient(zone, ou)) zone.value = lignes(zone).concat([ou]).join('\n'); }
    function rafraichir() {
        boutons.forEach(function (b) {
            var zone = document.getElementById(b.getAttribute('data-cible'));
            var on = !!zone && contient(zone, b.getAttribute('data-ajouter-ou'));
            b.classList.toggle('choisi', on);
            b.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
    }
    boutons.forEach(function (b) {
        b.addEventListener('click', function () {
            var ou = b.getAttribute('data-ajouter-ou');
            var zone = document.getElementById(b.getAttribute('data-cible'));
            if (!zone || !ou) return;
            if (contient(zone, ou)) retirer(zone, ou);
            else {
                ajouter(zone, ou);
                var ligne = b.closest('tr');
                if (ligne) ligne.querySelectorAll('button[data-ajouter-ou]').forEach(function (autre) {
                    if (autre === b) return;
                    var z = document.getElementById(autre.getAttribute('data-cible'));
                    if (z && z !== zone) retirer(z, ou);
                });
            }
            rafraichir();
        });
    });
    document.querySelectorAll('textarea[id^="ous-"]').forEach(function (z) { z.addEventListener('input', rafraichir); });
    rafraichir();
})();

// Petits ecrans : le menu est replie, le bouton du bandeau l'ouvre ou le ferme (Echap le ferme).
(function () {
    var b = document.querySelector('button[data-menu]');
    if (!b) return;
    function basculer(ouvrir) { document.body.classList.toggle('menu-ouvert', ouvrir); b.setAttribute('aria-expanded', ouvrir ? 'true' : 'false'); }
    b.addEventListener('click', function () { basculer(!document.body.classList.contains('menu-ouvert')); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && document.body.classList.contains('menu-ouvert')) { basculer(false); b.focus(); } });
})();

// Listes : un seul panneau « Details » ouvert a la fois ; clic ailleurs ou Echap pour le refermer.
(function () {
    function fermer(sauf) {
        document.querySelectorAll('details.fiche[open]').forEach(function (d) { if (d !== sauf) d.open = false; });
    }
    document.addEventListener('toggle', function (e) {
        var d = e.target;
        if (d.matches && d.matches('details.fiche') && d.open) fermer(d);
    }, true);
    document.addEventListener('click', function (e) {
        if (!e.target.closest || !e.target.closest('details.fiche')) fermer(null);
    });
    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Escape') return;
        var ouvert = document.querySelector('details.fiche[open]');
        if (ouvert) { ouvert.open = false; ouvert.querySelector('summary').focus(); }
    });
})();

// Tableaux triables sans rechargement (pages de formulaire : le tri ne perd pas les saisies non enregistrees).
// En-tete <th data-tri="texte|nombre"> ; une cellule peut porter data-valeur (cle de tri). Premier clic croissant, second decroissant.
(function () {
    document.querySelectorAll('table.tri-local').forEach(function (table) {
        var corps = table.tBodies[0]; if (!corps) return;
        var entetes = table.tHead.rows[0].cells;
        Array.prototype.forEach.call(entetes, function (th, i) {
            var mode = th.getAttribute('data-tri'); if (!mode) return;
            var b = document.createElement('button');
            b.type = 'button'; b.className = 'tri'; b.textContent = th.textContent; th.textContent = ''; th.appendChild(b);
            th.setAttribute('aria-sort', 'none');
            b.addEventListener('click', function () {
                var croissant = th.getAttribute('aria-sort') !== 'ascending';
                Array.prototype.forEach.call(entetes, function (x) { if (x.hasAttribute('aria-sort')) x.setAttribute('aria-sort', 'none'); });
                th.setAttribute('aria-sort', croissant ? 'ascending' : 'descending');
                function cle(tr) { var td = tr.cells[i]; return td ? (td.getAttribute('data-valeur') || td.textContent).trim() : ''; }
                var lignes = Array.prototype.slice.call(corps.rows);
                lignes.sort(function (a, b2) {
                    var x = cle(a), y = cle(b2), r;
                    if (mode === 'nombre') r = (parseFloat(x) || 0) - (parseFloat(y) || 0);
                    else r = x.localeCompare(y, undefined, { sensitivity: 'base', numeric: true });
                    return croissant ? r : -r;
                });
                lignes.forEach(function (tr) { corps.appendChild(tr); });
            });
        });
    });
})();

// Option dependante : affichee seulement si la case dont elle depend est cochee (sans JavaScript : toujours affichee).
(function () {
    // Champ grise (et ignore) quand une case est cochee : ex. chemins des serveurs en mode partages automatiques.
    document.querySelectorAll('[data-griser]').forEach(function (bloc) {
        var maitre = document.getElementById(bloc.getAttribute('data-griser')); if (!maitre) return;
        function maj() { bloc.classList.toggle('grise', maitre.checked); bloc.querySelectorAll('textarea, input').forEach(function (c) { c.readOnly = maitre.checked; }); }
        maitre.addEventListener('change', maj); maj();
    });
    document.querySelectorAll('.option-dependante[data-depend]').forEach(function (bloc) {
        var maitre = document.getElementById(bloc.getAttribute('data-depend')); if (!maitre) return;
        function maj() { bloc.classList.toggle('masquee', !maitre.checked); }
        maitre.addEventListener('change', maj); maj();
    });
})();

// Criticite ordinateurs : colonne « Resultat » recalculee pendant la saisie (memes regles que l'audit : paliers 60/45/15 + plancher).
(function () {
    var rang = { '': 0, FAIBLE: 1, MOYEN: 2, ELEVE: 3, CRITIQUE: 4 };
    function palier(s) { return s >= 60 ? 'CRITIQUE' : s >= 45 ? 'ELEVE' : s >= 15 ? 'MOYEN' : 'FAIBLE'; }
    function lire(tr) {
        return { points: Math.max(0, parseInt(tr.querySelector('input[type=number]').value, 10) || 0), plancher: tr.querySelector('select').value };
    }
    function evaluer(sys, bl, avecCle) {
        var score = sys.points, crit;
        if (!avecCle) score += bl.points;
        score = Math.min(score, 100);
        crit = palier(score);
        [sys.plancher, avecCle ? '' : bl.plancher].forEach(function (m) { if (rang[m] > rang[crit]) crit = m; });
        return { score: score, crit: crit };
    }
    function maj(table) {
        var blTr = table.querySelector('tr[data-regle=bitlocker]'); if (!blTr) return;
        var bl = lire(blTr);
        table.querySelectorAll('tr[data-regle=systeme]').forEach(function (tr) {
            var sys = lire(tr), cell = tr.querySelector('td.resultat-regle'); if (!cell) return;
            [['.r-avec', true], ['.r-sans', false]].forEach(function (x) {
                var e = evaluer(sys, bl, x[1]), span = cell.querySelector(x[0]); if (!span) return;
                span.querySelector('b').textContent = e.score;
                var badge = span.querySelector('.badge'); badge.className = 'badge crit-' + e.crit; badge.textContent = e.crit;
            });
        });
    }
    document.querySelectorAll('table.regles').forEach(function (table) {
        if (!table.querySelector('td.resultat-regle')) return;
        table.addEventListener('input', function () { maj(table); });
        table.addEventListener('change', function () { maj(table); });
    });
})();

// Audit en cours : la page Audits se met a jour toute seule (fragment) tant qu'un element data-auto-actualiser est present.
(function () {
    var minuterie = null;
    function planifier() {
        clearTimeout(minuterie);
        var auto = document.querySelector('#suivi-audits [data-auto-actualiser]'); if (!auto) return;
        var liste = auto; liste.scrollTop = liste.scrollHeight;
        var delai = Math.max(1000, parseInt(auto.getAttribute('data-auto-actualiser'), 10) || 2000);
        minuterie = setTimeout(function () {
            var b = document.querySelector('#suivi-audits button[data-actualiser]');
            if (b && !document.hidden) b.click(); else planifier();
        }, delai);
    }
    var cible = document.getElementById('suivi-audits'); if (!cible) return;
    new MutationObserver(planifier).observe(cible, { childList: true });
    planifier();
})();

// Actualisation de serveur en attente : la page se recharge seule (toutes les 30 s) jusqu'a la fin du scan.
(function () {
    var z = document.querySelector('[data-recharger]'); if (!z) return;
    var s = Math.max(10, parseInt(z.getAttribute('data-recharger'), 10) || 30);
    function recharger() { if (!document.hidden && !document.querySelector('details.fiche[open]')) location.reload(); else setTimeout(recharger, 5000); }
    setTimeout(recharger, s * 1000);
})();

// Messagerie : instructions du mode choisi affichees des le changement, adresse saisie reportee dans les commandes (texte seulement).
(function () {
    var radios = document.querySelectorAll('input[type=radio][name="Form.Mode"]');
    if (!radios.length) return;
    var smtp = document.querySelector('[data-details-smtp]');
    function mode() { var r = document.querySelector('input[type=radio][name="Form.Mode"]:checked'); return r ? r.value : ''; }
    function appliquer() {
        var m = mode();
        document.querySelectorAll('[data-pour-mode]').forEach(function (e) { e.hidden = e.getAttribute('data-pour-mode') !== m; });
        if (smtp) smtp.open = m === 'Smtp';
    }
    radios.forEach(function (r) { r.addEventListener('change', appliquer); });
    var champ = document.getElementById('Form_Expediteur');
    if (champ) champ.addEventListener('input', function () {
        var v = champ.value.trim();
        document.querySelectorAll('pre[data-modele]').forEach(function (p) {
            p.textContent = p.getAttribute('data-modele').split(p.getAttribute('data-repere')).join(v || p.getAttribute('data-vide') || '');
        });
        document.querySelectorAll('[data-boite-texte]').forEach(function (e) { if (v) e.textContent = v; });
        // Adresse differente de la boite validee : les methodes d'autorisation se rouvrent.
        document.querySelectorAll('details[data-boite-validee]').forEach(function (d) { if (v && v.toLowerCase() !== d.getAttribute('data-boite-validee').toLowerCase()) d.open = true; });
    });
})();

// Blocs de commandes : numeros de ligne dans une marge a part (aria-hidden, non selectionnable), jamais dans le texte copie.
(function () {
    function numeroter(pre) {
        var marge = pre.previousElementSibling;
        var n = (pre.textContent.replace(/\n$/, '').match(/\n/g) || []).length + 1;
        var t = [];
        for (var i = 1; i <= n; i++) t.push(i);
        marge.textContent = t.join('\n');
    }
    document.querySelectorAll('pre.code.bloc').forEach(function (pre) {
        var cadre = document.createElement('div'); cadre.className = 'code-numerote';
        var marge = document.createElement('div'); marge.className = 'numeros'; marge.setAttribute('aria-hidden', 'true');
        pre.parentNode.insertBefore(cadre, pre);
        cadre.appendChild(marge); cadre.appendChild(pre);
        numeroter(pre);
        new MutationObserver(function () { numeroter(pre); }).observe(pre, { childList: true, characterData: true, subtree: true });
    });
})();

// Export logs : champs affiches selon le mode d'envoi ; port par defaut propose seulement s'il n'a pas ete change.
(function () {
    document.querySelectorAll('form[data-export-logs]').forEach(function (f) {
        var sel = f.querySelector('[data-transport]'), port = f.querySelector('input[data-port]');
        if (!sel) return;
        var avant = sel.selectedOptions[0];
        function maj() {
            var o = sel.selectedOptions[0], chiffre = o.getAttribute('data-chiffre') === '1';
            f.querySelectorAll('[data-si-chiffre]').forEach(function (x) { x.hidden = !chiffre; });
            f.querySelectorAll('[data-si-clair]').forEach(function (x) { x.hidden = chiffre; });
            f.querySelectorAll('[data-si-https]').forEach(function (x) { x.hidden = o.value !== 'https'; });
        }
        sel.addEventListener('change', function () {
            var o = sel.selectedOptions[0];
            if (port && avant && port.value === avant.getAttribute('data-port')) port.value = o.getAttribute('data-port');
            avant = o;
            maj();
        });
        maj();
    });
})();

};
DEMO.scripts.serveursFichiers = function (window, document, location, history, fetch, navigator) {
// Serveurs de fichiers : panneau de detail a droite (ouvert au clic sur un dossier, ferme par la croix ou Echap),
// lien direct (?d=...), fleches haut/bas pour passer d'un dossier a l'autre, membres des groupes au survol.
// Liste des serveurs : un clic sur la ligne suit le lien du serveur (hors boutons).
document.addEventListener('click', function (e) {
    var tr = e.target.closest && e.target.closest('tr.ligne-serveur');
    if (!tr || e.target.closest('a, button, form, input, select') || e.button !== 0) return;
    var l = tr.getAttribute('data-lien');
    if (l && l.charAt(0) === '/') window.location.href = l;
});

(function () {
    var panneau = document.getElementById('panneau-ntfs');
    if (!panneau) return;
    var table = document.querySelector('.table-ntfs');
    var dernier = null;

    function lignes() { return table ? Array.prototype.slice.call(table.querySelectorAll('tr.ligne-dossier')) : []; }
    function marquer(id) {
        lignes().forEach(function (l) { l.setAttribute('aria-selected', l.getAttribute('data-id') === id ? 'true' : 'false'); });
    }
    function adresse(id) {
        var u = new URL(window.location.href);
        if (id) u.searchParams.set('d', id); else u.searchParams.delete('d');
        try { history.replaceState(null, '', u.pathname + u.search + u.hash); } catch (e) { }
    }

    function ouvrir(id) {
        if (!/^[0-9a-f]{24}$/i.test(id)) return;
        var u = new URL(window.location.href);
        u.searchParams.delete('d');
        u.searchParams.set('handler', 'Detail');
        u.searchParams.set('id', id);
        u.hash = '';
        fetch(u.pathname + u.search, { credentials: 'same-origin', headers: { 'X-Requested-With': 'fetch' } })
            .then(function (r) { if (!r.ok || r.redirected) throw new Error(r.status); return r.text(); })
            .then(function (html) {
                masquerMembres();
                panneau.innerHTML = html;
                panneau.classList.add('ouvert');
                panneau.scrollTop = 0;
                marquer(id);
                adresse(id);
            })
            .catch(function () {
                panneau.innerHTML = '';
                var p = document.createElement('p');
                p.className = 'alerte erreur';
                p.textContent = panneau.getAttribute('data-erreur') || 'Error';
                panneau.appendChild(p);
                panneau.classList.add('ouvert');
            });
    }

    function fermer() {
        masquerMembres();
        panneau.classList.remove('ouvert');
        var id = courant();
        marquer(null);
        adresse(null);
        var l = id && table ? table.querySelector('tr.ligne-dossier[data-id="' + id + '"] a.chemin-ntfs') : null;
        if (l) l.focus();
    }

    function ouvert() { return panneau.classList.contains('ouvert'); }
    function courant() { var t = panneau.querySelector('.panneau-tete'); return t ? t.getAttribute('data-id') : null; }

    document.addEventListener('click', function (e) {
        if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey) return;
        var f = e.target.closest('[data-fermer]');
        if (f) { fermer(); return; }
        var cl = e.target.closest('[data-copier-lien]');
        if (cl) {
            var t = panneau.querySelector('.panneau-tete');
            var lien = new URL(t ? t.getAttribute('data-lien') : window.location.href, window.location.href).href;
            var avant = cl.textContent;
            var ok = function () { cl.textContent = cl.getAttribute('data-ok') || 'OK'; setTimeout(function () { cl.textContent = avant; }, 2500); };
            if (navigator.clipboard) navigator.clipboard.writeText(lien).then(ok, function () { window.prompt('', lien); });
            else window.prompt('', lien);
            return;
        }
        var a = e.target.closest('a[data-detail]');
        if (a) { e.preventDefault(); ouvrir(a.getAttribute('data-detail')); return; }
        var tr = e.target.closest('tr.ligne-dossier');
        if (tr && !e.target.closest('a, button, input, select, label')) ouvrir(tr.getAttribute('data-id'));
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            if (bulle && !bulle.hidden) { masquerMembres(); return; }
            if (ouvert()) { fermer(); }
            return;
        }
        if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
        if (!ouvert() || e.target.closest('input, select, textarea')) return;
        var ls = lignes(), id = courant();
        var i = ls.findIndex(function (l) { return l.getAttribute('data-id') === id; });
        if (i < 0) return;
        var j = e.key === 'ArrowDown' ? i + 1 : i - 1;
        if (j < 0 || j >= ls.length) return;
        e.preventDefault();
        ouvrir(ls[j].getAttribute('data-id'));
        var lien = ls[j].querySelector('a.chemin-ntfs');
        if (lien) lien.focus({ preventScroll: false });
    });

    // Membres d'un groupe : bulle au survol ou au focus clavier (contenu deja rendu, masque, dans le panneau).
    var bulle = null, delai = null;
    function masquerMembres() { clearTimeout(delai); if (bulle) { bulle.hidden = true; bulle.classList.remove('visible'); bulle = null; } }
    function montrer(nom) {
        clearTimeout(delai);
        var b = document.getElementById(nom.getAttribute('data-membres'));
        if (!b) return;
        if (bulle && bulle !== b) { bulle.hidden = true; bulle.classList.remove('visible'); }
        bulle = b;
        b.hidden = false;
        b.classList.add('visible');
        var r = nom.getBoundingClientRect(), w = b.offsetWidth, h = b.offsetHeight;
        var x = Math.max(8, Math.min(r.left, window.innerWidth - w - 8));
        var y = r.bottom + 6;
        if (y + h > window.innerHeight - 8) y = Math.max(8, r.top - h - 6);
        b.style.left = x + 'px';
        b.style.top = y + 'px';
    }
    function cacherBientot() { clearTimeout(delai); delai = setTimeout(masquerMembres, 200); }
    panneau.addEventListener('mouseover', function (e) {
        var n = e.target.closest('[data-membres]');
        if (n) montrer(n); else if (e.target.closest('.membres-ntfs')) clearTimeout(delai);
    });
    panneau.addEventListener('mouseout', function (e) { if (e.target.closest('[data-membres], .membres-ntfs')) cacherBientot(); });
    panneau.addEventListener('focusin', function (e) { var n = e.target.closest('[data-membres]'); if (n) montrer(n); });
    panneau.addEventListener('focusout', function (e) { if (e.target.closest('[data-membres]')) cacherBientot(); });
    panneau.addEventListener('scroll', masquerMembres);
})();

};
