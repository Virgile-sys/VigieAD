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
