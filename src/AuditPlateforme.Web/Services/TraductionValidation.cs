using Microsoft.AspNetCore.Mvc.Filters;

namespace AuditPlateforme.Web.Services;

/// <summary>Traduit les messages de validation des formulaires dans la langue de l'utilisateur.</summary>
public sealed class TraductionValidation : IPageFilter
{
    private readonly Traducteur _t;
    public TraductionValidation(Traducteur t) => _t = t;

    public void OnPageHandlerSelected(PageHandlerSelectedContext context) { }
    public void OnPageHandlerExecuting(PageHandlerExecutingContext context) { }

    public void OnPageHandlerExecuted(PageHandlerExecutedContext context)
    {
        if (!Traducteur.Anglais) return;
        foreach (var (cle, entree) in context.ModelState)
        {
            if (entree.Errors.Count == 0) continue;
            var messages = entree.Errors.Select(e => _t.Libre(e.ErrorMessage)).ToList();
            entree.Errors.Clear();
            foreach (var m in messages) entree.Errors.Add(m);
        }
    }
}
