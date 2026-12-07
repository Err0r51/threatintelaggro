using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace ThreatIntelAggro.Pages;

public sealed class DetectionsModel(AppDatabase database) : PageModel
{
    public sealed record FamilyMember(string Id, string Title, string ArticleTitle, int Iteration);
    public static System.Text.Json.Nodes.JsonArray Behaviors(string? json)
    {
        try { return System.Text.Json.Nodes.JsonNode.Parse(json ?? "[]") as System.Text.Json.Nodes.JsonArray ?? []; }
        catch (System.Text.Json.JsonException) { return []; }
    }
    public IReadOnlyList<Dictionary<string, string?>> Items { get; private set; } = [];
    public IReadOnlyDictionary<long, IReadOnlyList<DetectionOverlap>> Overlaps { get; private set; } = new Dictionary<long, IReadOnlyList<DetectionOverlap>>();
    public IReadOnlyDictionary<string, IReadOnlyList<FamilyMember>> Families { get; private set; } = new Dictionary<string, IReadOnlyList<FamilyMember>>();
    public string? StatusMessage { get; private set; }
    [BindProperty(SupportsGet = true)] public string State { get; set; } = "active";
    [BindProperty(SupportsGet = true)] public long? ArticleId { get; set; }
    public string? FilterArticleTitle { get; private set; }
    [BindProperty(SupportsGet = true)] public string? Search { get; set; }
    [BindProperty(SupportsGet = true)] public string? Severity { get; set; }
    [BindProperty(SupportsGet = true)] public string? ReviewStatus { get; set; }
    [BindProperty(SupportsGet = true)] public string? ValidationState { get; set; }
    public int ActiveCount => database.ScalarInt("SELECT COUNT(*) FROM detections WHERE archived=0");
    public int ArchivedCount => database.ScalarInt("SELECT COUNT(*) FROM detections WHERE archived=1");
    public bool HasActiveFilters => !string.IsNullOrWhiteSpace(Search) || !string.IsNullOrWhiteSpace(Severity) || !string.IsNullOrWhiteSpace(ReviewStatus) || !string.IsNullOrWhiteSpace(ValidationState) || ArticleId is > 0 || State == "archived";
    public void OnGet() => Load();
    public IActionResult OnPostUpdate(long id, string status, string? returnState)
    {
        if (!new[] { "new", "reviewing", "accepted", "rejected", "implemented" }.Contains(status)) status = "new";
        var changed = database.Execute("UPDATE detections SET status=?,updated_utc=? WHERE id=?", status, DateTimeOffset.UtcNow.ToString("O"), id);
        if (HttpContext is not null && Request.Headers["X-Review-Fragment"].ToString() == "detections")
            return changed > 0 ? new JsonResult(new { status }) : NotFound();
        return RedirectToCurrent(returnState ?? "active");
    }
    public IActionResult OnPostArchive(long id, string? returnState)
    {
        database.Execute("UPDATE detections SET archived=1,updated_utc=? WHERE id=?", DateTimeOffset.UtcNow.ToString("O"), id);
        return RedirectToCurrent(returnState ?? "active");
    }
    public IActionResult OnPostUnarchive(long id, string? returnState)
    {
        database.Execute("UPDATE detections SET archived=0,updated_utc=? WHERE id=?", DateTimeOffset.UtcNow.ToString("O"), id);
        return RedirectToCurrent(returnState ?? "archived");
    }
    public IActionResult OnPostGroupAsIterations(long id, long relatedId, string? returnState)
    {
        if (id <= 0 || relatedId <= 0 || id == relatedId)
        {
            TempData["DetectionGroupingMessage"] = "Choose two different detection drafts to group.";
            return RedirectToCurrent(returnState ?? "active");
        }

        var message = "These detections are now grouped as iterations.";
        database.Transaction(() =>
        {
            var pair = database.Query("SELECT id,family_id,iteration_number,archived,created_utc FROM detections WHERE id IN (?,?) ORDER BY created_utc,id", id, relatedId);
            if (pair.Count != 2 || pair.Any(x => x["archived"] != "0"))
            {
                message = "Both drafts must exist and be active before they can be grouped.";
                return;
            }
            var leftFamily = pair[0]["family_id"];
            var rightFamily = pair[1]["family_id"];
            if (!string.IsNullOrEmpty(leftFamily) && !string.IsNullOrEmpty(rightFamily) && leftFamily != rightFamily)
            {
                message = "These drafts already belong to different iteration groups. Ungroup one first.";
                return;
            }

            var familyId = leftFamily ?? rightFamily ?? Guid.NewGuid().ToString("N");
            var nextIteration = database.ScalarInt("SELECT COALESCE(MAX(iteration_number),0)+1 FROM detections WHERE family_id=?", familyId);
            foreach (var item in pair)
            {
                if (item["family_id"] == familyId) continue;
                var iteration = nextIteration++;
                database.Execute("UPDATE detections SET family_id=?,iteration_number=?,updated_utc=? WHERE id=? AND family_id IS NULL", familyId, iteration, DateTimeOffset.UtcNow.ToString("O"), item["id"]);
            }
        });
        TempData["DetectionGroupingMessage"] = message;
        if (message == "These detections are now grouped as iterations.") ArticleId = null;
        return RedirectToCurrent(returnState ?? "active");
    }
    public IActionResult OnPostUngroup(long id, string? returnState)
    {
        database.Transaction(() =>
        {
            var familyId = database.Query("SELECT family_id FROM detections WHERE id=?", id).FirstOrDefault()?.GetValueOrDefault("family_id");
            if (string.IsNullOrEmpty(familyId)) return;
            database.Execute("UPDATE detections SET family_id=NULL,iteration_number=0,updated_utc=? WHERE id=?", DateTimeOffset.UtcNow.ToString("O"), id);
            if (database.ScalarInt("SELECT COUNT(*) FROM detections WHERE family_id=?", familyId) <= 1)
                database.Execute("UPDATE detections SET family_id=NULL,iteration_number=0 WHERE family_id=?", familyId);
        });
        TempData["DetectionGroupingMessage"] = "Detection removed from its iteration group.";
        return RedirectToCurrent(returnState ?? "active");
    }
    public IActionResult OnPostDelete(long id)
    {
        database.Execute("DELETE FROM detections WHERE id=?", id);
        return RedirectToCurrent(State);
    }
    public IActionResult OnGetYaml(long id)
    {
        var detection = database.Query("SELECT * FROM detections WHERE id=?", id).FirstOrDefault();
        if (detection is null) return NotFound();
        try
        {
            var yaml = AnalysisService.ExportYaml(detection);
            return File(System.Text.Encoding.UTF8.GetBytes(yaml), "application/yaml", $"threat-intel-aggro-{id}.yaml");
        }
        catch (InvalidOperationException ex) { return new ObjectResult(ex.Message) { StatusCode = StatusCodes.Status422UnprocessableEntity }; }
    }
    public IActionResult OnGetKql(long id)
    {
        var detection = database.Query("SELECT kql FROM detections WHERE id=?", id).FirstOrDefault();
        return detection is null ? NotFound() : File(System.Text.Encoding.UTF8.GetBytes(detection["kql"] ?? ""), "text/plain; charset=utf-8", $"threat-intel-aggro-{id}.kql");
    }
    public IActionResult OnGetJson(long id)
    {
        var detection = database.Query("SELECT d.*,a.title AS article_title,a.url AS article_url FROM detections d JOIN articles a ON a.id=d.article_id WHERE d.id=?", id).FirstOrDefault();
        if (detection is null) return NotFound();
        return File(System.Text.Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(detection, new System.Text.Json.JsonSerializerOptions { WriteIndented = true })), "application/json", $"threat-intel-aggro-{id}.json");
    }
    private void Load()
    {
        StatusMessage = TempData?["DetectionGroupingMessage"] as string;
        State = State == "archived" ? "archived" : "active";
        Search = string.IsNullOrWhiteSpace(Search) ? null : Search.Trim()[..Math.Min(Search.Trim().Length, 200)];
        Severity = Severity?.Trim().ToLowerInvariant() is "informational" or "low" or "medium" or "high" ? Severity.Trim().ToLowerInvariant() : null;
        ReviewStatus = ReviewStatus?.Trim().ToLowerInvariant() is "new" or "reviewing" or "accepted" or "rejected" or "implemented" ? ReviewStatus.Trim().ToLowerInvariant() : null;
        ValidationState = ValidationState?.Trim().ToLowerInvariant() is "valid" or "invalid" or "unavailable" or "pending" ? ValidationState.Trim().ToLowerInvariant() : null;

        var clauses = new List<string> { State == "archived" ? "d.archived=1" : "d.archived=0" };
        var args = new List<object?>();
        if (ArticleId is > 0) { clauses.Add("d.article_id=?"); args.Add(ArticleId.Value); FilterArticleTitle = database.Query("SELECT title FROM articles WHERE id=?", ArticleId.Value).FirstOrDefault()?.GetValueOrDefault("title"); }
        if (Severity is not null) { clauses.Add("LOWER(d.severity)=?"); args.Add(Severity); }
        if (ReviewStatus is not null) { clauses.Add("LOWER(d.status)=?"); args.Add(ReviewStatus); }
        if (ValidationState is not null) { clauses.Add("LOWER(d.validation_state)=?"); args.Add(ValidationState); }
        if (Search is not null)
        {
            clauses.Add("(d.alert_title LIKE ? ESCAPE '\\' OR d.description LIKE ? ESCAPE '\\' OR d.kql LIKE ? ESCAPE '\\' OR a.title LIKE ? ESCAPE '\\')");
            var term = $"%{EscapeLike(Search)}%";
            args.Add(term); args.Add(term); args.Add(term); args.Add(term);
        }
        Items = database.Query($"SELECT d.*,a.title AS article_title,a.url AS article_url FROM detections d JOIN articles a ON a.id=d.article_id WHERE {string.Join(" AND ", clauses)} ORDER BY d.created_utc DESC", args.ToArray());
        var allVisible = ArticleId is not > 0 && Severity is null && ReviewStatus is null && ValidationState is null && Search is null
            ? Items
            : database.Query("SELECT d.*,a.title AS article_title,a.url AS article_url FROM detections d JOIN articles a ON a.id=d.article_id WHERE d.archived=? ORDER BY d.created_utc DESC", State == "archived" ? 1 : 0);
        Overlaps = State == "archived" ? new Dictionary<long, IReadOnlyList<DetectionOverlap>>() : DetectionOverlapMatcher.FindForQueue(Items, allVisible);
        Families = allVisible.Where(x => !string.IsNullOrEmpty(x["family_id"]))
            .GroupBy(x => x["family_id"]!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<FamilyMember>)g.OrderBy(x => int.TryParse(x["iteration_number"], out var order) ? order : int.MaxValue)
                .Select(x => new FamilyMember(x["id"] ?? "", x["alert_title"] ?? "Detection", x["article_title"] ?? "", int.TryParse(x["iteration_number"], out var iteration) ? iteration : 0)).ToArray(), StringComparer.Ordinal);
    }

    private IActionResult RedirectToCurrent(string state) => RedirectToPage(new
    {
        state,
        articleId = ArticleId,
        search = Search,
        severity = Severity,
        reviewStatus = ReviewStatus,
        validationState = ValidationState
    });

    private static string EscapeLike(string value) => value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal);
}
