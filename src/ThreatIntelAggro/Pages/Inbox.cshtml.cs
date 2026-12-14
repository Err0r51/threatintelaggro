using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.Security.Cryptography;
using System.Text.Json;

namespace ThreatIntelAggro.Pages;

public sealed record InboxArticleGroup(ArticleGroup Group, IReadOnlyList<Dictionary<string, string?>> MatchingMembers, int TotalMatchingCount = 0);

[RequestSizeLimit(22_000_000)]
[RequestFormLimits(MultipartBodyLengthLimit = 22_000_000)]
public class InboxModel(AppDatabase database, AnalysisService analyzer, ArticleGroupingService? grouping = null, ArticleFacetCache? facetCache = null) : PageModel
{
    public IReadOnlyList<Dictionary<string, string?>> Articles { get; private set; } = [];
    public IReadOnlyList<InboxArticleGroup> ArticleGroups { get; private set; } = [];
    public IReadOnlyDictionary<string, IReadOnlyList<RelatedTopicLink>> RelatedTopicsByArticleId { get; private set; } = new Dictionary<string, IReadOnlyList<RelatedTopicLink>>();
    public ArticleGroup? FocusedGroup { get; private set; }
    public int ResultCount => Articles.Count + ArticleGroups.Count;
    public int UnreadCount { get; private set; }
    public int FeedCount { get; private set; }
    public int TodayCount { get; private set; }
    public int TotalCount { get; private set; }
    public int DisplaySummaryLimit => 500;
    public string[] Industries { get; private set; } = [];
    public string[] Vendors { get; private set; } = [];
    public string[] Products { get; private set; } = [];
    public string[] MitreMappings { get; private set; } = [];
    public string[] ThreatActors { get; private set; } = [];
    public string[] CategoryOptions => ArticleCategories.PriorityOrder;
    public int ActiveFilterCount => new[] { Industry, Vendor, Product, Mitre, ThreatActor, Category, MinEpss, Tlp }.Count(x => !string.IsNullOrWhiteSpace(x)) + (FollowedOnly ? 1 : 0) + (KevOnly ? 1 : 0);
    public bool HasActiveFilters => ActiveFilterCount > 0 || !string.IsNullOrWhiteSpace(Search) || State != "unread" || !string.IsNullOrWhiteSpace(GroupKey);
    public bool DiagnosticsVisible { get; private set; }
    public bool IsTruncated => ResultCount >= 100;
    private IReadOnlyDictionary<long, int>? _detectionCounts;
    private IReadOnlyDictionary<string, CveEnrichmentRecord>? _cveEnrichments;
    private readonly Dictionary<string, ArticleVulnerabilitySummary> _vulnSummaryCache = new(StringComparer.Ordinal);
    public string[] VisibleIocs(System.Text.Json.JsonElement root, string? articleId) => IocIndex.IocValues(database, root, articleId);
    public ArticleVulnerabilitySummary VulnerabilitySummary(string? analysisJson)
    {
        if (string.IsNullOrWhiteSpace(analysisJson)) return ArticleVulnerabilitySummary.Empty;
        if (_vulnSummaryCache.TryGetValue(analysisJson, out var cached)) return cached;
        _cveEnrichments ??= VulnerabilityEnrichmentStore.ReadAllEnriched(database);
        var summary = VulnerabilityEnrichmentStore.SummarizeArticle(analysisJson, _cveEnrichments);
        _vulnSummaryCache[analysisJson] = summary;
        return summary;
    }
    public int DetectionCount(string? articleId) => long.TryParse(articleId, out var id)
        ? (_detectionCounts is not null ? _detectionCounts.GetValueOrDefault(id) : database.ScalarInt("SELECT COUNT(*) FROM detections WHERE article_id=?", id))
        : 0;
    [TempData] public string? Notice { get; set; }
    [BindProperty(SupportsGet = true)] public string? Search { get; set; }
    [BindProperty(SupportsGet = true)] public string State { get; set; } = "unread";
    [BindProperty(SupportsGet = true)] public string? Industry { get; set; }
    [BindProperty(SupportsGet = true)] public string? Vendor { get; set; }
    [BindProperty(SupportsGet = true)] public string? Product { get; set; }
    [BindProperty(SupportsGet = true)] public string? Mitre { get; set; }
    [BindProperty(SupportsGet = true)] public string? ThreatActor { get; set; }
    [BindProperty(SupportsGet = true)] public bool KevOnly { get; set; }
    [BindProperty(SupportsGet = true)] public string? MinEpss { get; set; }
    [BindProperty(SupportsGet = true)] public bool FollowedOnly { get; set; }
    [BindProperty(SupportsGet = true)] public bool FiltersOpen { get; set; }
    [BindProperty(SupportsGet = true)] public string? Category { get; set; }
    [BindProperty(SupportsGet = true)] public string? Tlp { get; set; }
    [BindProperty(SupportsGet = true)] public string Sort { get; set; } = "recent";
    [BindProperty(SupportsGet = true)] public string GroupView { get; set; } = "";
    [BindProperty(SupportsGet = true)] public string? GroupKey { get; set; }
    [BindProperty(SupportsGet = true)] public bool ShowIgnoredGroups { get; set; }
    [BindProperty] public string? AdHocUrl { get; set; }
    [BindProperty] public IFormFile? AdHocFile { get; set; }
    [BindProperty] public string? AdHocTitle { get; set; }
    [BindProperty] public string? AdHocSourceLabel { get; set; }
    [BindProperty] public string? AdHocRawText { get; set; }
    [BindProperty] public string? AdHocTlp { get; set; } = TlpLevels.Clear;

    public bool AdHocPasteOpen =>
        !string.IsNullOrWhiteSpace(AdHocRawText) ||
        HasModelError(nameof(AdHocRawText));

    public bool AdHocMetadataOpen =>
        !string.IsNullOrWhiteSpace(AdHocTitle) ||
        !string.IsNullOrWhiteSpace(AdHocSourceLabel) ||
        HasModelError(nameof(AdHocTitle)) ||
        HasModelError(nameof(AdHocSourceLabel));

    private bool HasModelError(string key) =>
        ModelState.TryGetValue(key, out var entry) && entry.Errors.Count > 0;
    [BindProperty] public List<long> SelectedIds { get; set; } = [];

    private bool IsAsyncAction => HttpContext is not null && Request.Headers.XRequestedWith.ToString() == "XMLHttpRequest";

    public string ReturnUrl => $"{Request.Path}{Request.QueryString}";

    public async Task OnGetAsync(CancellationToken cancellationToken = default)
    {
        if (!ArticleCategories.IsValid(Category)) Category = null;
        Tlp = TlpLevels.IsValid(Tlp) ? TlpLevels.Normalize(Tlp) : null;
        MinEpss = NormalizeMinEpss(MinEpss);
        Sort = NormalizeSort(Sort);
        GroupView = string.IsNullOrEmpty(GroupView)
            ? InboxCoverageSettings.ReadDefaultView(database)
            : InboxCoverageSettings.IsValidView(GroupView) ? GroupView : "articles";
        UnreadCount = database.ScalarInt("SELECT COUNT(*) FROM articles WHERE is_read=0");
        FeedCount = database.ScalarInt("SELECT COUNT(*) FROM feeds WHERE enabled=1");
        TodayCount = database.ScalarInt("SELECT COUNT(*) FROM articles WHERE first_seen_utc >= ?", DateTimeOffset.UtcNow.Date.ToString("O"));
        TotalCount = database.ScalarInt("SELECT COUNT(*) FROM articles");
        _cveEnrichments = VulnerabilityEnrichmentStore.ReadAllEnriched(database);
        _detectionCounts = database.Query("SELECT article_id, COUNT(*) AS count FROM detections GROUP BY article_id")
            .Where(row => long.TryParse(row.GetValueOrDefault("article_id"), out _))
            .ToDictionary(row => long.Parse(row["article_id"]!), row => int.TryParse(row.GetValueOrDefault("count"), out var count) ? count : 0);
        DiagnosticsVisible = IocExclusionSettings.Get(database, "diagnostics_visible") == "true";
        var facets = facetCache?.GetFacets() ?? IocIndex.OptionsByField(database, "industries", "vendors", "products", "mitre_mappings", "threat_actors");
        Industries = facets["industries"];
        Vendors = facets["vendors"];
        Products = facets["products"];
        MitreMappings = facets["mitre_mappings"];
        ThreatActors = facets["threat_actors"];
        var follows = (FollowedOnly ? database.Query("SELECT kind,name FROM briefing_follows WHERE is_enabled=1") : [])
            .Select(x => (Kind: x["kind"] ?? "", Name: x["name"] ?? ""))
            .Where(x => x.Name.Length > 0).ToArray();
        var conditions = new List<string>();
        var args = new List<object?>();
        if (State == "unread") conditions.Add("is_read=0");
        else if (State == "read") conditions.Add("is_read=1");
        if (!string.IsNullOrWhiteSpace(Category)) { conditions.Add("category=?"); args.Add(Category); }
        if (!string.IsNullOrWhiteSpace(Tlp)) { conditions.Add("COALESCE(tlp,'TLP:CLEAR')=?"); args.Add(Tlp); }
        if (!string.IsNullOrWhiteSpace(Search))
        {
            conditions.Add("(title LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' OR feed_title LIKE ? ESCAPE '\\')");
            var term = $"%{EscapeLike(Search.Trim())}%";
            args.Add(term); args.Add(term); args.Add(term);
        }
        var where = conditions.Count == 0 ? "" : "WHERE " + string.Join(" AND ", conditions);
        var ordering = Sort == "priority"
            ? "CASE category WHEN 'Time-Critical Threat' THEN 0 WHEN 'Novel Research' THEN 1 WHEN 'Actionable IOCs' THEN 2 WHEN 'Existing Research' THEN 3 ELSE 4 END,COALESCE(published_utc,first_seen_utc) DESC"
            : "COALESCE(published_utc,first_seen_utc) DESC";
        var select = "SELECT id,title,url,summary,published_utc,first_seen_utc,is_read,feed_title,ai_status,ai_error,analysis_json,source_ledger_json,screenshot_metadata_json,CASE WHEN screenshot_data_url IS NOT NULL THEN '1' ELSE '0' END AS has_screenshot,category,evidence_verified,COALESCE(tlp,'TLP:CLEAR') AS tlp FROM articles";
        var flat = GroupView == "articles" || grouping is null;
        var needsInMemoryFilter = FollowedOnly || KevOnly || !string.IsNullOrWhiteSpace(MinEpss) || Sort == "vuln" || new[] { Industry, Vendor, Product, Mitre, ThreatActor }.Any(value => !string.IsNullOrWhiteSpace(value));
        var limit = flat && !needsInMemoryFilter ? " LIMIT 100" : "";
        var articles = database.Query($"{select} {where} ORDER BY {ordering},id DESC{limit}", args.ToArray());
        var matching = articles
            .Where(MatchesMappings)
            .Where(MatchesVulnerabilityFilters)
            .Where(article => !FollowedOnly || MatchesFollowed(article, follows));
        if (Sort == "vuln")
            matching = OrderByVulnerabilityPriority(matching);
        var matchingArray = matching.ToArray();
        if (flat)
        {
            GroupKey = null;
            Articles = matchingArray.Take(100).ToArray();
            return;
        }

        var groupingArticles = database.Query($"{select} ORDER BY {ordering}");
        var candidates = grouping!.ReadStored(groupingArticles, GroupView, ShowIgnoredGroups);
        var presentation = ArticleGroupingPresentation.BuildInboxDisplay(candidates, matchingArray, GroupKey);
        FocusedGroup = presentation.FocusedGroup;
        if (FocusedGroup is null) GroupKey = null;
        ArticleGroups = presentation.Groups
            .Select(display => new InboxArticleGroup(display.Group, display.DisplayedMembers, display.TotalMatchingCount))
            .ToArray();
        Articles = presentation.UngroupedArticles;
        RelatedTopicsByArticleId = presentation.RelatedTopicsByArticleId;
    }

    public string GroupAnchorId(string key) => ArticleGroupingPresentation.AnchorId(key);

    public string FocusGroupUrl(string? groupKey) => Url.Page("/Inbox", new
    {
        state = State,
        search = Search,
        industry = Industry,
        vendor = Vendor,
        product = Product,
        mitre = Mitre,
        threatActor = ThreatActor,
        kevOnly = KevOnly ? true : (bool?)null,
        minEpss = string.IsNullOrWhiteSpace(MinEpss) ? null : MinEpss,
        followedOnly = FollowedOnly ? true : (bool?)null,
        filtersOpen = FiltersOpen ? true : (bool?)null,
        category = Category,
        tlp = Tlp,
        sort = Sort == "priority" ? "priority" : null,
        groupView = GroupView,
        showIgnoredGroups = ShowIgnoredGroups ? true : (bool?)null,
        groupKey = string.IsNullOrWhiteSpace(groupKey) ? null : groupKey
    }) ?? "/Inbox";

    public string DisplaySummary(string? summary)
    {
        var text = System.Net.WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Replace(summary ?? "", "<[^>]+>", " "));
        text = System.Text.RegularExpressions.Regex.Replace(text, "\\s+", " ").Trim();
        return text.Length > DisplaySummaryLimit ? text[..DisplaySummaryLimit].TrimEnd() + " […]" : text;
    }

    private static string EscapeLike(string value) => value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal);

    private static bool MatchesFollowed(Dictionary<string, string?> article, (string Kind, string Name)[] follows)
    {
        if (follows.Length == 0 || string.IsNullOrWhiteSpace(article["analysis_json"])) return false;
        try
        {
            using var json = System.Text.Json.JsonDocument.Parse(article["analysis_json"]!);
            var root = json.RootElement;
            return follows.Any(follow => IocIndex.Values(root, follow.Kind switch
            {
                "vendor" => "vendors",
                "industry" => "industries",
                "product" => "products",
                _ => ""
            }).Any(candidate => BriefingMatcher.Matches(follow.Name, candidate)));
        }
        catch (System.Text.Json.JsonException) { return false; }
    }

    public string CategoryClass(string? category) => ArticleCategories.Normalize(category) switch
    {
        ArticleCategories.TimeCritical => "time-critical",
        ArticleCategories.NovelResearch => "novel",
        ArticleCategories.ActionableIocs => "actionable",
        ArticleCategories.Discard => "discard",
        _ => "existing"
    };

    public string CategoryRationale(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return "Analyst-set article category.";
        try
        {
            using var document = System.Text.Json.JsonDocument.Parse(json);
            return document.RootElement.TryGetProperty("category_rationale", out var rationale) ? rationale.GetString() ?? "Analyst-set article category." : "Analyst-set article category.";
        }
        catch (System.Text.Json.JsonException) { return "Analyst-set article category."; }
    }

    public string? ScreenshotAuthor(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            var name = root.TryGetProperty("author_name", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString() : null;
            var handle = root.TryGetProperty("author_handle", out var h) && h.ValueKind == JsonValueKind.String ? h.GetString() : null;
            var platform = root.TryGetProperty("platform", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
            var badgeShown = root.TryGetProperty("author_verified", out var verified) && verified.ValueKind == JsonValueKind.True;
            var author = string.Join(" · ", new[] { name, string.IsNullOrWhiteSpace(handle) ? null : handle.StartsWith('@') ? handle : "@" + handle }.Where(x => !string.IsNullOrWhiteSpace(x)));
            var platformLabel = platform switch { "x" => "X", "bluesky" => "Bluesky", "other" => "Social platform", _ => null };
            return string.Join(" · ", new[] { author, platformLabel, badgeShown ? "verified badge shown" : null }.Where(x => !string.IsNullOrWhiteSpace(x)));
        }
        catch (JsonException) { return null; }
    }

    public IActionResult OnGetScreenshot(long id)
    {
        var dataUrl = database.Query("SELECT screenshot_data_url FROM articles WHERE id=?", id).FirstOrDefault()?.GetValueOrDefault("screenshot_data_url");
        if (string.IsNullOrWhiteSpace(dataUrl)) return NotFound();
        var comma = dataUrl.IndexOf(',');
        var mediaType = dataUrl[..Math.Max(0, comma)].Replace("data:", "", StringComparison.OrdinalIgnoreCase).Replace(";base64", "", StringComparison.OrdinalIgnoreCase);
        if (comma < 0 || mediaType is not ("image/png" or "image/jpeg" or "image/webp")) return NotFound();
        try
        {
            var bytes = Convert.FromBase64String(dataUrl[(comma + 1)..]);
            Response.Headers.CacheControl = "private, no-store";
            return File(bytes, mediaType);
        }
        catch (FormatException) { return NotFound(); }
    }

    public IActionResult OnPostTlp(long id, string? selectedTlp, string? returnState, string? search, string? industry, string? vendor, string? mitre, string? threatActor, bool filtersOpen, string? categoryFilter, string? sort, bool followedOnly = false, string? groupView = "articles", bool showIgnoredGroups = false, string? groupKey = null, bool kevOnly = false, string? minEpss = null, string? tlp = null, string? product = null)
    {
        if (!TlpLevels.IsValid(selectedTlp))
        {
            if (IsAsyncAction) return BadRequest("Invalid TLP level.");
            return RedirectToPage(new { state = returnState ?? "unread", search, industry, vendor, product = product ?? Product, mitre, threatActor, kevOnly = kevOnly ? true : (bool?)null, minEpss = NormalizeMinEpss(minEpss), filtersOpen, category = categoryFilter, tlp = TlpLevels.IsValid(tlp) ? TlpLevels.Normalize(tlp) : null, sort = NormalizeSort(sort), followedOnly, groupView, showIgnoredGroups, groupKey });
        }
        var normalized = TlpLevels.Normalize(selectedTlp);
        database.Execute("UPDATE articles SET tlp=? WHERE id=?", normalized, id);
        if (IsAsyncAction) return new JsonResult(new { success = true, message = $"Article TLP updated to {normalized}." });
        return RedirectToPage(new { state = returnState ?? "unread", search, industry, vendor, product = product ?? Product, mitre, threatActor, kevOnly = kevOnly ? true : (bool?)null, minEpss = NormalizeMinEpss(minEpss), filtersOpen, category = categoryFilter, tlp = TlpLevels.IsValid(tlp) ? TlpLevels.Normalize(tlp) : null, sort = NormalizeSort(sort), followedOnly, groupView, showIgnoredGroups, groupKey });
    }

    public IActionResult OnPostCategory(long id, string? selectedCategory, string? returnState, string? search, string? industry, string? vendor, string? mitre, string? threatActor, bool filtersOpen, string? categoryFilter, string? sort, bool followedOnly = false, string? groupView = "articles", bool showIgnoredGroups = false, string? groupKey = null, bool kevOnly = false, string? minEpss = null)
    {
        if (IsAsyncAction && !ArticleCategories.IsValid(selectedCategory)) return BadRequest("Invalid article category.");
        if (ArticleCategories.IsValid(selectedCategory))
            database.Execute("UPDATE articles SET category=?,category_manual=1 WHERE id=?", ArticleCategories.Normalize(selectedCategory), id);
        if (IsAsyncAction) return new JsonResult(new { success = true });
        return RedirectToPage(new { state = returnState ?? "unread", search, industry, vendor, product = Product, mitre, threatActor, kevOnly = kevOnly ? true : (bool?)null, minEpss = NormalizeMinEpss(minEpss), filtersOpen, category = categoryFilter, sort = NormalizeSort(sort), followedOnly, groupView, showIgnoredGroups, groupKey });
    }

    private static string NormalizeSort(string? sort) => sort is "priority" or "vuln" ? sort : "recent";

    private static string? NormalizeMinEpss(string? raw) => raw?.Trim() switch
    {
        "0.1" or "0.3" or "0.5" or "0.7" or "0.9" => raw.Trim(),
        _ => null
    };

    private bool MatchesVulnerabilityFilters(Dictionary<string, string?> article)
    {
        if (!KevOnly && string.IsNullOrWhiteSpace(MinEpss)) return true;
        var summary = VulnerabilitySummary(article.GetValueOrDefault("analysis_json"));
        if (KevOnly && !summary.HasKev) return false;
        if (double.TryParse(MinEpss, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var threshold))
        {
            if (summary.MaxEpss is not { } maxEpss || maxEpss < threshold) return false;
        }
        return true;
    }

    private IEnumerable<Dictionary<string, string?>> OrderByVulnerabilityPriority(IEnumerable<Dictionary<string, string?>> items) =>
        items.OrderByDescending(item => VulnerabilitySummary(item.GetValueOrDefault("analysis_json")).HasKev)
            .ThenByDescending(item => VulnerabilitySummary(item.GetValueOrDefault("analysis_json")).HasKnownRansomware)
            .ThenByDescending(item => VulnerabilitySummary(item.GetValueOrDefault("analysis_json")).MaxEpss ?? -1d)
            .ThenByDescending(item => VulnerabilitySummary(item.GetValueOrDefault("analysis_json")).MaxCvss ?? -1d)
            .ThenByDescending(item => DateTimeOffset.TryParse(item.GetValueOrDefault("published_utc") ?? item.GetValueOrDefault("first_seen_utc"), out var dt) ? dt : DateTimeOffset.MinValue)
            .ThenByDescending(item => long.TryParse(item.GetValueOrDefault("id"), out var id) ? id : 0);

    private bool MatchesMappings(Dictionary<string, string?> article)
    {
        if (string.IsNullOrWhiteSpace(Industry) && string.IsNullOrWhiteSpace(Vendor) && string.IsNullOrWhiteSpace(Product) && string.IsNullOrWhiteSpace(Mitre) && string.IsNullOrWhiteSpace(ThreatActor)) return true;
        if (string.IsNullOrWhiteSpace(article["analysis_json"])) return false;
        try
        {
            using var json = System.Text.Json.JsonDocument.Parse(article["analysis_json"]!);
            var root = json.RootElement;
            return Includes("industries", Industry) && Includes("vendors", Vendor) && Includes("products", Product) && Includes("mitre_mappings", Mitre) && Includes("threat_actors", ThreatActor);
            bool Includes(string field, string? selected) => string.IsNullOrWhiteSpace(selected) || IocIndex.Values(root, field).Any(x => x.Equals(selected, StringComparison.OrdinalIgnoreCase));
        }
        catch (System.Text.Json.JsonException) { return false; }
    }

    public IActionResult OnPostRead(long id, string? returnState, string? search, string? industry, string? vendor, string? mitre, string? threatActor, bool filtersOpen, string? category, string? sort, bool followedOnly = false, string? groupView = "articles", bool showIgnoredGroups = false, string? groupKey = null, bool kevOnly = false, string? minEpss = null)
    {
        database.SetArticleReadState(id, true);
        if (IsAsyncAction) return new JsonResult(new { success = true });
        return RedirectToPage(new { state = returnState ?? "unread", search, industry, vendor, product = Product, mitre, threatActor, kevOnly = kevOnly ? true : (bool?)null, minEpss = NormalizeMinEpss(minEpss), filtersOpen, category, sort = NormalizeSort(sort), followedOnly, groupView, showIgnoredGroups, groupKey });
    }

    public IActionResult OnPostUnread(long id, string? returnState, string? search, string? industry, string? vendor, string? mitre, string? threatActor, bool filtersOpen, string? category, string? sort, bool followedOnly = false, string? groupView = "articles", bool showIgnoredGroups = false, string? groupKey = null, bool kevOnly = false, string? minEpss = null)
    {
        database.SetArticleReadState(id, false);
        if (IsAsyncAction) return new JsonResult(new { success = true });
        return RedirectToPage(new { state = returnState ?? "unread", search, industry, vendor, product = Product, mitre, threatActor, kevOnly = kevOnly ? true : (bool?)null, minEpss = NormalizeMinEpss(minEpss), filtersOpen, category, sort = NormalizeSort(sort), followedOnly, groupView, showIgnoredGroups, groupKey });
    }

    public IActionResult OnPostAnalyze(long id, string? returnState, string? search, string? industry, string? vendor, string? mitre, string? threatActor, bool filtersOpen, string? category, string? sort, bool followedOnly = false, string? groupView = "articles", bool showIgnoredGroups = false, string? groupKey = null, bool kevOnly = false, string? minEpss = null)
    {
        analyzer.QueueAnalysis(id, manualOverride: true);
        if (IsAsyncAction) return new JsonResult(new { success = true });
        return RedirectToPage(new { state = returnState ?? "unread", search, industry, vendor, product = Product, mitre, threatActor, kevOnly = kevOnly ? true : (bool?)null, minEpss = NormalizeMinEpss(minEpss), filtersOpen, category, sort = NormalizeSort(sort), followedOnly, groupView, showIgnoredGroups, groupKey });
    }

    public IActionResult OnPostReanalyze(long id, string? returnState, string? search, string? industry, string? vendor, string? mitre, string? threatActor, bool filtersOpen, string? category, string? sort, bool followedOnly = false, string? groupView = "articles", bool showIgnoredGroups = false, string? groupKey = null, bool kevOnly = false, string? minEpss = null)
    {
        analyzer.QueueReanalysis(id, manualOverride: true);
        if (IsAsyncAction) return new JsonResult(new { success = true });
        return RedirectToPage(new { state = returnState ?? "unread", search, industry, vendor, product = Product, mitre, threatActor, kevOnly = kevOnly ? true : (bool?)null, minEpss = NormalizeMinEpss(minEpss), filtersOpen, category, sort = NormalizeSort(sort), followedOnly, groupView, showIgnoredGroups, groupKey });
    }

    public IActionResult OnPostBulk(string? operation, string? returnState, string? search, string? industry, string? vendor, string? mitre, string? threatActor, bool filtersOpen, string? category, string? sort, bool followedOnly = false, string? groupView = "articles", bool showIgnoredGroups = false, string? groupKey = null, bool kevOnly = false, string? minEpss = null)
    {
        var ids = SelectedIds.Distinct().Where(id => id > 0).Take(operation is "read" or "unread" ? int.MaxValue : 100).ToArray();
        var changed = 0;
        foreach (var id in ids)
        {
            switch (operation)
            {
                case "read":
                    changed += database.SetArticleReadState(id, true);
                    break;
                case "unread":
                    changed += database.SetArticleReadState(id, false);
                    break;
                case "analyze":
                    var status = database.Query("SELECT ai_status FROM articles WHERE id=?", id).FirstOrDefault()?["ai_status"];
                    if (status is "pending" or "failed" or "held") { analyzer.QueueAnalysis(id, manualOverride: true); changed++; }
                    break;
                case "reanalyze":
                    if (analyzer.QueueReanalysis(id, manualOverride: true)) changed++;
                    break;
            }
        }
        var message = operation switch
        {
            "read" => $"Marked {changed} article(s) as read.",
            "unread" => $"Marked {changed} article(s) as unread.",
            "analyze" => $"Queued {changed} article(s) for analysis or retry.",
            "reanalyze" => $"Queued {changed} analyzed article(s) for reanalysis.",
            _ => "No bulk action was applied."
        };
        if (IsAsyncAction) return new JsonResult(new { success = true, message });
        Notice = message;
        return RedirectToPage(new { state = returnState ?? "unread", search, industry, vendor, product = Product, mitre, threatActor, kevOnly = kevOnly ? true : (bool?)null, minEpss = NormalizeMinEpss(minEpss), filtersOpen, category, sort = NormalizeSort(sort), followedOnly, groupView, showIgnoredGroups, groupKey });
    }

    public IActionResult OnPostRenameGroup(string? groupKey, string? label, string? returnUrl)
    {
        var saved = grouping?.Rename(groupKey ?? "", label ?? "") == true;
        return GroupResult(returnUrl, saved ? "Group name saved." : "Enter a group name between 2 and 100 characters.", saved);
    }

    public IActionResult OnPostIgnoreGroup(string? groupKey, bool ignored, string? returnUrl)
    {
        grouping?.SetIgnored(groupKey ?? "", ignored);
        return GroupResult(returnUrl, ignored ? "Group hidden from suggested coverage." : "Group restored to suggested coverage.");
    }

    public IActionResult OnPostExcludeGroupMember(string? groupKey, long articleId, string? returnUrl)
    {
        grouping?.ExcludeMember(groupKey ?? "", articleId);
        return GroupResult(returnUrl, "Article removed from this group suggestion.");
    }

    private IActionResult GroupResult(string? returnUrl, string message, bool success = true)
    {
        if (IsAsyncAction) return success ? new JsonResult(new { success, message }) : BadRequest(message);
        Notice = message;
        return ReturnToInbox(returnUrl);
    }

    private IActionResult ReturnToInbox(string? returnUrl) => !string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl)
        ? LocalRedirect(returnUrl)
        : RedirectToPage(new { groupView = GroupView });

    public async Task<IActionResult> OnPostAdHocAnalyze(CancellationToken cancellationToken)
    {
        AdHocUrl = (AdHocUrl ?? "").Trim();
        AdHocTitle = (AdHocTitle ?? "").Trim();
        AdHocSourceLabel = (AdHocSourceLabel ?? "").Trim();
        AdHocRawText = AdHocRawText ?? "";

        var hasUrl = AdHocUrl.Length > 0;
        var hasFile = AdHocFile is not null;
        var hasRawText = !string.IsNullOrWhiteSpace(AdHocRawText);

        if (!hasUrl && !hasFile && !hasRawText)
        {
            ModelState.AddModelError(nameof(AdHocUrl), "Enter a public post URL, choose a file, or paste report text.");
            await OnGetAsync(cancellationToken);
            return Page();
        }

        if (hasRawText && (hasUrl || hasFile))
        {
            ModelState.AddModelError(nameof(AdHocRawText), "Submit pasted text by itself, without a URL or file upload.");
            await OnGetAsync(cancellationToken);
            return Page();
        }

        var tlp = TlpLevels.IsValid(AdHocTlp) ? TlpLevels.Normalize(AdHocTlp) : TlpLevels.Clear;
        var now = DateTimeOffset.UtcNow.ToString("O");

        if (hasRawText)
        {
            var textResult = AdHocDocumentParser.NormalizeRawText(AdHocTitle, AdHocSourceLabel, AdHocRawText);
            if (!textResult.Success)
            {
                ModelState.AddModelError(nameof(AdHocRawText), textResult.ErrorMessage!);
                await OnGetAsync(cancellationToken);
                return Page();
            }

            var duplicateResult = CheckExistingAdHoc(textResult.SyntheticUrl!, "This report text is already");
            if (duplicateResult is not null) return duplicateResult;

            database.Execute(
                "INSERT INTO articles(feed_id,feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,content_text,tlp,ai_manual_override) VALUES(NULL,?,?,?,?,?,?,?,?,?,1)",
                textResult.FeedTitle!, textResult.Title!, textResult.SyntheticUrl!, "Submitted for one-off analysis.", null, now, "pending", textResult.ContentText!, tlp);
            Notice = $"Report text added to your inbox ({tlp}) and analysis queued. Follow its progress below.";
            return RedirectToPage();
        }

        Uri? uri = null;
        if (hasUrl && (AdHocUrl.Length > 2048 || !Uri.TryCreate(AdHocUrl, UriKind.Absolute, out uri) || uri.Scheme is not ("https" or "http") || !string.IsNullOrEmpty(uri.UserInfo)))
        {
            ModelState.AddModelError(nameof(AdHocUrl), "Enter a valid public HTTP or HTTPS website URL.");
            await OnGetAsync(cancellationToken);
            return Page();
        }

        string? screenshotDataUrl = null;
        string? screenshotHash = null;
        if (AdHocFile is { } file)
        {
            if (file.Length == 0)
            {
                ModelState.AddModelError(nameof(AdHocFile), "The uploaded file is empty.");
                await OnGetAsync(cancellationToken);
                return Page();
            }

            if (file.Length > AdHocDocumentParser.MaxPdfBytes)
            {
                ModelState.AddModelError(nameof(AdHocFile), "Choose a file smaller than 20 MB.");
                await OnGetAsync(cancellationToken);
                return Page();
            }

            var bytes = await ReadFormFileBytesAsync(file, cancellationToken);
            if (bytes is null)
            {
                ModelState.AddModelError(nameof(AdHocFile), "The uploaded file could not be read completely.");
                await OnGetAsync(cancellationToken);
                return Page();
            }

            var mediaType = DetectImageMediaType(bytes);
            if (mediaType is not null)
            {
                if (bytes.Length > 8_000_000)
                {
                    ModelState.AddModelError(nameof(AdHocFile), "Choose an image smaller than 8 MB.");
                    await OnGetAsync(cancellationToken);
                    return Page();
                }

                screenshotHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
                screenshotDataUrl = $"data:{mediaType};base64,{Convert.ToBase64String(bytes)}";
            }
            else if (AdHocDocumentParser.HasPdfMagicBytes(bytes) || string.Equals(Path.GetExtension(file.FileName), ".pdf", StringComparison.OrdinalIgnoreCase))
            {
                if (hasUrl)
                {
                    ModelState.AddModelError(nameof(AdHocUrl), "Post URL can only be combined with an image screenshot, not a PDF or text document.");
                    await OnGetAsync(cancellationToken);
                    return Page();
                }

                var pdfResult = AdHocDocumentParser.ExtractPdf(bytes, file.FileName);
                if (!pdfResult.Success)
                {
                    ModelState.AddModelError(nameof(AdHocFile), pdfResult.ErrorMessage!);
                    await OnGetAsync(cancellationToken);
                    return Page();
                }

                var duplicateResult = CheckExistingAdHoc(pdfResult.SyntheticUrl!, "This PDF is already");
                if (duplicateResult is not null) return duplicateResult;

                var pdfTitle = AdHocDocumentParser.CleanTitle(AdHocTitle, pdfResult.Title!);
                var pdfFeedTitle = AdHocDocumentParser.BuildFeedTitle(AdHocSourceLabel, "PDF report");

                database.Execute(
                    "INSERT INTO articles(feed_id,feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,content_text,tlp,ai_manual_override) VALUES(NULL,?,?,?,?,?,?,?,?,?,1)",
                    pdfFeedTitle, pdfTitle, pdfResult.SyntheticUrl!, "Submitted for one-off analysis.", null, now, "pending", pdfResult.ContentText!, tlp);
                Notice = pdfResult.WasTruncated
                    ? string.Format(System.Globalization.CultureInfo.InvariantCulture, "PDF added to your inbox ({0}; {1} pages extracted, truncated at {2:N0} characters) and analysis queued.", tlp, pdfResult.PageCount, AdHocDocumentParser.MaxContentChars)
                    : $"PDF added to your inbox ({tlp}; {pdfResult.PageCount} {(pdfResult.PageCount == 1 ? "page" : "pages")} extracted) and analysis queued.";
                return RedirectToPage();
            }
            else if (AdHocDocumentParser.IsTextDocumentFileName(file.FileName))
            {
                if (hasUrl)
                {
                    ModelState.AddModelError(nameof(AdHocUrl), "Post URL can only be combined with an image screenshot, not a PDF or text document.");
                    await OnGetAsync(cancellationToken);
                    return Page();
                }

                var textFileResult = AdHocDocumentParser.ExtractTextFile(bytes, file.FileName, AdHocTitle, AdHocSourceLabel);
                if (!textFileResult.Success)
                {
                    ModelState.AddModelError(nameof(AdHocFile), textFileResult.ErrorMessage!);
                    await OnGetAsync(cancellationToken);
                    return Page();
                }

                var duplicateResult = CheckExistingAdHoc(textFileResult.SyntheticUrl!, "This document is already");
                if (duplicateResult is not null) return duplicateResult;

                database.Execute(
                    "INSERT INTO articles(feed_id,feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,content_text,tlp,ai_manual_override) VALUES(NULL,?,?,?,?,?,?,?,?,?,1)",
                    textFileResult.FeedTitle!, textFileResult.Title!, textFileResult.SyntheticUrl!, "Submitted for one-off analysis.", null, now, "pending", textFileResult.ContentText!, tlp);
                Notice = $"Document added to your inbox ({tlp}) and analysis queued. Follow its progress below.";
                return RedirectToPage();
            }
            else
            {
                ModelState.AddModelError(nameof(AdHocFile), "Choose a PNG, JPEG, WebP, PDF, Markdown (.md), or text (.txt) file.");
                await OnGetAsync(cancellationToken);
                return Page();
            }
        }

        var articleUrl = uri is not null
            ? uri.GetComponents(UriComponents.HttpRequestUrl, UriFormat.UriEscaped)
            : $"https://screenshot.invalid/{screenshotHash}";
        var existingRedirect = CheckExistingAdHoc(articleUrl, "This page is already");
        if (existingRedirect is not null) return existingRedirect;

        var pageName = uri is null ? "Social post screenshot" : Uri.UnescapeDataString(uri.Segments.LastOrDefault()?.Trim('/') ?? "");
        if (string.IsNullOrWhiteSpace(pageName)) pageName = uri?.Host ?? "Social post screenshot";
        if (pageName.Length > 400) pageName = pageName[..400];
        var feedTitle = uri is null ? "Ad hoc · Screenshot" : $"Ad hoc · {uri.Host}";
        database.Execute("INSERT INTO articles(feed_id,feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,screenshot_data_url,tlp,ai_manual_override) VALUES(NULL,?,?,?,?,?,?,?,?,?,1)",
            feedTitle, pageName, articleUrl, "Submitted for one-off analysis.", null, now, "pending", screenshotDataUrl, tlp);
        Notice = screenshotDataUrl is null ? $"Page added to your inbox ({tlp}) and analysis queued. Follow its progress below." : $"Screenshot added to your inbox ({tlp}). AI extraction and analysis are queued.";
        return RedirectToPage();
    }

    private IActionResult? CheckExistingAdHoc(string articleUrl, string prefix)
    {
        var existing = database.Query("SELECT id,ai_status FROM articles WHERE url=? ORDER BY id DESC LIMIT 1", articleUrl).FirstOrDefault();
        if (existing is null) return null;

        var existingId = long.Parse(existing["id"]!);
        var status = existing["ai_status"] ?? "pending";
        if (status == "failed")
        {
            analyzer.QueueAnalysis(existingId, manualOverride: true);
            Notice = $"{prefix} in your inbox. Its failed analysis has been queued to retry.";
        }
        else
        {
            Notice = status == "analyzed"
                ? $"{prefix} analyzed in your inbox; no duplicate analysis was queued."
                : $"{prefix} in your inbox and its analysis is queued or in progress.";
        }
        return RedirectToPage();
    }

    private static async Task<byte[]?> ReadFormFileBytesAsync(IFormFile file, CancellationToken cancellationToken)
    {
        var bytes = new byte[file.Length];
        await using var stream = file.OpenReadStream();
        var offset = 0;
        while (offset < bytes.Length)
        {
            var read = await stream.ReadAsync(bytes.AsMemory(offset), cancellationToken);
            if (read == 0) break;
            offset += read;
        }
        return offset == bytes.Length ? bytes : null;
    }

    private static string? DetectImageMediaType(byte[] bytes)
    {
        if (bytes.Length >= 8 && bytes.AsSpan(0, 8).SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 })) return "image/png";
        if (bytes.Length >= 3 && bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff) return "image/jpeg";
        if (bytes.Length >= 12 && System.Text.Encoding.ASCII.GetString(bytes, 0, 4) == "RIFF" && System.Text.Encoding.ASCII.GetString(bytes, 8, 4) == "WEBP") return "image/webp";
        return null;
    }
}
