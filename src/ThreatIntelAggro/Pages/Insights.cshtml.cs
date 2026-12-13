using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ThreatIntelAggro.Pages;

public sealed partial class InsightsModel(AppDatabase database, AiUsageService? aiUsage = null, IConfiguration? configuration = null) : PageModel
{
    public const int DefaultTreemapLimit = 30;
    private const double ChartLeft = 44d;
    private const double ChartRight = 444d;
    private const double ChartTop = 24d;
    private const double ChartBottom = 148d;
    private const double ChartHeight = ChartBottom - ChartTop;

    private static readonly (string Key, string Label, string Field)[] CategoryDefinitions =
    [
        ("vendors", "VENDORS", "vendors"),
        ("industries", "INDUSTRIES", "industries"),
        ("actors", "THREAT ACTORS", "threat_actors")
    ];

    public int Days { get; private set; } = 30;
    public string Scope { get; private set; } = "nondiscard";
    public bool FollowedOnly { get; private set; }
    public int ArticleCount { get; private set; }
    public int ScopedAnalyzedCount { get; private set; }
    public int ExcludedDiscardCount { get; private set; }
    public bool HasPriorWindowData { get; private set; }

    public int FollowedTotalCount { get; private set; }
    public int FollowedMatchedCount { get; private set; }
    public int FollowedReportCount { get; private set; }
    public int FollowedCriticalCount { get; private set; }
    public IReadOnlyList<FollowedEntityHit> FollowedHits { get; private set; } = [];

    public IReadOnlyList<InsightCategory> Categories { get; private set; } = [];
    public IReadOnlyList<InsightEntity> AllEntities { get; private set; } = [];
    public IReadOnlyList<ActivityBucket> Activity { get; private set; } = [];
    public IReadOnlyList<InsightEntity> RisingEntities { get; private set; } = [];
    public IReadOnlyList<InsightEntity> CoMentionEntities { get; private set; } = [];
    public IReadOnlyList<CoMentionRow> CoMentionRows { get; private set; } = [];
    public IReadOnlyDictionary<string, string[]> RelatedEntityKeys { get; private set; } = new Dictionary<string, string[]>();
    public int CoMentionMaximum { get; private set; }
    public IReadOnlyList<BipartiteMatrix> BipartiteMatrices { get; private set; } = [];

    public int RawMitreCount { get; private set; }
    public int CanonicalMitreCount { get; private set; }
    public IReadOnlyList<MitreTechniqueInsight> TopMitreTechniques { get; private set; } = [];
    public int DistinctCveCount { get; private set; }
    public int DistinctMalwareCount { get; private set; }
    public int DistinctCampaignCount { get; private set; }
    public int DistinctCountryCount { get; private set; }
    public IReadOnlyList<ThreatObjectInsight> TopCves { get; private set; } = [];
    public IReadOnlyList<ThreatObjectInsight> TopMalware { get; private set; } = [];
    public IReadOnlyList<ThreatObjectInsight> TopCampaigns { get; private set; } = [];
    public IReadOnlyList<ThreatObjectInsight> TopCountries { get; private set; } = [];

    public string ActivityLinePoints => PointsFor(bucket => bucket.Y);
    public string ActivityCriticalPoints => PointsFor(bucket => bucket.CriticalY);
    public string ActivityNovelPoints => PointsFor(bucket => bucket.NovelY);
    public string ActivityExistingPoints => PointsFor(bucket => bucket.ExistingY);
    public string ActivityAreaPoints => FormattableString.Invariant($"{ChartLeft:0.##},{ChartBottom:0.##} {ActivityLinePoints} {ChartRight:0.##},{ChartBottom:0.##}");
    public int ActivityMaxValue => Math.Max(1, Activity.Count == 0 ? 0 : Activity.Max(bucket => bucket.ArticleCount));

    public string ActivityDateLabelMarkup(ActivityBucket bucket)
    {
        var hiddenClass = bucket.ShowLabel ? "" : " insight-activity-date-hidden";
        return FormattableString.Invariant($"<text class=\"insight-activity-date-label{hiddenClass}\" x=\"{bucket.X:0.##}\" y=\"174\">{HtmlEncoder.Default.Encode(bucket.Label)}</text>");
    }

    public string PeriodLabel => Days == 1 ? "LAST 24 HOURS" : $"LAST {Days} DAYS";

    public string ScopeLabel => Scope switch
    {
        "critical" => "TIME-CRITICAL ONLY",
        "all" => "ALL ANALYZED",
        _ => "NON-DISCARD"
    };

    public int ReportCoveragePercent => ScopedAnalyzedCount == 0 ? 0 : (int)Math.Round(100d * ArticleCount / ScopedAnalyzedCount);

    public string EntityDataJson { get; private set; } = "[]";
    public string AiPeriod { get; private set; } = "month";
    public AiUsageTelemetry AiTelemetry { get; private set; } = new(
        "month",
        "CURRENT MONTH (UTC)",
        30,
        new AiUsageTotals(0, 0, 0, 0, 0m, 0, 0),
        new AiUsageTotals(0, 0, 0, 0, 0m, 0, 0),
        new AiUsageTotals(0, 0, 0, 0, 0m, 0, 0),
        new AiBudgetStatus(false, false, DateTimeOffset.UtcNow, 0, null, 0, null, 0m, null, 0m, null, []),
        [],
        [],
        []);

    public void OnGet(int days = 30, string? scope = null, bool followedOnly = false, string? aiPeriod = null)
    {
        Days = days is 7 or 30 or 90 or 365 ? days : 30;
        Scope = scope is "critical" or "all" or "nondiscard" ? scope : "nondiscard";
        FollowedOnly = followedOnly;
        AiPeriod = aiPeriod is "today" or "month" or "window" ? aiPeriod : "month";

        var now = DateTimeOffset.UtcNow;
        var currentStart = now.AddDays(-Days);
        var previousStart = currentStart.AddDays(-Days);

        var follows = database.Query("SELECT kind,name FROM briefing_follows WHERE is_enabled=1")
            .Select(row => (Kind: (row.GetValueOrDefault("kind") ?? "").Trim().ToLowerInvariant(), Name: (row.GetValueOrDefault("name") ?? "").Trim()))
            .Where(item => item.Name.Length > 0 && item.Kind is "vendor" or "industry" or "product")
            .ToArray();
        FollowedTotalCount = follows.Length;
        var followedVendorSet = follows.Where(x => x.Kind == "vendor").Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var followedIndustrySet = follows.Where(x => x.Kind == "industry").Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var followedProductSet = follows.Where(x => x.Kind == "product").Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var articles = database.Query(
            "SELECT id,title,category,COALESCE(published_utc,first_seen_utc) AS observed_utc,analysis_json FROM articles WHERE ai_status='analyzed' AND analysis_json IS NOT NULL AND COALESCE(published_utc,first_seen_utc) >= ? ORDER BY COALESCE(published_utc,first_seen_utc) DESC",
            previousStart.ToString("O"));

        var entities = CategoryDefinitions.ToDictionary(
            definition => definition.Key,
            _ => new Dictionary<string, MutableEntity>(StringComparer.OrdinalIgnoreCase),
            StringComparer.Ordinal);

        var activityAll = new int[12];
        var activityCritical = new int[12];
        var activityNovel = new int[12];
        var activityExisting = new int[12];
        var articleIdsWithEntities = new HashSet<long>();
        var coMentionCounts = new Dictionary<string, int>(StringComparer.Ordinal);

        var followedHitsMap = new Dictionary<string, MutableFollowedHit>(StringComparer.OrdinalIgnoreCase);
        var followedReportIds = new HashSet<long>();
        var followedCriticalIds = new HashSet<long>();

        var rawMitreVariants = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var mitreAggregates = new Dictionary<string, MutableMitre>(StringComparer.OrdinalIgnoreCase);
        var cveAggregates = new Dictionary<string, MutableObject>(StringComparer.OrdinalIgnoreCase);
        var malwareAggregates = new Dictionary<string, MutableObject>(StringComparer.OrdinalIgnoreCase);
        var campaignAggregates = new Dictionary<string, MutableObject>(StringComparer.OrdinalIgnoreCase);
        var countryAggregates = new Dictionary<string, MutableObject>(StringComparer.OrdinalIgnoreCase);

        var scopedCount = 0;
        var discardCount = 0;
        var priorScopedCount = 0;

        foreach (var article in articles)
        {
            if (!long.TryParse(article.GetValueOrDefault("id"), out var articleId) ||
                !DateTimeOffset.TryParse(article.GetValueOrDefault("observed_utc"), out var observedUtc) ||
                string.IsNullOrWhiteSpace(article.GetValueOrDefault("analysis_json"))) continue;

            var articleCategory = ArticleCategories.Normalize(article.GetValueOrDefault("category"));
            var isCurrent = observedUtc >= currentStart;

            if (isCurrent && articleCategory.Equals(ArticleCategories.Discard, StringComparison.OrdinalIgnoreCase))
                discardCount++;

            if (!MatchesScope(articleCategory, Scope)) continue;

            try
            {
                using var document = JsonDocument.Parse(article["analysis_json"]!);
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object) continue;

                var articleVendors = IocIndex.Values(root, "vendors");
                var articleIndustries = IocIndex.Values(root, "industries");
                var articleProducts = IocIndex.Values(root, "products");
                var isCritical = articleCategory.Equals(ArticleCategories.TimeCritical, StringComparison.OrdinalIgnoreCase);

                if (isCurrent && follows.Length > 0)
                {
                    var matchedInArticle = false;
                    foreach (var v in articleVendors.Where(followedVendorSet.Contains))
                    {
                        matchedInArticle = true;
                        RecordFollowedHit(followedHitsMap, "vendor", "vendors", v, articleId, isCritical);
                    }
                    foreach (var ind in articleIndustries.Where(followedIndustrySet.Contains))
                    {
                        matchedInArticle = true;
                        RecordFollowedHit(followedHitsMap, "industry", "industries", ind, articleId, isCritical);
                    }
                    foreach (var p in articleProducts.Where(followedProductSet.Contains))
                    {
                        matchedInArticle = true;
                        RecordFollowedHit(followedHitsMap, "product", "products", p, articleId, isCritical);
                    }
                    if (matchedInArticle)
                    {
                        followedReportIds.Add(articleId);
                        if (isCritical) followedCriticalIds.Add(articleId);
                    }
                }

                if (FollowedOnly && !(articleVendors.Any(followedVendorSet.Contains) ||
                                      articleIndustries.Any(followedIndustrySet.Contains) ||
                                      articleProducts.Any(followedProductSet.Contains)))
                {
                    continue;
                }

                if (isCurrent) scopedCount++;
                else priorScopedCount++;

                var hasEntities = false;
                var articleEntityIds = new HashSet<string>(StringComparer.Ordinal);
                foreach (var definition in CategoryDefinitions)
                {
                    var values = definition.Key switch
                    {
                        "vendors" => articleVendors,
                        "industries" => articleIndustries,
                        _ => IocIndex.Values(root, definition.Field)
                    };

                    foreach (var rawName in values)
                    {
                        hasEntities = true;
                        var isFollowedEntity = (definition.Key == "vendors" && followedVendorSet.Contains(rawName)) ||
                                               (definition.Key == "industries" && followedIndustrySet.Contains(rawName));

                        if (!entities[definition.Key].TryGetValue(rawName, out var aggregate))
                        {
                            aggregate = new MutableEntity(definition.Key, definition.Label, isFollowedEntity);
                            entities[definition.Key].Add(rawName, aggregate);
                        }
                        aggregate.AddObservation(rawName, articleId, isCurrent);
                        if (isCurrent)
                            articleEntityIds.Add(EntityId(definition.Key, aggregate.KeyName));
                    }
                }

                if (!isCurrent) continue;

                if (hasEntities)
                {
                    articleIdsWithEntities.Add(articleId);
                    var elapsedDays = (observedUtc - currentStart).TotalDays;
                    var bucket = Math.Clamp((int)(elapsedDays * activityAll.Length / Days), 0, activityAll.Length - 1);
                    activityAll[bucket]++;
                    if (isCritical)
                        activityCritical[bucket]++;
                    else if (articleCategory.Equals(ArticleCategories.NovelResearch, StringComparison.OrdinalIgnoreCase) ||
                             articleCategory.Equals(ArticleCategories.ActionableIocs, StringComparison.OrdinalIgnoreCase))
                        activityNovel[bucket]++;
                    else
                        activityExisting[bucket]++;

                    var articleEntities = articleEntityIds.Order(StringComparer.Ordinal).ToArray();
                    for (var left = 0; left < articleEntities.Length; left++)
                    for (var right = left + 1; right < articleEntities.Length; right++)
                    {
                        var key = PairKey(articleEntities[left], articleEntities[right]);
                        coMentionCounts[key] = coMentionCounts.GetValueOrDefault(key) + 1;
                    }
                }

                foreach (var rawMitre in IocIndex.Values(root, "mitre_mappings"))
                {
                    rawMitreVariants.Add(rawMitre);
                    var match = MitreIdRegex().Match(rawMitre);
                    var canonicalId = match.Success ? match.Value.ToUpperInvariant() : rawMitre.Trim();
                    if (!mitreAggregates.TryGetValue(canonicalId, out var mAgg))
                    {
                        mAgg = new MutableMitre(canonicalId);
                        mitreAggregates.Add(canonicalId, mAgg);
                    }
                    mAgg.Add(rawMitre, articleId, isCritical);
                }

                foreach (var rawCve in IocIndex.Values(root, "vulnerabilities"))
                {
                    var matches = CveIdRegex().Matches(rawCve);
                    if (matches.Count > 0)
                    {
                        var alias = matches.Count == 1 ? ExtractCveAlias(rawCve, matches[0].Value) : null;
                        foreach (Match match in matches)
                        {
                            var canonicalCve = match.Value.ToUpperInvariant();
                            if (!cveAggregates.TryGetValue(canonicalCve, out var obj))
                            {
                                obj = new MutableObject(canonicalCve);
                                cveAggregates.Add(canonicalCve, obj);
                            }
                            obj.Add(canonicalCve, alias, rawCve, articleId, isCritical);
                        }
                    }
                    else
                    {
                        var canonicalCve = rawCve.Trim();
                        if (!cveAggregates.TryGetValue(canonicalCve, out var obj))
                        {
                            obj = new MutableObject(canonicalCve);
                            cveAggregates.Add(canonicalCve, obj);
                        }
                        obj.Add(canonicalCve, null, rawCve, articleId, isCritical);
                    }
                }

                CollectThreatObjects(malwareAggregates, IocIndex.Values(root, "malware"), articleId, isCritical);
                CollectThreatObjects(campaignAggregates, IocIndex.Values(root, "campaigns"), articleId, isCritical);
                CollectThreatObjects(countryAggregates, IocIndex.Values(root, "targeted_countries"), articleId, isCritical);
            }
            catch (JsonException) { }
        }

        ScopedAnalyzedCount = scopedCount;
        ExcludedDiscardCount = discardCount;
        HasPriorWindowData = priorScopedCount > 0;
        ArticleCount = articleIdsWithEntities.Count;

        FollowedMatchedCount = followedHitsMap.Count;
        FollowedReportCount = followedReportIds.Count;
        FollowedCriticalCount = followedCriticalIds.Count;
        FollowedHits = followedHitsMap.Values
            .OrderByDescending(x => x.ArticleIds.Count)
            .ThenByDescending(x => x.CriticalIds.Count)
            .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .Take(8)
            .Select(x => new FollowedEntityHit(
                x.Name,
                x.Kind,
                x.CategoryKey,
                x.ArticleIds.Count,
                x.CriticalIds.Count,
                x.CategoryKey is "vendors" or "industries" ? EntityId(x.CategoryKey, x.Name) : ""))
            .ToArray();

        Categories = CategoryDefinitions.Select(definition =>
        {
            var categoryEntities = entities[definition.Key].Values
                .Where(entity => entity.CurrentArticleIds.Count > 0)
                .Select(entity => entity.ToInsightEntity())
                .OrderByDescending(entity => entity.ArticleCount)
                .ThenBy(entity => entity.Name, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            return new InsightCategory(definition.Key, definition.Label, categoryEntities.Length, categoryEntities);
        }).ToArray();

        AllEntities = Categories.SelectMany(category => category.Entities)
            .OrderByDescending(entity => entity.ArticleCount)
            .ThenBy(entity => entity.CategoryKey, StringComparer.Ordinal)
            .ThenBy(entity => entity.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var bucketDays = Math.Max(1d, (double)Days / activityAll.Length);
        var maxActivity = activityAll.Max();
        Activity = activityAll.Select((count, index) =>
        {
            var bucketStart = currentStart.AddDays(index * bucketDays).ToLocalTime();
            var bucketEnd = currentStart.AddDays(Math.Min(Days, (index + 1) * bucketDays)).ToLocalTime();
            var rangeLabel = bucketDays <= 1.5
                ? bucketStart.ToString("dd MMM", CultureInfo.InvariantCulture)
                : $"{bucketStart.ToString("dd MMM", CultureInfo.InvariantCulture)} – {bucketEnd.ToString("dd MMM", CultureInfo.InvariantCulture)}";

            return new ActivityBucket(
                bucketStart.ToString("dd MMM", CultureInfo.InvariantCulture),
                rangeLabel,
                count,
                activityCritical[index],
                activityNovel[index],
                activityExisting[index],
                ChartLeft + index * (ChartRight - ChartLeft) / (activityAll.Length - 1),
                YFor(count, maxActivity),
                YFor(activityCritical[index], maxActivity),
                YFor(activityNovel[index], maxActivity),
                YFor(activityExisting[index], maxActivity),
                index is 0 or 3 or 6 or 9 or 11);
        }).ToArray();

        RisingEntities = entities.Values.SelectMany(category => category.Values)
            .Select(entity => entity.ToInsightEntity())
            .Where(entity => entity.ArticleCount > entity.PreviousArticleCount)
            .OrderByDescending(entity => entity.Change)
            .ThenByDescending(entity => entity.ArticleCount)
            .ThenBy(entity => entity.Name, StringComparer.OrdinalIgnoreCase)
            .Take(5)
            .ToArray();

        CoMentionEntities = Categories.SelectMany(category => category.Entities.Take(4)).ToArray();
        CoMentionRows = CoMentionEntities.Select(row => new CoMentionRow(row, CoMentionEntities.Select(column =>
        {
            if (EntityId(row.CategoryKey, row.Name) == EntityId(column.CategoryKey, column.Name))
                return new CoMentionCell(column, null);
            return new CoMentionCell(column, coMentionCounts.GetValueOrDefault(PairKey(
                EntityId(row.CategoryKey, row.Name), EntityId(column.CategoryKey, column.Name))));
        }).ToArray())).ToArray();
        CoMentionMaximum = CoMentionRows.SelectMany(row => row.Cells)
            .Where(cell => cell.ArticleCount.HasValue)
            .Select(cell => cell.ArticleCount!.Value)
            .DefaultIfEmpty(0)
            .Max();

        var vendorsList = Categories.Single(c => c.Key == "vendors").Entities;
        var industriesList = Categories.Single(c => c.Key == "industries").Entities;
        var actorsList = Categories.Single(c => c.Key == "actors").Entities;
        BipartiteMatrices =
        [
            BuildBipartiteMatrix("vi", "VENDORS × INDUSTRIES", "VENDOR", "INDUSTRY", vendorsList.Take(6).ToArray(), industriesList.Take(6).ToArray(), coMentionCounts),
            BuildBipartiteMatrix("ai", "ACTORS × INDUSTRIES", "THREAT ACTOR", "INDUSTRY", actorsList.Take(6).ToArray(), industriesList.Take(6).ToArray(), coMentionCounts),
            BuildBipartiteMatrix("av", "ACTORS × VENDORS", "THREAT ACTOR", "VENDOR", actorsList.Take(6).ToArray(), vendorsList.Take(6).ToArray(), coMentionCounts)
        ];

        var relatedEntities = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var pair in coMentionCounts.Where(pair => pair.Value > 0))
        {
            var keys = pair.Key.Split('\u001e');
            if (keys.Length != 2) continue;
            if (!relatedEntities.TryGetValue(keys[0], out var left)) relatedEntities[keys[0]] = left = new(StringComparer.Ordinal);
            if (!relatedEntities.TryGetValue(keys[1], out var right)) relatedEntities[keys[1]] = right = new(StringComparer.Ordinal);
            left.Add(keys[1]);
            right.Add(keys[0]);
        }
        RelatedEntityKeys = relatedEntities.ToDictionary(pair => pair.Key, pair => pair.Value.ToArray(), StringComparer.Ordinal);

        var detectionCountsByTechnique = LoadDetectionCountsByTechnique();
        RawMitreCount = rawMitreVariants.Count;
        CanonicalMitreCount = mitreAggregates.Count;
        TopMitreTechniques = mitreAggregates.Values
            .OrderByDescending(m => m.ArticleIds.Count)
            .ThenByDescending(m => m.CriticalIds.Count)
            .ThenBy(m => m.CanonicalId, StringComparer.OrdinalIgnoreCase)
            .Take(8)
            .Select(m => new MitreTechniqueInsight(
                m.CanonicalId,
                m.BestDescription(),
                m.BestRawValue(),
                m.ArticleIds.Count,
                m.CriticalIds.Count,
                detectionCountsByTechnique.GetValueOrDefault(m.CanonicalId)))
            .ToArray();

        DistinctCveCount = cveAggregates.Count;
        DistinctMalwareCount = malwareAggregates.Count;
        DistinctCampaignCount = campaignAggregates.Count;
        DistinctCountryCount = countryAggregates.Count;

        var cveEnrichments = VulnerabilityEnrichmentStore.ReadAllEnriched(database);
        TopCves = TopObjectsFrom(cveAggregates, 8)
            .Select(item => cveEnrichments.TryGetValue(item.Name, out var enrichment) ? item with { Enrichment = enrichment } : item)
            .ToArray();
        TopMalware = TopObjectsFrom(malwareAggregates, 8);
        TopCampaigns = TopObjectsFrom(campaignAggregates, 8);
        TopCountries = TopObjectsFrom(countryAggregates, 8);

        EntityDataJson = JsonSerializer.Serialize(AllEntities.Select(entity => new
        {
            key = EntityKey(entity),
            cat = entity.CategoryKey,
            catLabel = entity.CategoryLabel,
            name = entity.Name,
            count = entity.ArticleCount,
            prev = entity.PreviousArticleCount,
            change = entity.Change,
            isNew = entity.IsNew,
            followed = entity.IsFollowed,
            related = RelatedEntityKeys.GetValueOrDefault(EntityKey(entity), []),
            inboxHref = InboxHrefFor(entity),
            graphHref = GraphHrefFor(entity.Name)
        }));

        var usageService = aiUsage ?? new AiUsageService(database, configuration);
        AiTelemetry = usageService.GetTelemetry(AiPeriod, Days);
    }

    public string AiPeriodHref(string period) => Url?.Page("/Insights", null, new
    {
        days = Days,
        scope = Scope,
        followedOnly = FollowedOnly ? "true" : null,
        aiPeriod = period
    }, null, null, "ai-telemetry")
        ?? $"/Insights?days={Days}&scope={Uri.EscapeDataString(Scope)}{(FollowedOnly ? "&followedOnly=true" : "")}&aiPeriod={Uri.EscapeDataString(period)}#ai-telemetry";

    public static string FormatCostEstimate(decimal usd) => AiUsageService.FormatSpend(usd);

    public static int CapPercent(long used, long? cap) => cap is > 0
        ? (int)Math.Clamp(Math.Round(100d * used / cap.Value), 0, 100)
        : 0;

    public static int CapPercent(decimal used, decimal? cap) => cap is > 0m
        ? (int)Math.Clamp(Math.Round((double)(100m * used / cap.Value)), 0, 100)
        : 0;

    public string EntityKey(InsightEntity entity) => entity.IsOther ? "__other__" : EntityId(entity.CategoryKey, entity.Name);
    public string RelatedEntityKeysJson(InsightEntity entity) =>
        entity.IsOther ? "[]" : JsonSerializer.Serialize(RelatedEntityKeys.GetValueOrDefault(EntityKey(entity), []));

    public string InboxHrefFor(InsightEntity entity) => entity.CategoryKey switch
    {
        "vendors" => Url?.Page("/Inbox", new { state = "all", vendor = entity.Name }) ?? $"/Inbox?state=all&vendor={Uri.EscapeDataString(entity.Name)}",
        "industries" => Url?.Page("/Inbox", new { state = "all", industry = entity.Name }) ?? $"/Inbox?state=all&industry={Uri.EscapeDataString(entity.Name)}",
        _ => Url?.Page("/Inbox", new { state = "all", threatActor = entity.Name }) ?? $"/Inbox?state=all&threatActor={Uri.EscapeDataString(entity.Name)}"
    };

    public string GraphHrefFor(string search) =>
        Url?.Page("/Graph", new { ScopeInput = "search", SearchInput = search, DaysInput = Days })
        ?? $"/Graph?ScopeInput=search&SearchInput={Uri.EscapeDataString(search)}&DaysInput={Days}";

    public IReadOnlyList<InsightTreemapTile> TreemapTiles(int maxTiles = DefaultTreemapLimit)
    {
        var sorted = Categories.SelectMany(category => category.Entities)
            .OrderByDescending(entity => entity.ArticleCount)
            .ThenBy(entity => entity.CategoryKey, StringComparer.Ordinal)
            .ThenBy(entity => entity.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (maxTiles > 0 && sorted.Length > maxTiles)
        {
            var top = sorted.Take(maxTiles).ToList();
            var remainderCount = sorted.Length - maxTiles;
            var topWeight = top.Sum(e => Math.Max(1, e.ArticleCount));
            var otherWeight = Math.Max(1, (int)Math.Round(topWeight * 0.14d));
            top.Add(new InsightEntity(
                $"+{remainderCount} other entities",
                "other",
                "LONG TAIL",
                otherWeight,
                0,
                0,
                IsOther: true,
                OtherCount: remainderCount));
            return LayoutTreemap(top.ToArray(), 0, 0, 100, 100);
        }

        return LayoutTreemap(sorted, 0, 0, 100, 100);
    }

    private static string BuildFallbackInboxHref(string? vendor, string? industry, string? threatActor)
    {
        var parts = new List<string> { "state=all" };
        if (!string.IsNullOrWhiteSpace(vendor)) parts.Add($"vendor={Uri.EscapeDataString(vendor)}");
        if (!string.IsNullOrWhiteSpace(industry)) parts.Add($"industry={Uri.EscapeDataString(industry)}");
        if (!string.IsNullOrWhiteSpace(threatActor)) parts.Add($"threatActor={Uri.EscapeDataString(threatActor)}");
        return $"/Inbox?{string.Join("&", parts)}";
    }

    private BipartiteMatrix BuildBipartiteMatrix(
        string id,
        string title,
        string rowLabel,
        string colLabel,
        IReadOnlyList<InsightEntity> rows,
        IReadOnlyList<InsightEntity> cols,
        IReadOnlyDictionary<string, int> coMentionCounts)
    {
        var matrixRows = rows.Select(row =>
        {
            var cells = cols.Select(col =>
            {
                var count = coMentionCounts.GetValueOrDefault(PairKey(EntityId(row.CategoryKey, row.Name), EntityId(col.CategoryKey, col.Name)));
                var vendor = row.CategoryKey == "vendors" ? row.Name : col.CategoryKey == "vendors" ? col.Name : null;
                var industry = row.CategoryKey == "industries" ? row.Name : col.CategoryKey == "industries" ? col.Name : null;
                var actor = row.CategoryKey == "actors" ? row.Name : col.CategoryKey == "actors" ? col.Name : null;
                var href = count > 0
                    ? (Url?.Page("/Inbox", new { state = "all", vendor, industry, threatActor = actor })
                       ?? BuildFallbackInboxHref(vendor, industry, actor))
                    : null;
                return new BipartiteCell(col, count, href);
            }).ToArray();
            return new BipartiteRow(row, cells);
        }).ToArray();

        var max = matrixRows.SelectMany(r => r.Cells).Select(c => c.ArticleCount).DefaultIfEmpty(0).Max();
        return new BipartiteMatrix(id, title, rowLabel, colLabel, cols, matrixRows, max);
    }

    private Dictionary<string, int> LoadDetectionCountsByTechnique()
    {
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var rows = database.Query("SELECT mitre_json, xdr_techniques_json FROM detections WHERE archived=0");
        foreach (var row in rows)
        {
            var seenInDetection = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawField in new[] { row.GetValueOrDefault("mitre_json"), row.GetValueOrDefault("xdr_techniques_json") })
            {
                if (string.IsNullOrWhiteSpace(rawField)) continue;
                foreach (Match match in MitreIdRegex().Matches(rawField))
                    seenInDetection.Add(match.Value.ToUpperInvariant());
            }
            foreach (var id in seenInDetection)
                counts[id] = counts.GetValueOrDefault(id) + 1;
        }
        return counts;
    }

    private static void CollectThreatObjects(
        Dictionary<string, MutableObject> target,
        IEnumerable<string> values,
        long articleId,
        bool isCritical)
    {
        foreach (var raw in values)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var key = raw.Trim();
            if (!target.TryGetValue(key, out var obj))
            {
                obj = new MutableObject(key);
                target.Add(key, obj);
            }
            obj.Add(NormalizeDisplayName(key), null, raw, articleId, isCritical);
        }
    }

    private static IReadOnlyList<ThreatObjectInsight> TopObjectsFrom(Dictionary<string, MutableObject> source, int take) =>
        source.Values
            .OrderByDescending(x => x.ArticleIds.Count)
            .ThenByDescending(x => x.CriticalIds.Count)
            .ThenBy(x => x.BestName(), StringComparer.OrdinalIgnoreCase)
            .Take(take)
            .Select(x => new ThreatObjectInsight(x.BestName(), x.BestSubtitle(), x.BestRawValue(), x.ArticleIds.Count, x.CriticalIds.Count))
            .ToArray();

    private static string? ExtractCveAlias(string raw, string canonicalCve)
    {
        var stripped = raw.Replace(canonicalCve, "", StringComparison.OrdinalIgnoreCase).Trim();
        stripped = stripped.Trim('(', ')', '[', ']', '-', '–', '—', ':', ',', ' ');
        return stripped.Length > 0 ? stripped : null;
    }

    private static void RecordFollowedHit(
        Dictionary<string, MutableFollowedHit> hits,
        string kind,
        string categoryKey,
        string name,
        long articleId,
        bool isCritical)
    {
        var key = $"{kind}\u001f{name}";
        if (!hits.TryGetValue(key, out var hit))
        {
            hit = new MutableFollowedHit(NormalizeDisplayName(name), kind, categoryKey);
            hits.Add(key, hit);
        }
        hit.ArticleIds.Add(articleId);
        if (isCritical) hit.CriticalIds.Add(articleId);
    }

    private static bool MatchesScope(string articleCategory, string scope) => scope switch
    {
        "critical" => articleCategory.Equals(ArticleCategories.TimeCritical, StringComparison.OrdinalIgnoreCase),
        "all" => true,
        _ => !articleCategory.Equals(ArticleCategories.Discard, StringComparison.OrdinalIgnoreCase)
    };

    private string PointsFor(Func<ActivityBucket, double> selector) =>
        string.Join(" ", Activity.Select(bucket => FormattableString.Invariant($"{bucket.X:0.##},{selector(bucket):0.##}")));

    private static double YFor(int count, int maxActivity) =>
        maxActivity == 0 ? ChartBottom : ChartBottom - count * ChartHeight / maxActivity;

    private static IReadOnlyList<InsightTreemapTile> LayoutTreemap(InsightEntity[] entities, double left, double top, double width, double height)
    {
        if (entities.Length == 0) return [];
        var remaining = entities.ToList();
        var tiles = new List<InsightTreemapTile>(entities.Length);
        var remainingWeight = remaining.Sum(Weight);
        while (remaining.Count > 0)
        {
            if (remaining.Count == 1)
            {
                tiles.Add(new InsightTreemapTile(remaining[0], left, top, width, height));
                break;
            }

            var scale = width * height / remainingWeight;
            var shortSide = Math.Min(width, height);
            var row = new List<InsightEntity> { remaining[0] };
            var rowWeight = Weight(row[0]);
            while (row.Count < remaining.Count)
            {
                var candidate = remaining[row.Count];
                var candidateRow = row.Append(candidate).ToArray();
                if (WorstAspect(candidateRow, shortSide, scale) > WorstAspect(row, shortSide, scale)) break;
                row.Add(candidate);
                rowWeight += Weight(candidate);
            }

            var rowArea = rowWeight * scale;
            if (width >= height)
            {
                var stripWidth = rowArea / height;
                var tileTop = top;
                foreach (var entity in row)
                {
                    var tileHeight = Weight(entity) * scale / stripWidth;
                    tiles.Add(new InsightTreemapTile(entity, left, tileTop, stripWidth, tileHeight));
                    tileTop += tileHeight;
                }
                left += stripWidth;
                width = Math.Max(0, width - stripWidth);
            }
            else
            {
                var stripHeight = rowArea / width;
                var tileLeft = left;
                foreach (var entity in row)
                {
                    var tileWidth = Weight(entity) * scale / stripHeight;
                    tiles.Add(new InsightTreemapTile(entity, tileLeft, top, tileWidth, stripHeight));
                    tileLeft += tileWidth;
                }
                top += stripHeight;
                height = Math.Max(0, height - stripHeight);
            }

            remaining.RemoveRange(0, row.Count);
            remainingWeight -= rowWeight;
        }

        return tiles;
    }

    private static double Weight(InsightEntity entity) => Math.Max(1, entity.ArticleCount);

    private static double WorstAspect(IReadOnlyList<InsightEntity> row, double shortSide, double scale)
    {
        if (row.Count == 0 || shortSide <= 0) return double.PositiveInfinity;
        var areas = row.Select(entity => Weight(entity) * scale).ToArray();
        var rowArea = areas.Sum();
        return Math.Max(shortSide * shortSide * areas.Max() / (rowArea * rowArea),
            rowArea * rowArea / (shortSide * shortSide * areas.Min()));
    }

    public string CoMentionOpacity(int? count) => count is null || CoMentionMaximum == 0
        ? "0.08"
        : (0.12 + 0.68 * count.Value / CoMentionMaximum).ToString("0.00", CultureInfo.InvariantCulture);

    public string BipartiteOpacity(int count, int max) => count <= 0 || max <= 0
        ? "0.05"
        : (0.14 + 0.68 * count / max).ToString("0.00", CultureInfo.InvariantCulture);

    public static string NormalizeDisplayName(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.Length == 0) return trimmed;
        // Convert purely all-lowercase prose labels ("government", "financial services") to Title Case,
        // while preserving handles/mixed-case identifiers ("n0n", "iOS", "VMware").
        var hasDigit = trimmed.Any(char.IsDigit);
        var hasUpper = trimmed.Any(char.IsUpper);
        if (hasUpper || hasDigit) return trimmed;

        var words = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < words.Length; i++)
        {
            var word = words[i];
            if (i > 0 && word is "and" or "of" or "for" or "in" or "or" or "the") continue;
            words[i] = char.ToUpper(word[0], CultureInfo.InvariantCulture) + word[1..];
        }
        return string.Join(' ', words);
    }

    private static string EntityId(string category, string name) => $"{category}\u001f{name.ToUpperInvariant()}";
    private static string PairKey(string left, string right) => string.CompareOrdinal(left, right) <= 0 ? $"{left}\u001e{right}" : $"{right}\u001e{left}";

    [GeneratedRegex(@"T\d{4}(?:\.\d{3})?", RegexOptions.IgnoreCase)]
    private static partial Regex MitreIdRegex();

    [GeneratedRegex(@"CVE-\d{4}-\d{4,}", RegexOptions.IgnoreCase)]
    private static partial Regex CveIdRegex();

    private sealed class MutableEntity(string key, string label, bool isFollowed)
    {
        private readonly Dictionary<string, int> _variants = new(StringComparer.Ordinal);
        public string Key { get; } = key;
        public string Label { get; } = label;
        public bool IsFollowed { get; } = isFollowed;
        public HashSet<long> CurrentArticleIds { get; } = [];
        public HashSet<long> PreviousArticleIds { get; } = [];
        public string KeyName => ChooseDisplayName();

        public void AddObservation(string rawName, long articleId, bool isCurrent)
        {
            var trimmed = rawName.Trim();
            _variants[trimmed] = _variants.GetValueOrDefault(trimmed) + 1;
            if (isCurrent) CurrentArticleIds.Add(articleId);
            else PreviousArticleIds.Add(articleId);
        }

        private string ChooseDisplayName()
        {
            var best = _variants
                .OrderByDescending(pair => CasingScore(pair.Key))
                .ThenByDescending(pair => pair.Value)
                .ThenBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase)
                .Select(pair => pair.Key)
                .FirstOrDefault() ?? "";
            return NormalizeDisplayName(best);
        }

        private static int CasingScore(string text)
        {
            var hasUpper = text.Any(char.IsUpper);
            var hasLower = text.Any(char.IsLower);
            if (hasUpper && hasLower) return 3;
            if (hasUpper) return 2;
            return 1;
        }

        public InsightEntity ToInsightEntity() => new(ChooseDisplayName(), Key, Label, CurrentArticleIds.Count,
            CurrentArticleIds.Count - PreviousArticleIds.Count, PreviousArticleIds.Count, IsFollowed: IsFollowed);
    }

    private sealed class MutableFollowedHit(string name, string kind, string categoryKey)
    {
        public string Name { get; } = name;
        public string Kind { get; } = kind;
        public string CategoryKey { get; } = categoryKey;
        public HashSet<long> ArticleIds { get; } = [];
        public HashSet<long> CriticalIds { get; } = [];
    }

    private sealed class MutableMitre(string canonicalId)
    {
        private readonly Dictionary<string, int> _rawCounts = new(StringComparer.Ordinal);
        public string CanonicalId { get; } = canonicalId;
        public HashSet<long> ArticleIds { get; } = [];
        public HashSet<long> CriticalIds { get; } = [];

        public void Add(string raw, long articleId, bool isCritical)
        {
            _rawCounts[raw] = _rawCounts.GetValueOrDefault(raw) + 1;
            ArticleIds.Add(articleId);
            if (isCritical) CriticalIds.Add(articleId);
        }

        public string BestRawValue() => _rawCounts
            .OrderByDescending(x => x.Value)
            .ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
            .Select(x => x.Key)
            .FirstOrDefault() ?? CanonicalId;

        public string BestDescription()
        {
            var raw = BestRawValue();
            var idx = raw.IndexOf(CanonicalId, StringComparison.OrdinalIgnoreCase);
            var rest = idx >= 0 ? raw[(idx + CanonicalId.Length)..] : raw;
            rest = rest.TrimStart(' ', '-', '–', '—', ':');
            return rest.Length > 0 ? rest : CanonicalId;
        }
    }

    private sealed class MutableObject(string key)
    {
        private readonly Dictionary<string, int> _names = new(StringComparer.Ordinal);
        private readonly Dictionary<string, int> _subtitles = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> _raws = new(StringComparer.Ordinal);
        public string Key { get; } = key;
        public HashSet<long> ArticleIds { get; } = [];
        public HashSet<long> CriticalIds { get; } = [];

        public void Add(string displayName, string? subtitle, string raw, long articleId, bool isCritical)
        {
            _names[displayName] = _names.GetValueOrDefault(displayName) + 1;
            if (!string.IsNullOrWhiteSpace(subtitle)) _subtitles[subtitle] = _subtitles.GetValueOrDefault(subtitle) + 1;
            _raws[raw] = _raws.GetValueOrDefault(raw) + 1;
            ArticleIds.Add(articleId);
            if (isCritical) CriticalIds.Add(articleId);
        }

        public string BestName() => _names.OrderByDescending(x => x.Value).Select(x => x.Key).FirstOrDefault() ?? Key;
        public string? BestSubtitle() => _subtitles.OrderByDescending(x => x.Value).Select(x => x.Key).FirstOrDefault();
        public string BestRawValue() => _raws.OrderByDescending(x => x.Value).Select(x => x.Key).FirstOrDefault() ?? Key;
    }
}

public sealed record InsightCategory(string Key, string Label, int EntityCount, IReadOnlyList<InsightEntity> Entities)
{
    public int Top15SharePercent => Entities.Count == 0
        ? 0
        : (int)Math.Round(100d * Entities.Take(15).Sum(e => e.ArticleCount) / Math.Max(1, Entities.Sum(e => e.ArticleCount)));
    public int SingleMentionCount => Entities.Count(e => e.ArticleCount == 1);
}

public sealed record InsightEntity(
    string Name,
    string CategoryKey,
    string CategoryLabel,
    int ArticleCount,
    int Change,
    int PreviousArticleCount,
    bool IsFollowed = false,
    bool IsOther = false,
    int OtherCount = 0)
{
    public bool IsNew => PreviousArticleCount == 0;
}

public sealed record InsightTreemapTile(InsightEntity Entity, double Left, double Top, double Width, double Height)
{
    public string Style => FormattableString.Invariant($"left:calc({Left:0.###}% + 2px);top:calc({Top:0.###}% + 2px);width:calc({Width:0.###}% - 4px);height:calc({Height:0.###}% - 4px);");
}

public sealed record ActivityBucket(
    string Label,
    string DateRangeLabel,
    int ArticleCount,
    int CriticalCount,
    int NovelCount,
    int ExistingCount,
    double X,
    double Y,
    double CriticalY,
    double NovelY,
    double ExistingY,
    bool ShowLabel);

public sealed record CoMentionCell(InsightEntity Entity, int? ArticleCount);
public sealed record CoMentionRow(InsightEntity Entity, IReadOnlyList<CoMentionCell> Cells);

public sealed record FollowedEntityHit(string Name, string Kind, string CategoryKey, int ArticleCount, int CriticalCount, string EntityKey);
public sealed record MitreTechniqueInsight(string Id, string Name, string RawFilterValue, int ArticleCount, int CriticalCount, int DetectionCount);
public sealed record ThreatObjectInsight(string Name, string? Subtitle, string RawFilterValue, int ArticleCount, int CriticalCount, CveEnrichmentRecord? Enrichment = null);
public sealed record BipartiteCell(InsightEntity ColumnEntity, int ArticleCount, string? Href);
public sealed record BipartiteRow(InsightEntity RowEntity, IReadOnlyList<BipartiteCell> Cells);
public sealed record BipartiteMatrix(
    string Id,
    string Title,
    string RowLabel,
    string ColLabel,
    IReadOnlyList<InsightEntity> Columns,
    IReadOnlyList<BipartiteRow> Rows,
    int Maximum);
