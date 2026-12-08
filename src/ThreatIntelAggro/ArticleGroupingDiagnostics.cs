using System.Text.Json;

namespace ThreatIntelAggro;

public sealed partial class ArticleGroupingService
{
    public object CompareStoredGroups()
    {
        var rows = DiagnosticArticles();
        var proposed = Build(rows, "topics", true).Concat(Build(rows, "duplicates", true)).ToArray();
        var stored = ReadStored(rows, "topics", true).Concat(ReadStored(rows, "duplicates", true)).ToArray();
        var before = stored.ToDictionary(g => g.Key, StringComparer.Ordinal);
        var after = proposed.ToDictionary(g => g.Key, StringComparer.Ordinal);
        var changes = before.Keys.Union(after.Keys, StringComparer.Ordinal).Order(StringComparer.Ordinal).Select(key =>
        {
            var old = before.GetValueOrDefault(key);
            var next = after.GetValueOrDefault(key);
            var oldIds = MemberIds(old); var newIds = MemberIds(next);
            return new { key, change = old is null ? "added" : next is null ? "removed" : oldIds.SequenceEqual(newIds) ? "unchanged" : "membership_changed",
                previousMembers = oldIds, proposedMembers = newIds, addedMembers = newIds.Except(oldIds).ToArray(), removedMembers = oldIds.Except(newIds).ToArray() };
        }).Where(x => x.change != "unchanged").ToArray();
        return new
        {
            algorithmVersion = AlgorithmVersion, articleCount = rows.Count,
            state = database.Query("SELECT * FROM article_group_state"),
            summary = new { storedGroups = stored.Length, proposedGroups = proposed.Length, changedGroups = changes.Length,
                storedGroupedArticles = stored.SelectMany(g => MemberIds(g)).Distinct().Count(),
                proposedGroupedArticles = proposed.SelectMany(g => MemberIds(g)).Distinct().Count() },
            changes, storedGroups = stored.Select(GroupReport), proposedGroups = proposed.Select(GroupReport),
            review = ReviewState(),
            reviewMigration = ResolveTopicReviews(BuildTopicCandidates(rows.Select(ReadArticle).ToArray())).Decisions,
            evidence = rows.Select(ExtractEvidence)
        };
    }

    public object ExplainArticle(long id)
    {
        var rows = DiagnosticArticles();
        var row = FindArticle(rows, id);
        var current = Build(rows, "topics", true).Concat(Build(rows, "duplicates", true)).ToArray();
        var stored = ReadStored(rows, "topics", true).Concat(ReadStored(rows, "duplicates", true)).ToArray();
        var all = rows.Select(ReadArticle).ToArray();
        var candidates = ResolveTopicReviews(BuildTopicCandidates(all)).Candidates.Concat(BuildDuplicateCandidates(all)).Where(g => g.MemberIds.Contains(id)).ToArray();
        return new { algorithmVersion = AlgorithmVersion, evidence = ExtractEvidence(row),
            decision = new { candidateCount = candidates.Length,
                retainedGroupCount = current.Count(g => MemberIds(g).Contains(id)),
                explanation = candidates.Length == 0 ? "No current grouping rule found another article with matching evidence." :
                    current.Any(g => MemberIds(g).Contains(id)) ? "Matching groups exist; inspect ignored flags, stored cache, and inbox filters if they are not visible." :
                    "Evidence candidates exist but exclusions leave fewer than two members." },
            storedGroups = stored.Where(g => MemberIds(g).Contains(id)).Select(GroupReport),
            proposedGroups = current.Where(g => MemberIds(g).Contains(id)).Select(GroupReport),
            candidates = candidates.Select(g => new { g.Key, g.Type, g.Reason, g.MemberIds }),
            review = ReviewState(),
            reviewMigration = ResolveTopicReviews(BuildTopicCandidates(all)).Decisions,
            notes = new[] { "Candidates precede exclusions and the minimum two-member check.",
                "Ignored groups are included; inbox filters, ordering, and the 100-card limit are not applied.",
                "Shared references and entities alone do not create a topic. Report anchors require corroborated original-article campaign claims." } };
    }

    public object ExplainPair(long leftId, long rightId)
    {
        if (leftId == rightId) throw new ArgumentException("A pair requires two different article IDs.");
        var rows = DiagnosticArticles();
        var left = ReadArticle(FindArticle(rows, leftId)); var right = ReadArticle(FindArticle(rows, rightId));
        var all = rows.Select(ReadArticle).ToArray();
        var candidates = ResolveTopicReviews(BuildTopicCandidates(all)).Candidates.Concat(BuildDuplicateCandidates(all))
            .Where(g => g.MemberIds.Contains(leftId) && g.MemberIds.Contains(rightId)).ToArray();
        var groups = Build(rows, "topics", true).Concat(Build(rows, "duplicates", true)).ToArray();
        var stored = ReadStored(rows, "topics", true).Concat(ReadStored(rows, "duplicates", true)).ToArray();
        var similarity = SummarySimilarity(left.Summary, right.Summary);
        var days = left.Date is not null && right.Date is not null ? Math.Abs((left.Date.Value - right.Date.Value).TotalDays) : (double?)null;
        var sameTitle = left.NormalizedTitle == right.NormalizedTitle && left.NormalizedTitle.Length >= 24;
        var review = ReviewState();
        var reasons = new List<string>();
        if (left.Identifiers.Select(x => x.Key).Intersect(right.Identifiers.Select(x => x.Key)).Any()) reasons.Add("shared_exact_identifier");
        if (left.Campaigns.Select(x => x.Key).Intersect(right.Campaigns.Select(x => x.Key)).Any()) reasons.Add("shared_verified_campaign");
        if (left.References.Intersect(right.References).Any()) reasons.Add("shared_references_require_original_campaign_claims");
        if (candidates.Any(c => c.Key.StartsWith("topic:report:", StringComparison.Ordinal))) reasons.Add("specific_report_anchor_with_original_campaign_claims");
        if (ExtractEvidence(left.Row).AnalysisCondition != "eligible" || ExtractEvidence(right.Row).AnalysisCondition != "eligible") reasons.Add("analysis_evidence_missing_invalid_unverified_or_not_analyzed");
        if (candidates.Length == 0) reasons.Add("no_current_rule_created_a_shared_candidate");
        else if (!groups.Any(g => MemberIds(g).Contains(leftId) && MemberIds(g).Contains(rightId))) reasons.Add("shared_candidates_removed_by_analyst_exclusions");
        if (groups.Any(g => g.Ignored && MemberIds(g).Contains(leftId) && MemberIds(g).Contains(rightId))) reasons.Add("shared_group_ignored");
        return new { algorithmVersion = AlgorithmVersion, left = ExtractEvidence(left.Row), right = ExtractEvidence(right.Row),
            reasons,
            rules = new {
                sameCanonicalUrl = left.CanonicalUrl.Length > 0 && left.CanonicalUrl == right.CanonicalUrl,
                titleDuplicate = new { sameEligibleTitle = sameTitle, minimumTitleLength = 24, dateDistanceDays = days,
                    maximumDays = DuplicateWindow.TotalDays, summarySimilarity = similarity, minimumSummarySimilarity = DuplicateSummaryThreshold,
                    pairPasses = sameTitle && days is not null && days <= DuplicateWindow.TotalDays && similarity >= DuplicateSummaryThreshold },
                sharedIdentifiers = left.Identifiers.Select(x => x.Key).Intersect(right.Identifiers.Select(x => x.Key)).Order(StringComparer.Ordinal),
                sharedCampaigns = left.Campaigns.Select(x => x.Key).Intersect(right.Campaigns.Select(x => x.Key)).Order(StringComparer.Ordinal),
                supportingSharedProducts = ExtractEvidence(left.Row).Signals.Where(s => s.Kind == "product" && s.UsedByCurrentRules).Select(s => s.Key)
                    .Intersect(ExtractEvidence(right.Row).Signals.Where(s => s.Kind == "product" && s.UsedByCurrentRules).Select(s => s.Key)).Order(StringComparer.Ordinal),
                leftReferencesRight = right.CanonicalUrl.Length > 0 && left.References.Contains(right.CanonicalUrl),
                rightReferencesLeft = left.CanonicalUrl.Length > 0 && right.References.Contains(left.CanonicalUrl),
                sharedReferences = left.References.Intersect(right.References).Order(StringComparer.Ordinal),
                sharedReferencesAloneCreateGroups = false },
            candidates = candidates.Select(g => new { g.Key, g.Type, g.Reason, g.MemberIds }),
            storedGroups = stored.Where(g => MemberIds(g).Contains(leftId) && MemberIds(g).Contains(rightId)).Select(GroupReport),
            proposedGroups = groups.Where(g => MemberIds(g).Contains(leftId) && MemberIds(g).Contains(rightId)).Select(GroupReport),
            review,
            reviewMigration = ResolveTopicReviews(BuildTopicCandidates(all)).Decisions,
            notes = new[] { "A passing pair score alone does not guarantee a duplicate cluster: every member must pass the summary threshold and the cluster must fit within three days.",
                "Analysis mappings require original-source support; references must be fetched. External report anchors additionally require original-article campaign claims and a single explicit campaign identity.",
                "Candidates precede analyst exclusions; ignored groups are included. Inbox filters and member claiming are separate display behavior." } };
    }

    private List<Dictionary<string, string?>> DiagnosticArticles() => database.Query($"SELECT {ArticleColumns} FROM articles ORDER BY id");
    private static Dictionary<string, string?> FindArticle(IEnumerable<Dictionary<string, string?>> rows, long id) =>
        rows.FirstOrDefault(r => ParseId(r.GetValueOrDefault("id")) == id) ?? throw new ArgumentException($"Article {id} does not exist in this snapshot.");
    private object ReviewState()
    {
        var marker = database.Query("PRAGMA table_info(article_group_overrides)").Any(r => r["name"] == "reviewed")
            ? "reviewed" : "CASE WHEN manual_label IS NOT NULL OR ignored=1 THEN 1 ELSE 0 END AS reviewed";
        return new {
            overrides = database.Query($"SELECT group_key,manual_label,ignored,generated_signature,{marker} FROM article_group_overrides ORDER BY group_key"),
            exclusions = database.Query("SELECT group_key,article_id FROM article_group_exclusions ORDER BY group_key,article_id") };
    }
    private static long[] MemberIds(ArticleGroup? group) => group?.Members.Select(m => ParseId(m.Article["id"])).Order().ToArray() ?? [];
    private static object GroupReport(ArticleGroup group) => new { group.Key, group.Type, group.Reason, group.Label, group.LabelSource,
        group.Signature, group.Ignored, members = MemberIds(group) };
}

public static class ArticleGroupingDiagnosticCommand
{
    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        const string usage = "Usage: --grouping-diagnostics compare | explain article <id> | explain pair <left-id> <right-id> --database <snapshot.db> [--algorithm 3]";
        string? temporary = null;
        try
        {
            var words = new List<string>(); string? path = null;
            for (var i = 0; i < args.Length; i++)
            {
                if (args[i] is "--database" or "--algorithm")
                {
                    var option = args[i];
                    if (++i == args.Length) throw new ArgumentException(usage);
                    if (option == "--database") { if (path is not null) throw new ArgumentException(usage); path = args[i]; }
                    else if (args[i] != ArticleGroupingService.AlgorithmVersion.ToString(System.Globalization.CultureInfo.InvariantCulture))
                        throw new ArgumentException($"Only algorithm {ArticleGroupingService.AlgorithmVersion} is supported; compare evaluates it against the stored cache.");
                }
                else words.Add(args[i]);
            }
            long left = 0, right = 0;
            var compare = words.SequenceEqual(new[] { "compare" });
            var article = words.Count == 3 && words[0] == "explain" && words[1] == "article" && long.TryParse(words[2], out left) && left > 0;
            var pair = words.Count == 4 && words[0] == "explain" && words[1] == "pair" && long.TryParse(words[2], out left) && long.TryParse(words[3], out right) && left > 0 && right > 0 && left != right;
            if (path is null || !(compare || article || pair)) throw new ArgumentException(usage);
            temporary = Path.Combine(Path.GetTempPath(), "AggroGroupingDiagnostics", Guid.NewGuid().ToString("N"));
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(temporary);
            else Directory.CreateDirectory(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var snapshot = Path.Combine(temporary, "aggro.db");
            using (var source = AppDatabase.OpenReadOnly(path)) source.BackupTo(snapshot);
            AppDatabase.VerifyBackup(snapshot);
            using var database = AppDatabase.OpenReadOnly(snapshot);
            var service = new ArticleGroupingService(database);
            var result = compare ? service.CompareStoredGroups() : article ? service.ExplainArticle(left) : service.ExplainPair(left, right);
            output.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
            return 0;
        }
        catch (ArgumentException ex) { error.WriteLine(ex.Message); return 2; }
        catch (Exception ex) { error.WriteLine($"Grouping diagnostics failed: {ex.Message}"); return 1; }
        finally { if (temporary is not null && Directory.Exists(temporary)) Directory.Delete(temporary, true); }
    }
}
