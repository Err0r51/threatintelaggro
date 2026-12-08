using System.Text.Json;
using System.Text.RegularExpressions;

namespace ThreatIntelAggro;

public sealed partial class ArticleGroupingService
{
    private List<Candidate> BuildTopicCandidates(Article[] articles)
    {
        var evidence = articles.ToDictionary(a => a.Id, a => ExtractEvidence(a.Row));
        var anchors = new Dictionary<string, (string Label, string Reason, HashSet<long> Members)>(StringComparer.Ordinal);
        // Core membership is computed once. Reference additions never become propagation sources.
        var cores = new Dictionary<long, HashSet<string>>();
        foreach (var article in articles.OrderBy(a => a.Id))
        {
            var keys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var signal in evidence[article.Id].Signals.Where(s => s.UsedByCurrentRules && (s.Kind is "CVE" or "GHSA" or "campaign")))
            {
                keys.Add(signal.Key);
                Add(signal.Key, signal.Value, signal.Kind == "campaign" ? "Named campaign with original-article support and corroborating incident evidence." : $"Shared exact {signal.Kind} identifier.", article.Id);
            }
            cores[article.Id] = keys;
        }
        var byUrl = articles.Where(a => a.CanonicalUrl.Length > 0).GroupBy(a => a.CanonicalUrl, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.Ordinal);
        foreach (var article in articles.OrderBy(a => a.Id))
        foreach (var reference in evidence[article.Id].Signals.Where(s => s.Kind == "reference" && s.UsedByCurrentRules))
        {
            if (!byUrl.TryGetValue(reference.Key, out var targets)) continue;
            var keys = targets.SelectMany(a => cores[a.Id]).Distinct(StringComparer.Ordinal).ToArray();
            if (keys.Length != 1 || (cores[article.Id].Count > 0 && !cores[article.Id].Contains(keys[0]))) continue;
            var supportedClaim = keys[0].StartsWith("topic:campaign:", StringComparison.Ordinal) && evidence[article.Id].Signals.Any(s =>
                s.Kind == "campaign" && s.SupportedByOriginalArticle && HasCampaignName(s.Value) &&
                (s.Basis is "source_reported" or "inferred") && (s.Confidence is "high" or "medium") &&
                s.SourceIds.Intersect(reference.SourceIds, StringComparer.Ordinal).Any());
            var supportedAlias = keys[0].StartsWith("topic:campaign:", StringComparison.Ordinal) && evidence[article.Id].Signals.Any(s =>
                s.Kind == "campaign" && s.Key == keys[0] && s.Basis == "source_reported" && (s.Confidence is "high" or "medium") &&
                s.SourceIds.Intersect(reference.SourceIds, StringComparer.Ordinal).Any()) &&
                evidence[article.Id].Signals.Where(s => s.Kind == "product" && s.UsedByCurrentRules).Select(s => s.Key)
                    .Intersect(targets.SelectMany(t => evidence[t.Id].Signals).Where(s => s.Kind == "product" && s.UsedByCurrentRules).Select(s => s.Key), StringComparer.Ordinal).Any();
            if (!cores[article.Id].Contains(keys[0]) && !supportedClaim && !supportedAlias) continue;
            var anchor = anchors[keys[0]];
            Add(keys[0], anchor.Label, anchor.Reason, article.Id);
        }

        // A shared citation alone is not enough. Each member must tie an original-article
        // campaign claim to this exact report. Inferred descriptions can corroborate an
        // explicit campaign claim, but cannot independently create a campaign identity.
        var reportClaims = new Dictionary<string, List<(long Id, GroupingSignal Campaign, GroupingSignal Reference)>>(StringComparer.Ordinal);
        foreach (var article in articles.OrderBy(a => a.Id))
        {
            var item = evidence[article.Id];
            if (item.AnalysisCondition != "eligible") continue;
            var references = item.Signals.Where(s => s.Kind == "reference" && s.UsedByCurrentRules && s.ReferenceKind == "related_report" && SpecificReport(s))
                .Where(s => s.Key != article.CanonicalUrl).ToArray();
            foreach (var claim in item.Signals.Where(s => s.Kind == "campaign" && s.SupportedByOriginalArticle && HasCampaignName(s.Value) &&
                (s.Basis is "source_reported" or "inferred") && (s.Confidence is "high" or "medium")))
            foreach (var reference in references.Where(r => r.SourceIds.Intersect(claim.SourceIds, StringComparer.Ordinal).Any()))
            {
                if (!reportClaims.TryGetValue(reference.Key, out var claims)) reportClaims[reference.Key] = claims = [];
                claims.Add((article.Id, claim, reference));
            }
        }
        foreach (var (url, claims) in reportClaims.OrderBy(x => x.Key, StringComparer.Ordinal))
        {
            var named = claims.Where(c => c.Campaign.UsedByCurrentRules).Select(c => c.Campaign.Key).Distinct(StringComparer.Ordinal).ToArray();
            if (named.Length != 1) continue; // Conflicting campaign identities need review, not a merge.
            var participants = claims.Select(c => c.Id).Distinct().Order().ToArray();
            if (participants.Length < 2) continue;
            // Report identity stays independent of member IDs and changes to descriptive
            // campaign labels. A named campaign may overlap this incident anchor.
            var key = "topic:report:" + Hash(url);
            var label = claims[0].Reference.ReferenceTitle!;
            foreach (var id in participants) Add(key, label, "Original-article campaign claims corroborated by the same specific report.", id);
        }
        AppendAcceptedAiCandidates(articles, Add);
        return anchors.Where(x => x.Value.Members.Count >= 2).OrderBy(x => x.Key, StringComparer.Ordinal)
            .Select(x => new Candidate(x.Key, "topic", x.Value.Label, x.Value.Reason, x.Value.Members.Order().ToArray())).ToList();

        void Add(string key, string label, string reason, long id)
        {
            if (!anchors.TryGetValue(key, out var anchor)) anchors[key] = anchor = (label, reason, []);
            anchor.Members.Add(id);
        }
    }

    internal static bool IsSpecificReportSignal(GroupingSignal reference) => SpecificReport(reference);

    private void AppendAcceptedAiCandidates(Article[] articles, Action<string, string, string, long> add)
    {
        if (!ArticleGroupingAiSettings.Read(database).Enabled) return;
        if (database.ScalarInt("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='article_group_ai_reviews'") == 0)
            return;

        var activeIds = articles.Select(a => a.Id).ToHashSet();
        var reviews = database.Query(
            "SELECT left_article_id,right_article_id,anchor_key,anchor_label FROM article_group_ai_reviews WHERE accepted=1 ORDER BY updated_utc DESC, cache_key ASC");
        foreach (var review in reviews)
        {
            var leftId = ParseId(review.GetValueOrDefault("left_article_id"));
            var rightId = ParseId(review.GetValueOrDefault("right_article_id"));
            var anchorKey = review.GetValueOrDefault("anchor_key") ?? "";
            var label = CleanLabel(review.GetValueOrDefault("anchor_label"));
            if (!activeIds.Contains(leftId) || !activeIds.Contains(rightId) || leftId == rightId || anchorKey.Length == 0)
                continue;

            var key = "topic:ai:" + Hash(anchorKey);
            var safeLabel = label.Length >= 2 ? label : "AI-reviewed incident match";
            const string reason = "AI-reviewed incident/campaign match with validated source citations.";
            add(key, safeLabel, reason, leftId);
            add(key, safeLabel, reason, rightId);
        }
    }

    private static bool SpecificReport(GroupingSignal reference)
    {
        if (string.IsNullOrWhiteSpace(reference.ReferenceTitle)) return false;
        var uri = new Uri(reference.Key);
        if (uri.AbsolutePath.Trim('/').Length < 8) return false;
        // Reject collection/index pages and broad background reports independently of publisher.
        return !Regex.IsMatch(uri.AbsolutePath, @"/(category|tag|tags|search|archive|archives)(/|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            && !Regex.IsMatch(reference.ReferenceTitle, @"\b(overview|roundup|round-up|weekly|monthly|tracker|trends|index|documentation)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    private sealed record TopicReviewResolution(List<Candidate> Candidates, IReadOnlyList<object> Decisions);

    private TopicReviewResolution ResolveTopicReviews(List<Candidate> candidates)
    {
        var decisions = new List<object>();
        // Old exported snapshots predate the explicit review marker and remain readable.
        var marker = database.Query("PRAGMA table_info(article_group_overrides)").Any(r => r["name"] == "reviewed") ? " OR reviewed=1" : "";
        var reviewed = database.Query($"SELECT group_key FROM article_group_overrides WHERE manual_label IS NOT NULL OR ignored=1{marker} UNION SELECT group_key FROM article_group_exclusions")
            .Select(r => r["group_key"]!).Where(k => k.StartsWith("topic:", StringComparison.Ordinal)).ToHashSet(StringComparer.Ordinal);
        if (reviewed.Count == 0) return new(candidates, decisions);
        var previous = database.Query("SELECT group_key,members_json FROM article_group_identity UNION ALL SELECT group_key,members_json FROM article_group_cache")
            .GroupBy(r => r["group_key"]!, StringComparer.Ordinal).ToDictionary(g => g.Key,
                g => g.SelectMany(r => JsonSerializer.Deserialize<string[]>(r["members_json"]!) ?? []).Select(ParseId).Where(id => id > 0).ToHashSet(), StringComparer.Ordinal);
        var cached = database.Query("SELECT group_key,fallback_label,reason FROM article_group_cache").ToDictionary(r => r["group_key"]!, StringComparer.Ordinal);
        var excludedMembers = database.Query("SELECT group_key,article_id FROM article_group_exclusions")
            .GroupBy(r => r["group_key"]!, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Select(r => ParseId(r["article_id"])).ToArray(), StringComparer.Ordinal);
        foreach (var key in reviewed.Order(StringComparer.Ordinal))
        {
            if (!previous.TryGetValue(key, out var members))
            {
                var existing = candidates.FirstOrDefault(c => c.Key == key);
                if (existing is not null) members = existing.MemberIds.ToHashSet();
                else
                {
                    var parts = key.Split(':');
                    if (parts.Length != 4 || parts[1] != "reference") continue;
                    members = new[] { ParseId(parts[2]), ParseId(parts[3]) }.Where(id => id > 0).ToHashSet();
                }
            }
            members.UnionWith(candidates.FirstOrDefault(c => c.Key == key)?.MemberIds ?? []);
            members.UnionWith(excludedMembers.GetValueOrDefault(key) ?? []);
            // Do not silently migrate a reviewed relationship to a different anchor. Retain
            // its identity and block overlapping replacements, including exclusion bypasses.
            var blocked = candidates.Where(c => !reviewed.Contains(c.Key) && c.MemberIds.Intersect(members).Take(2).Count() >= 2 &&
                (c.Key.StartsWith("topic:report:", StringComparison.Ordinal) || !candidates.Any(x => x.Key == key))).ToArray();
            foreach (var candidate in blocked)
            {
                candidates.Remove(candidate);
                decisions.Add(new { action = "blocked_reviewed_overlap", proposedKey = candidate.Key, reviewedKey = key });
            }
            if (candidates.Any(c => c.Key == key)) continue;
            candidates.Add(new Candidate(key, "topic", cached.GetValueOrDefault(key)?.GetValueOrDefault("fallback_label") ?? "Reviewed reporting relationship",
                "Preserved analyst-reviewed relationship; automatic migration would change its evidence anchor.", members.Order().ToArray()));
            decisions.Add(new { action = "retained_reviewed_identity", reviewedKey = key });
        }
        return new(candidates.OrderBy(c => c.Key, StringComparer.Ordinal).ToList(), decisions);
    }
}
