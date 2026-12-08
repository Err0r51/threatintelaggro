using System.Security.Cryptography;
using System.Text;

namespace ThreatIntelAggro;

public sealed record RelatedTopicLink(string GroupKey, string Label, int TotalMembers, bool DisplayedOnPage);

public sealed record InboxGroupDisplay(
    ArticleGroup Group,
    IReadOnlyList<Dictionary<string, string?>> DisplayedMembers,
    int TotalMatchingCount);

public sealed record InboxPresentationResult(
    IReadOnlyList<InboxGroupDisplay> Groups,
    IReadOnlyList<Dictionary<string, string?>> UngroupedArticles,
    IReadOnlyDictionary<string, IReadOnlyList<RelatedTopicLink>> RelatedTopicsByArticleId,
    ArticleGroup? FocusedGroup);

public static class ArticleGroupingPresentation
{
    public static InboxPresentationResult BuildInboxDisplay(
        IReadOnlyList<ArticleGroup> logicalGroups,
        IReadOnlyList<Dictionary<string, string?>> matchingArticles,
        string? focusedGroupKey = null,
        int maxItems = 100)
    {
        var matchingById = matchingArticles
            .Where(article => long.TryParse(article.GetValueOrDefault("id"), out _))
            .ToDictionary(article => article["id"]!, article => article, StringComparer.Ordinal);

        if (!string.IsNullOrWhiteSpace(focusedGroupKey))
        {
            var focused = logicalGroups.FirstOrDefault(group => group.Key == focusedGroupKey);
            if (focused is not null)
            {
                var matchingInFocused = focused.Members
                    .Select(member => member.Article.GetValueOrDefault("id"))
                    .Where(id => id is not null && matchingById.ContainsKey(id))
                    .Select(id => matchingById[id!])
                    .ToArray();
                var focusedDisplays = matchingInFocused.Length > 0
                    ? new[] { new InboxGroupDisplay(focused, matchingInFocused, matchingInFocused.Length) }
                    : Array.Empty<InboxGroupDisplay>();
                var focusedRelated = BuildRelatedLinks(logicalGroups, matchingInFocused.Select(m => m["id"]!),
                    id => focused.Key, new HashSet<string>(StringComparer.Ordinal));
                return new InboxPresentationResult(focusedDisplays, Array.Empty<Dictionary<string, string?>>(), focusedRelated, focused);
            }
        }

        // Primary placement is decided from the logical groups before applying inbox filters,
        // so filtering never changes an article's underlying primary topic identity.
        var primaryGroupByArticleId = new Dictionary<string, ArticleGroup>(StringComparer.Ordinal);
        foreach (var group in logicalGroups)
        {
            foreach (var member in group.Members)
            {
                var id = member.Article.GetValueOrDefault("id");
                if (string.IsNullOrEmpty(id)) continue;
                if (!primaryGroupByArticleId.TryGetValue(id, out var current) || ComparePrimaryGroup(group, current) < 0)
                    primaryGroupByArticleId[id] = group;
            }
        }

        var displays = new List<InboxGroupDisplay>();
        var displayedArticleIds = new HashSet<string>(StringComparer.Ordinal);
        var displayedGroupKeys = new HashSet<string>(StringComparer.Ordinal);

        foreach (var group in logicalGroups
            .OrderByDescending(item => item.Members.Count)
            .ThenBy(item => item.Key, StringComparer.Ordinal))
        {
            var allMatching = group.Members
                .Select(member => member.Article.GetValueOrDefault("id"))
                .Where(id => id is not null && matchingById.ContainsKey(id))
                .Select(id => matchingById[id!])
                .ToArray();
            if (allMatching.Length == 0) continue;

            var primaryMatching = allMatching
                .Where(article => primaryGroupByArticleId.GetValueOrDefault(article["id"]!)?.Key == group.Key)
                .ToArray();
            if (primaryMatching.Length == 0) continue;

            // Suppress singletons caused solely by another card owning the remaining matching members;
            // keep legitimate singletons where only one member matched the active filter.
            if (primaryMatching.Length == 1 && allMatching.Length >= 2) continue;

            displays.Add(new InboxGroupDisplay(group, primaryMatching, allMatching.Length));
            displayedGroupKeys.Add(group.Key);
            foreach (var member in primaryMatching)
                displayedArticleIds.Add(member["id"]!);

            if (displays.Count >= maxItems) break;
        }

        var ungrouped = matchingArticles
            .Where(article => !displayedArticleIds.Contains(article["id"] ?? ""))
            .Take(Math.Max(0, maxItems - displays.Count))
            .ToArray();

        var visibleArticleIds = displays
            .SelectMany(display => display.DisplayedMembers)
            .Concat(ungrouped)
            .Select(article => article.GetValueOrDefault("id"))
            .Where(id => !string.IsNullOrEmpty(id))
            .Cast<string>()
            .Distinct(StringComparer.Ordinal);

        var relatedByArticleId = BuildRelatedLinks(
            logicalGroups,
            visibleArticleIds,
            id => displayedArticleIds.Contains(id) ? primaryGroupByArticleId.GetValueOrDefault(id)?.Key : null,
            displayedGroupKeys);

        return new InboxPresentationResult(displays, ungrouped, relatedByArticleId, null);
    }

    public static string AnchorId(string groupKey)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(groupKey ?? ""));
        return "group-" + Convert.ToHexString(hash).ToLowerInvariant()[..12];
    }

    private static IReadOnlyDictionary<string, IReadOnlyList<RelatedTopicLink>> BuildRelatedLinks(
        IReadOnlyList<ArticleGroup> logicalGroups,
        IEnumerable<string> articleIds,
        Func<string, string?> displayedOwnerKey,
        HashSet<string> displayedGroupKeys)
    {
        var groupsByArticle = new Dictionary<string, List<ArticleGroup>>(StringComparer.Ordinal);
        foreach (var group in logicalGroups)
        {
            foreach (var member in group.Members)
            {
                var id = member.Article.GetValueOrDefault("id");
                if (string.IsNullOrEmpty(id)) continue;
                if (!groupsByArticle.TryGetValue(id, out var list))
                    groupsByArticle[id] = list = [];
                list.Add(group);
            }
        }

        var result = new Dictionary<string, IReadOnlyList<RelatedTopicLink>>(StringComparer.Ordinal);
        foreach (var id in articleIds)
        {
            if (!groupsByArticle.TryGetValue(id, out var memberships)) continue;
            var ownerKey = displayedOwnerKey(id);
            var links = memberships
                .Where(group => !string.Equals(group.Key, ownerKey, StringComparison.Ordinal))
                .OrderBy(group => EvidenceStrengthTier(group.Key))
                .ThenByDescending(group => group.Members.Count)
                .ThenBy(group => group.Key, StringComparer.Ordinal)
                .Select(group => new RelatedTopicLink(
                    group.Key,
                    group.Label,
                    group.Members.Count,
                    displayedGroupKeys.Contains(group.Key)))
                .ToArray();
            if (links.Length > 0) result[id] = links;
        }
        return result;
    }

    private static int ComparePrimaryGroup(ArticleGroup left, ArticleGroup right)
    {
        var ignoredOrder = (left.Ignored ? 1 : 0).CompareTo(right.Ignored ? 1 : 0);
        if (ignoredOrder != 0) return ignoredOrder;

        var tierOrder = EvidenceStrengthTier(left.Key).CompareTo(EvidenceStrengthTier(right.Key));
        if (tierOrder != 0) return tierOrder;

        var sizeOrder = right.Members.Count.CompareTo(left.Members.Count);
        if (sizeOrder != 0) return sizeOrder;

        return StringComparer.Ordinal.Compare(left.Key, right.Key);
    }

    // Lower number = stronger anchor evidence for primary card placement.
    private static int EvidenceStrengthTier(string key)
    {
        if (key.StartsWith("duplicate:", StringComparison.Ordinal)) return 0;
        if (key.StartsWith("topic:cve:", StringComparison.Ordinal) || key.StartsWith("topic:ghsa:", StringComparison.Ordinal)) return 1;
        if (key.StartsWith("topic:campaign:", StringComparison.Ordinal)) return 2;
        if (key.StartsWith("topic:report:", StringComparison.Ordinal) || key.StartsWith("topic:ai:", StringComparison.Ordinal)) return 3;
        return 4;
    }
}
