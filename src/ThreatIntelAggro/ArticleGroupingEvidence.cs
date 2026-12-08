using System.Text.Json;
using System.Text.RegularExpressions;

namespace ThreatIntelAggro;

public sealed record GroupingSignal(string Kind, string Value, string Key, string Origin,
    string[] SourceIds, string? Basis, string? Confidence, string? InspectionStatus, bool UsedByCurrentRules,
    string? ReferenceKind = null, string? ReferenceTitle = null, bool SupportedByOriginalArticle = false);

public sealed record ArticleGroupingEvidence(long Id, string Title, string CanonicalUrl,
    string NormalizedTitle, string NormalizedSummary, DateTimeOffset? Date, string AnalysisStatus,
    string? AnalysisError, bool EvidenceVerified, string AnalysisCondition, IReadOnlyList<GroupingSignal> Signals);

public sealed partial class ArticleGroupingService
{
    public static ArticleGroupingEvidence ExtractEvidence(Dictionary<string, string?> row)
    {
        var signals = new List<GroupingSignal>();
        var title = row.GetValueOrDefault("title") ?? "Untitled report";
        var status = row.GetValueOrDefault("ai_status") ?? "";
        var verified = row.GetValueOrDefault("evidence_verified") == "1";
        AddIdentifiers(title, "title", [], null, null, true);
        AddIdentifiers(VisibleSummary(row.GetValueOrDefault("summary")), "summary", [], null, null, true);
        AddIdentifiers(row.GetValueOrDefault("url") ?? "", "url", [], null, null, true);
        var json = row.GetValueOrDefault("analysis_json");
        var condition = string.IsNullOrWhiteSpace(json) ? "missing" : "invalid";
        if (TryParse(json, out var document))
        {
            using (document)
            {
                var eligible = verified && status == "analyzed";
                condition = eligible ? "eligible" : !verified ? "unverified" : "status_not_analyzed";
                var root = document.RootElement;
                var primarySources = new HashSet<string>(StringComparer.Ordinal) { "src_article" };
                if (root.TryGetProperty("references", out var originals) && originals.ValueKind == JsonValueKind.Array)
                    foreach (var original in originals.EnumerateArray())
                        if (StringProperty(original, "kind") == "original" && CanonicalUrl(StringProperty(original, "url")) == CanonicalUrl(row.GetValueOrDefault("url")) && StringProperty(original, "source_id") is { } primaryId)
                            primarySources.Add(primaryId);
                foreach (var field in new[] { "vulnerabilities", "campaigns", "products", "references" })
                {
                    if (!root.TryGetProperty(field, out var items) || items.ValueKind != JsonValueKind.Array) continue;
                    var index = -1;
                    foreach (var item in items.EnumerateArray())
                    {
                        index++;
                        var origin = $"analysis.{field}[{index}]";
                        var sources = new List<string>();
                        if (field == "references" && StringProperty(item, "source_id") is { } referenceId) sources.Add(referenceId);
                        if (item.ValueKind == JsonValueKind.Object && item.TryGetProperty("evidence", out var evidence) && evidence.ValueKind == JsonValueKind.Array)
                            foreach (var entry in evidence.EnumerateArray())
                            {
                                var source = StringProperty(entry, "source_id");
                                if (source is not null) sources.Add(source);
                            }
                        var sourceIds = sources.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
                        var basis = StringProperty(item, "basis");
                        var confidence = StringProperty(item, "confidence");
                        var primary = sourceIds.Any(primarySources.Contains);
                        if (field == "vulnerabilities") AddIdentifiers(ReadName(item), origin, sourceIds, basis, confidence, eligible && primary, primary);
                        else if (field == "campaigns")
                        {
                            var name = ReadName(item);
                            var normalized = NormalizeText(name);
                            // Preserve existing persisted campaign keys, including their historical double hash.
                            var key = "topic:campaign:" + Hash("topic:campaign:" + Hash(normalized));
                            signals.Add(new("campaign", name, key, origin, sourceIds, basis, confidence, null,
                                eligible && primary && basis == "source_reported" && (confidence is "high" or "medium") && HasCampaignName(name),
                                SupportedByOriginalArticle: primary));
                        }
                        else if (field == "products")
                        {
                            var name = ReadName(item);
                            var vendor = StringProperty(item, "vendor_name") ?? "";
                            var role = StringProperty(item, "affected_role");
                            signals.Add(new("product", name, "product:" + NormalizeText(vendor) + "|" + NormalizeText(name), origin,
                                sourceIds, basis, confidence, null, eligible && primary && name.Length > 0 && basis == "source_reported" &&
                                (confidence is "high" or "medium") && (role is "exploited" or "abused" or "impersonated" or "mentioned_affected"),
                                SupportedByOriginalArticle: primary));
                        }
                        else if (StringProperty(item, "url") is { } url)
                        {
                            var canonical = CanonicalUrl(url);
                            signals.Add(new("reference", url, canonical, origin, sourceIds, basis, confidence,
                                StringProperty(item, "inspection_status"), eligible && canonical.Length > 0 && StringProperty(item, "inspection_status") == "fetched",
                                StringProperty(item, "kind"), StringProperty(item, "title")));
                        }
                    }
                }
            }
        }
        DateTimeOffset? date = DateTimeOffset.TryParse(row.GetValueOrDefault("published_utc") ?? row.GetValueOrDefault("first_seen_utc"), out var parsed) ? parsed : null;
        return new(ParseId(row.GetValueOrDefault("id")), title, CanonicalUrl(row.GetValueOrDefault("url")),
            NormalizeText(title), NormalizeText(row.GetValueOrDefault("summary")), date, status, row.GetValueOrDefault("ai_error"), verified, condition, signals);

        void AddIdentifiers(string text, string origin, string[] sourceIds, string? basis, string? confidence, bool used, bool primary = true)
        {
            foreach (var (kind, regex) in new[] { ("CVE", VulnerabilityId), ("GHSA", GhsaId) })
                foreach (Match match in regex.Matches(text))
                {
                    var value = match.Value.ToUpperInvariant();
                    signals.Add(new(kind, value, $"topic:{kind.ToLowerInvariant()}:{value}", origin, sourceIds, basis, confidence, null, used, SupportedByOriginalArticle: primary));
                }
        }
    }

    private static string? StringProperty(JsonElement item, string property) =>
        item.ValueKind == JsonValueKind.Object && item.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool HasCampaignName(string name) => NormalizeText(name).Length >= 5 &&
        !Regex.IsMatch(NormalizeText(name), @"^(unknown|unnamed|unspecified|n a)( |$)");
}
