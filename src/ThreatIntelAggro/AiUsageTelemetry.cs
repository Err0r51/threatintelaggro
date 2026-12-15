using System.Globalization;
using System.Text.Json;

namespace ThreatIntelAggro;

public static class AiUsageStages
{
    public const string Research = "research";
    public const string ArticleAnalysis = "article_analysis";
    public const string Detections = "detections";
    public const string KqlRepair = "kql_repair";
    public const string GroupNaming = "group_naming";
    public const string GroupReview = "group_review";
    public const string Briefings = "briefings";

    public static string Categorize(string? stageKey)
    {
        var key = (stageKey ?? "").Trim().ToLowerInvariant();
        return key switch
        {
            "research" or "article-search-citations" => Research,
            "screenshot-extraction" or "article-analysis" or "article-analysis-evidence-repair" or "article-analysis-validation-repair" => ArticleAnalysis,
            "detection-generation" or "detection-generation-evidence-repair" or "detection-generation-validation-repair" => Detections,
            _ when key.StartsWith("kql-repair-", StringComparison.Ordinal) || key == "kql_repair" => KqlRepair,
            "group-naming" or "group_naming" => GroupNaming,
            "group-membership-review" or "group_review" => GroupReview,
            "briefing-generation" or "briefings" => Briefings,
            "" => "unknown",
            _ => key
        };
    }

    public static string DisplayName(string stageCategory) => stageCategory switch
    {
        Research => "Research",
        ArticleAnalysis => "Article analysis",
        Detections => "Detections",
        KqlRepair => "KQL repair",
        GroupNaming => "Group naming",
        GroupReview => "Group membership review",
        Briefings => "Briefings",
        _ => stageCategory
    };
}

public sealed record AiUsageContext(
    long? ArticleId = null,
    long? FeedId = null,
    string? FeedTitle = null,
    long? BriefingId = null,
    bool IsManualOverride = false);

public sealed record AiModelPrice(
    string Provider,
    string ModelPattern,
    decimal InputPerMillionUsd,
    decimal OutputPerMillionUsd,
    bool IsDefault = false,
    string Note = "",
    bool IsBuiltIn = false);

public sealed record AiPricingQuote(
    decimal EstimatedCostUsd,
    bool PricingMatched,
    bool IsZeroRated,
    decimal InputPerMillionUsd,
    decimal OutputPerMillionUsd,
    string RateLabel);

public sealed record AiBudgetSettings(
    long? DailyTokenCap = null,
    long? MonthlyTokenCap = null,
    decimal? DailyCostCapUsd = null,
    decimal? MonthlyCostCapUsd = null)
{
    public bool HasAnyCap =>
        DailyTokenCap is > 0 ||
        MonthlyTokenCap is > 0 ||
        DailyCostCapUsd is > 0m ||
        MonthlyCostCapUsd is > 0m;
}

public sealed record AiBudgetStatus(
    bool HasAnyCap,
    bool IsPaused,
    DateTimeOffset EvaluatedAtUtc,
    long DailyTokens,
    long? DailyTokenCap,
    long MonthlyTokens,
    long? MonthlyTokenCap,
    decimal DailyCostUsd,
    decimal? DailyCostCapUsd,
    decimal MonthlyCostUsd,
    decimal? MonthlyCostCapUsd,
    IReadOnlyList<string> TriggeredCaps)
{
    public string SummaryText => TriggeredCaps.Count == 0
        ? "Within configured AI budget caps."
        : string.Join("; ", TriggeredCaps);
}

public sealed class AiBudgetPausedException(string message, AiBudgetStatus status) : InvalidOperationException(message)
{
    public AiBudgetStatus Status { get; } = status;
}

/// <summary>
/// Ambient scope marking an explicit user-triggered AI override (e.g. manual briefing generation)
/// so it can run even when background AI workers are paused by a budget cap.
/// </summary>
public static class AiBudgetOverrideScope
{
    private static readonly AsyncLocal<int> Depth = new();

    public static bool IsActive => Depth.Value > 0;

    public static IDisposable Enter()
    {
        Depth.Value++;
        return new Scope();
    }

    private sealed class Scope : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Depth.Value = Math.Max(0, Depth.Value - 1);
        }
    }
}

public sealed record AiUsageTotals(
    int CallCount,
    long InputTokens,
    long OutputTokens,
    long TotalTokens,
    decimal EstimatedCostUsd,
    int UnpricedCallCount,
    int ZeroRatedCallCount);

public sealed record AiUsageBreakdownRow(
    string Key,
    string Label,
    string? Subtitle,
    int CallCount,
    long InputTokens,
    long OutputTokens,
    long TotalTokens,
    decimal EstimatedCostUsd,
    int UnpricedCallCount,
    int ZeroRatedCallCount,
    double SharePercent);

public sealed record AiUsageTelemetry(
    string PeriodKey,
    string PeriodLabel,
    int WindowDays,
    AiUsageTotals Today,
    AiUsageTotals Month,
    AiUsageTotals Period,
    AiBudgetStatus Budget,
    IReadOnlyList<AiUsageBreakdownRow> ByStage,
    IReadOnlyList<AiUsageBreakdownRow> ByModel,
    IReadOnlyList<AiUsageBreakdownRow> ByFeed);

public sealed class AiUsageService(AppDatabase database, IConfiguration? configuration = null)
{
    public const string BudgetSettingsKey = "ai_budget_settings";
    public const string PricingSettingsKey = "ai_model_pricing";
    private readonly object _gate = new();

    private static readonly AiModelPrice[] BuiltInDefaultPrices =
    [
        new(AiProviderIds.OpenAI, "gpt-5", 1.25m, 10.00m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "gpt-5-mini", 0.25m, 2.00m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "gpt-5-nano", 0.05m, 0.40m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "gpt-4.1", 2.00m, 8.00m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "gpt-4.1-mini", 0.40m, 1.60m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "gpt-4.1-nano", 0.10m, 0.40m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "gpt-4o", 2.50m, 10.00m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "gpt-4o-mini", 0.15m, 0.60m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "o3", 2.00m, 8.00m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "o3-mini", 1.10m, 4.40m, true, "Built-in estimate", true),
        new(AiProviderIds.OpenAI, "o4-mini", 1.10m, 4.40m, true, "Built-in estimate", true),
        // Anthropic first-party list prices per 1M tokens. A dated snapshot ID matches its base ID by prefix.
        new(AiProviderIds.Anthropic, "claude-fable-5-2", 8.00m, 40.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-fable-5-1", 10.00m, 50.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-fable-5", 10.00m, 50.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-opus-5-5", 4.00m, 20.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-opus-5", 5.00m, 25.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-opus-4-8", 5.00m, 25.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-opus-4-7", 5.00m, 25.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-opus-4-6", 5.00m, 25.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-sonnet-5-5", 2.00m, 10.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-sonnet-5", 2.00m, 10.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-sonnet-4-6", 3.00m, 15.00m, true, "Built-in estimate", true),
        new(AiProviderIds.Anthropic, "claude-haiku-5-5", 0.10m, 0.50m, true, "Built-in estimate; prompts over 100K tokens cost $0.50 / $2.50", true),
        new(AiProviderIds.Anthropic, "claude-haiku-4-5", 1.00m, 5.00m, true, "Built-in estimate", true)
    ];

    public IReadOnlyList<AiModelPrice> ReadCustomPrices()
    {
        lock (_gate)
        {
            var raw = IocExclusionSettings.Get(database, PricingSettingsKey);
            if (string.IsNullOrWhiteSpace(raw)) return [];
            try
            {
                return (JsonSerializer.Deserialize<AiModelPrice[]>(raw) ?? [])
                    .Where(p => !string.IsNullOrWhiteSpace(p.ModelPattern))
                    .Select(NormalizePrice)
                    .OrderBy(p => p.Provider, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(p => p.ModelPattern, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
            }
            catch (JsonException)
            {
                return [];
            }
        }
    }

    public IReadOnlyList<AiModelPrice> ReadEffectivePriceTable()
    {
        var merged = new Dictionary<(string Provider, string Pattern), AiModelPrice>();
        foreach (var entry in BuiltInDefaultPrices)
            merged[(NormalizeProviderKey(entry.Provider), entry.ModelPattern.ToLowerInvariant())] = entry;
        foreach (var entry in ReadConfiguredPrices())
            merged[(NormalizeProviderKey(entry.Provider), entry.ModelPattern.ToLowerInvariant())] = entry;
        foreach (var entry in ReadCustomPrices())
            merged[(NormalizeProviderKey(entry.Provider), entry.ModelPattern.ToLowerInvariant())] = entry with { IsDefault = false };

        return merged.Values
            .OrderBy(p => p.IsDefault ? 1 : 0)
            .ThenBy(p => p.Provider, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.ModelPattern, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public IReadOnlyList<AiModelPrice> SaveCustomPrice(string? provider, string? modelPattern, decimal inputPerMillionUsd, decimal outputPerMillionUsd, string? note = null)
    {
        var normalizedProvider = NormalizeProviderKey(provider);
        if (normalizedProvider.Length > 0 && !AiModelSettings.IsKnownProvider(normalizedProvider))
            throw new ArgumentException("Choose a supported provider or Any provider.", nameof(provider));
        var pattern = (modelPattern ?? "").Trim();
        if (!AiModelSettings.IsValidModel(pattern))
            throw new ArgumentException("Enter a valid model or prefix ID (letters, numbers, dot, underscore, colon, slash, or hyphen).", nameof(modelPattern));
        if (inputPerMillionUsd < 0m || inputPerMillionUsd > 10_000m)
            throw new ArgumentException("Input price per 1M tokens must be between $0 and $10,000.", nameof(inputPerMillionUsd));
        if (outputPerMillionUsd < 0m || outputPerMillionUsd > 10_000m)
            throw new ArgumentException("Output price per 1M tokens must be between $0 and $10,000.", nameof(outputPerMillionUsd));

        var entry = new AiModelPrice(
            normalizedProvider,
            pattern,
            decimal.Round(inputPerMillionUsd, 6),
            decimal.Round(outputPerMillionUsd, 6),
            IsDefault: false,
            Note: (note ?? "").Trim() is { Length: > 0 } cleanNote ? cleanNote[..Math.Min(120, cleanNote.Length)] : "Custom rate");

        lock (_gate)
        {
            var current = ReadCustomPrices()
                .Where(p => !(NormalizeProviderKey(p.Provider) == entry.Provider && string.Equals(p.ModelPattern, entry.ModelPattern, StringComparison.OrdinalIgnoreCase)))
                .Append(entry)
                .OrderBy(p => p.Provider, StringComparer.OrdinalIgnoreCase)
                .ThenBy(p => p.ModelPattern, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            IocExclusionSettings.Set(database, PricingSettingsKey, JsonSerializer.Serialize(current));
            return current;
        }
    }

    public IReadOnlyList<AiModelPrice> RemoveCustomPrice(string? provider, string? modelPattern)
    {
        var normalizedProvider = NormalizeProviderKey(provider);
        var pattern = (modelPattern ?? "").Trim();
        lock (_gate)
        {
            var remaining = ReadCustomPrices()
                .Where(p => !(NormalizeProviderKey(p.Provider) == normalizedProvider && string.Equals(p.ModelPattern, pattern, StringComparison.OrdinalIgnoreCase)))
                .ToArray();
            IocExclusionSettings.Set(database, PricingSettingsKey, JsonSerializer.Serialize(remaining));
            return remaining;
        }
    }

    public AiPricingQuote Quote(string? provider, string? model, long inputTokens, long outputTokens)
        => QuoteWithTable(ReadEffectivePriceTable(), provider, model, inputTokens, outputTokens);

    private static AiPricingQuote QuoteWithTable(
        IReadOnlyList<AiModelPrice> table,
        string? provider,
        string? model,
        long inputTokens,
        long outputTokens)
    {
        var safeInput = Math.Max(0, inputTokens);
        var safeOutput = Math.Max(0, outputTokens);
        var effectiveProvider = string.IsNullOrWhiteSpace(provider) ? AiProviderIds.OpenAI : provider.Trim().ToLowerInvariant();
        var trimmedModel = (model ?? "").Trim();

        AiModelPrice? matched = null;
        if (trimmedModel.Length > 0)
        {
            matched = FindBestMatch(table.Where(p => !p.IsDefault), effectiveProvider, trimmedModel)
                ?? FindBestMatch(table.Where(p => p.IsDefault && !p.IsBuiltIn), effectiveProvider, trimmedModel)
                ?? FindBestMatch(table.Where(p => p.IsBuiltIn), effectiveProvider, trimmedModel);
        }

        if (matched is not null)
        {
            var cost = ((safeInput * matched.InputPerMillionUsd) + (safeOutput * matched.OutputPerMillionUsd)) / 1_000_000m;
            var zero = matched.InputPerMillionUsd == 0m && matched.OutputPerMillionUsd == 0m;
            var label = zero
                ? "$0.00 / $0.00 per 1M"
                : string.Create(CultureInfo.InvariantCulture, $"${matched.InputPerMillionUsd:0.####} in / ${matched.OutputPerMillionUsd:0.####} out per 1M");
            return new AiPricingQuote(cost, true, zero, matched.InputPerMillionUsd, matched.OutputPerMillionUsd, label);
        }

        if (effectiveProvider == AiProviderIds.Local)
            return new AiPricingQuote(0m, true, true, 0m, 0m, "Local / self-hosted ($0)");

        return new AiPricingQuote(0m, false, false, 0m, 0m, "No rate configured");
    }

    public AiBudgetSettings ReadBudgetSettings()
    {
        lock (_gate)
        {
            var raw = IocExclusionSettings.Get(database, BudgetSettingsKey);
            if (!string.IsNullOrWhiteSpace(raw))
            {
                try
                {
                    var saved = JsonSerializer.Deserialize<AiBudgetSettings>(raw);
                    if (saved is not null) return NormalizeBudget(saved);
                }
                catch (JsonException) { }
            }
        }

        return NormalizeBudget(new AiBudgetSettings(
            ParseNullableLong(configuration?["AI:Budget:DailyTokenCap"]),
            ParseNullableLong(configuration?["AI:Budget:MonthlyTokenCap"]),
            ParseNullableDecimal(configuration?["AI:Budget:DailyCostCapUsd"]),
            ParseNullableDecimal(configuration?["AI:Budget:MonthlyCostCapUsd"])));
    }

    public AiBudgetSettings SaveBudgetSettings(AiBudgetSettings settings)
    {
        if (settings.DailyTokenCap is < 0 || settings.MonthlyTokenCap is < 0)
            throw new ArgumentException("Token caps cannot be negative. Leave blank or enter 0 to disable a cap.", nameof(settings));
        if (settings.DailyCostCapUsd is < 0m || settings.MonthlyCostCapUsd is < 0m)
            throw new ArgumentException("Spend caps cannot be negative. Leave blank or enter 0 to disable a cap.", nameof(settings));
        if (settings.DailyCostCapUsd is > 0m and < 0.0001m || settings.MonthlyCostCapUsd is > 0m and < 0.0001m)
            throw new ArgumentException("Spend caps must be at least $0.0001 (or leave blank / enter 0 to disable).", nameof(settings));

        var normalized = NormalizeBudget(settings);
        lock (_gate)
        {
            IocExclusionSettings.Set(database, BudgetSettingsKey, JsonSerializer.Serialize(normalized));
            return normalized;
        }
    }

    public void RecordEvent(
        string stageKey,
        string provider,
        string requestedModel,
        string? actualModel,
        long inputTokens,
        long outputTokens,
        AiUsageContext? context = null,
        DateTimeOffset? occurredUtc = null)
    {
        var timestamp = (occurredUtc ?? DateTimeOffset.UtcNow).ToUniversalTime().ToString("O");
        var safeInput = Math.Max(0, inputTokens);
        var safeOutput = Math.Max(0, outputTokens);
        var total = safeInput + safeOutput;
        var effectiveProvider = string.IsNullOrWhiteSpace(provider) ? AiProviderIds.OpenAI : provider.Trim().ToLowerInvariant();
        var modelForQuote = !string.IsNullOrWhiteSpace(actualModel) ? actualModel.Trim() : requestedModel.Trim();
        var quote = Quote(effectiveProvider, modelForQuote, safeInput, safeOutput);
        var category = AiUsageStages.Categorize(stageKey);

        long? articleId = context?.ArticleId is > 0 ? context.ArticleId : null;
        long? feedId = context?.FeedId is > 0 ? context.FeedId : null;
        string? feedTitle = string.IsNullOrWhiteSpace(context?.FeedTitle) ? null : context.FeedTitle.Trim();
        long? briefingId = context?.BriefingId is > 0 ? context.BriefingId : null;
        var isManualOverride = context?.IsManualOverride == true || AiBudgetOverrideScope.IsActive;

        if (articleId is { } aid && (feedId is null || string.IsNullOrWhiteSpace(feedTitle)))
        {
            var articleRow = database.Query(
                "SELECT a.feed_id, COALESCE(f.title, a.feed_title) AS resolved_feed_title FROM articles a LEFT JOIN feeds f ON f.id=a.feed_id WHERE a.id=?",
                aid).FirstOrDefault();
            if (articleRow is not null)
            {
                if (feedId is null && long.TryParse(articleRow.GetValueOrDefault("feed_id"), out var parsedFeedId) && parsedFeedId > 0)
                    feedId = parsedFeedId;
                if (string.IsNullOrWhiteSpace(feedTitle))
                    feedTitle = articleRow.GetValueOrDefault("resolved_feed_title");
            }
        }

        if (string.IsNullOrWhiteSpace(feedTitle))
        {
            feedTitle = category switch
            {
                AiUsageStages.Briefings => "System · Briefings",
                AiUsageStages.GroupNaming or AiUsageStages.GroupReview => "System · Grouping",
                _ => null
            };
        }

        database.Execute("""
            INSERT INTO ai_usage_events(
                occurred_utc,stage_key,stage_category,provider,requested_model,actual_model,
                input_tokens,output_tokens,total_tokens,estimated_cost_usd,pricing_matched,
                article_id,feed_id,feed_title,briefing_id,is_manual_override
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            timestamp,
            stageKey.Trim(),
            category,
            effectiveProvider,
            requestedModel.Trim(),
            string.IsNullOrWhiteSpace(actualModel) ? null : actualModel.Trim(),
            safeInput,
            safeOutput,
            total,
            (double)decimal.Round(quote.EstimatedCostUsd, 8),
            quote.PricingMatched ? 1 : 0,
            articleId,
            feedId,
            feedTitle,
            briefingId,
            isManualOverride ? 1 : 0);
    }

    public AiBudgetStatus GetBudgetStatus(DateTimeOffset? nowUtc = null)
    {
        var now = (nowUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var budget = ReadBudgetSettings();
        if (!budget.HasAnyCap)
        {
            return new AiBudgetStatus(false, false, now, 0, null, 0, null, 0m, null, 0m, null, []);
        }
        var dayStart = new DateTimeOffset(now.Year, now.Month, now.Day, 0, 0, 0, TimeSpan.Zero);
        var dayEnd = dayStart.AddDays(1);
        var monthStart = new DateTimeOffset(now.Year, now.Month, 1, 0, 0, 0, TimeSpan.Zero);
        var monthEnd = monthStart.AddMonths(1);
        var table = ReadEffectivePriceTable();

        var monthRows = database.Query(
            "SELECT occurred_utc,provider,requested_model,actual_model,input_tokens,output_tokens FROM ai_usage_events WHERE occurred_utc>=? AND occurred_utc<?",
            monthStart.ToString("O"),
            monthEnd.ToString("O"));

        long dailyTokens = 0;
        long monthlyTokens = 0;
        decimal dailyCost = 0m;
        decimal monthlyCost = 0m;

        foreach (var row in monthRows)
        {
            var input = ParseLong(row.GetValueOrDefault("input_tokens"));
            var output = ParseLong(row.GetValueOrDefault("output_tokens"));
            var total = input + output;
            var model = row.GetValueOrDefault("actual_model") is { Length: > 0 } actual ? actual : row.GetValueOrDefault("requested_model") ?? "";
            var quote = QuoteWithTable(table, row.GetValueOrDefault("provider"), model, input, output);

            monthlyTokens += total;
            monthlyCost += quote.EstimatedCostUsd;

            if (DateTimeOffset.TryParse(row.GetValueOrDefault("occurred_utc"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var occurred)
                && occurred >= dayStart && occurred < dayEnd)
            {
                dailyTokens += total;
                dailyCost += quote.EstimatedCostUsd;
            }
        }

        return EvaluateBudgetStatus(budget, now, dailyTokens, monthlyTokens, dailyCost, monthlyCost);
    }

    private static AiBudgetStatus EvaluateBudgetStatus(
        AiBudgetSettings budget,
        DateTimeOffset now,
        long dailyTokens,
        long monthlyTokens,
        decimal dailyCost,
        decimal monthlyCost)
    {
        if (!budget.HasAnyCap)
            return new AiBudgetStatus(false, false, now, 0, null, 0, null, 0m, null, 0m, null, []);

        var triggered = new List<string>();
        if (budget.DailyTokenCap is { } dtc && dailyTokens >= dtc)
            triggered.Add(string.Create(CultureInfo.InvariantCulture, $"Daily token cap reached ({dailyTokens:N0} / {dtc:N0} tokens)"));
        if (budget.MonthlyTokenCap is { } mtc && monthlyTokens >= mtc)
            triggered.Add(string.Create(CultureInfo.InvariantCulture, $"Monthly token cap reached ({monthlyTokens:N0} / {mtc:N0} tokens)"));
        if (budget.DailyCostCapUsd is { } dcc && dailyCost >= dcc)
            triggered.Add($"Daily estimated spend cap reached ({FormatSpend(dailyCost)} / {FormatSpend(dcc)})");
        if (budget.MonthlyCostCapUsd is { } mcc && monthlyCost >= mcc)
            triggered.Add($"Monthly estimated spend cap reached ({FormatSpend(monthlyCost)} / {FormatSpend(mcc)})");

        return new AiBudgetStatus(
            budget.HasAnyCap,
            triggered.Count > 0,
            now,
            dailyTokens,
            budget.DailyTokenCap,
            monthlyTokens,
            budget.MonthlyTokenCap,
            dailyCost,
            budget.DailyCostCapUsd,
            monthlyCost,
            budget.MonthlyCostCapUsd,
            triggered);
    }

    public AiUsageTelemetry GetTelemetry(string? period = "month", int windowDays = 30, DateTimeOffset? nowUtc = null)
    {
        var now = (nowUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var days = windowDays is 7 or 30 or 90 or 365 ? windowDays : 30;
        var normalizedPeriod = period is "today" or "month" or "window" ? period : "month";

        var dayStart = new DateTimeOffset(now.Year, now.Month, now.Day, 0, 0, 0, TimeSpan.Zero);
        var dayEnd = dayStart.AddDays(1);
        var monthStart = new DateTimeOffset(now.Year, now.Month, 1, 0, 0, 0, TimeSpan.Zero);
        var monthEnd = monthStart.AddMonths(1);
        var windowStart = now.AddDays(-days);

        var minStart = windowStart < monthStart ? windowStart : monthStart;
        var maxEnd = now > monthEnd ? now : monthEnd;

        var rows = database.Query("""
            SELECT u.occurred_utc,u.stage_key,u.stage_category,u.provider,u.requested_model,u.actual_model,
                   u.input_tokens,u.output_tokens,u.feed_id,
                   COALESCE(NULLIF(f.title,''), NULLIF(u.feed_title,'')) AS resolved_feed_title
            FROM ai_usage_events u
            LEFT JOIN feeds f ON f.id=u.feed_id
            WHERE u.occurred_utc>=? AND u.occurred_utc<?
            """,
            minStart.ToString("O"),
            maxEnd.ToString("O"));

        var table = ReadEffectivePriceTable();
        var todayAcc = new MutableUsage();
        var monthAcc = new MutableUsage();
        var periodAcc = new MutableUsage();
        var byStage = new Dictionary<string, MutableUsage>(StringComparer.Ordinal);
        var byModel = new Dictionary<string, MutableUsage>(StringComparer.Ordinal);
        var byFeed = new Dictionary<string, MutableUsage>(StringComparer.Ordinal);

        foreach (var row in rows)
        {
            if (!DateTimeOffset.TryParse(row.GetValueOrDefault("occurred_utc"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var occurred))
                continue;

            var input = ParseLong(row.GetValueOrDefault("input_tokens"));
            var output = ParseLong(row.GetValueOrDefault("output_tokens"));
            var provider = string.IsNullOrWhiteSpace(row.GetValueOrDefault("provider")) ? AiProviderIds.OpenAI : row["provider"]!.Trim().ToLowerInvariant();
            var actual = row.GetValueOrDefault("actual_model");
            var requested = row.GetValueOrDefault("requested_model");
            var model = !string.IsNullOrWhiteSpace(actual) ? actual.Trim() : !string.IsNullOrWhiteSpace(requested) ? requested.Trim() : "(unknown)";
            var stageCategory = AiUsageStages.Categorize(row.GetValueOrDefault("stage_category") ?? row.GetValueOrDefault("stage_key"));
            var feedTitle = row.GetValueOrDefault("resolved_feed_title");
            if (string.IsNullOrWhiteSpace(feedTitle))
            {
                feedTitle = stageCategory switch
                {
                    AiUsageStages.Briefings => "System · Briefings",
                    AiUsageStages.GroupNaming or AiUsageStages.GroupReview => "System · Grouping",
                    _ => "(Unattributed)"
                };
            }

            var quote = QuoteWithTable(table, provider, model, input, output);

            if (occurred >= dayStart && occurred < dayEnd)
                todayAcc.Add(input, output, quote);

            if (occurred >= monthStart && occurred < monthEnd)
                monthAcc.Add(input, output, quote);

            var inSelectedPeriod = normalizedPeriod switch
            {
                "today" => occurred >= dayStart && occurred < dayEnd,
                "window" => occurred >= windowStart && occurred <= now,
                _ => occurred >= monthStart && occurred < monthEnd
            };

            if (!inSelectedPeriod) continue;

            periodAcc.Add(input, output, quote);

            if (!byStage.TryGetValue(stageCategory, out var stageEntry))
                byStage[stageCategory] = stageEntry = new MutableUsage(stageCategory, AiUsageStages.DisplayName(stageCategory), stageCategory);
            stageEntry.Add(input, output, quote);

            var modelKey = $"{provider}::{model}";
            if (!byModel.TryGetValue(modelKey, out var modelEntry))
                byModel[modelKey] = modelEntry = new MutableUsage(modelKey, model, $"{AiProviderIds.DisplayName(provider)} · {quote.RateLabel}");
            modelEntry.Add(input, output, quote);

            var feedKey = feedTitle;
            if (!byFeed.TryGetValue(feedKey, out var feedEntry))
                feedEntry = byFeed[feedKey] = new MutableUsage(feedKey, feedTitle, row.GetValueOrDefault("feed_id") is { Length: > 0 } ? "Configured feed" : null);
            feedEntry.Add(input, output, quote);
        }

        var todayTotals = todayAcc.ToTotals();
        var monthTotals = monthAcc.ToTotals();
        var periodTotals = periodAcc.ToTotals();
        var budgetStatus = EvaluateBudgetStatus(
            ReadBudgetSettings(),
            now,
            todayTotals.TotalTokens,
            monthTotals.TotalTokens,
            todayTotals.EstimatedCostUsd,
            monthTotals.EstimatedCostUsd);
        var periodLabel = normalizedPeriod switch
        {
            "today" => "TODAY (UTC)",
            "window" => $"LAST {days} DAYS",
            _ => "CURRENT MONTH (UTC)"
        };

        return new AiUsageTelemetry(
            normalizedPeriod,
            periodLabel,
            days,
            todayTotals,
            monthTotals,
            periodTotals,
            budgetStatus,
            BuildRows(byStage.Values, periodTotals),
            BuildRows(byModel.Values, periodTotals),
            BuildRows(byFeed.Values, periodTotals));
    }

    private static IReadOnlyList<AiUsageBreakdownRow> BuildRows(IEnumerable<MutableUsage> items, AiUsageTotals totals)
    {
        return items
            .OrderByDescending(x => x.TotalTokens)
            .ThenByDescending(x => x.EstimatedCostUsd)
            .ThenByDescending(x => x.CallCount)
            .ThenBy(x => x.Label, StringComparer.OrdinalIgnoreCase)
            .Select(x =>
            {
                var share = totals.TotalTokens > 0
                    ? Math.Round(100d * x.TotalTokens / totals.TotalTokens, 1)
                    : totals.CallCount > 0 ? Math.Round(100d * x.CallCount / totals.CallCount, 1) : 0d;
                return new AiUsageBreakdownRow(
                    x.Key,
                    x.Label,
                    x.Subtitle,
                    x.CallCount,
                    x.InputTokens,
                    x.OutputTokens,
                    x.TotalTokens,
                    x.EstimatedCostUsd,
                    x.UnpricedCallCount,
                    x.ZeroRatedCallCount,
                    share);
            })
            .ToArray();
    }

    private IEnumerable<AiModelPrice> ReadConfiguredPrices()
    {
        if (configuration is null) yield break;
        var section = configuration.GetSection("AI:Pricing");
        foreach (var child in section.GetChildren())
        {
            var model = child["Model"] ?? child["ModelPattern"];
            if (string.IsNullOrWhiteSpace(model))
            {
                // Also support keyed style AI:Pricing:<model>:InputPerMillionUsd
                if (child.GetChildren().Any(c => c.Key is "InputPerMillionUsd" or "OutputPerMillionUsd"))
                    model = child.Key;
                else
                    continue;
            }
            if (!AiModelSettings.IsValidModel(model.Trim())) continue;
            var provider = NormalizeProviderKey(child["Provider"]);
            if (provider.Length > 0 && !AiModelSettings.IsKnownProvider(provider)) continue;
            var input = ParseConfigDecimalOrZero(child["InputPerMillionUsd"]);
            var output = ParseConfigDecimalOrZero(child["OutputPerMillionUsd"]);
            if (input < 0m || output < 0m) continue;
            yield return new AiModelPrice(provider, model.Trim(), input, output, IsDefault: true, child["Note"] ?? "Configured price");
        }
    }

    private static AiModelPrice? FindBestMatch(IEnumerable<AiModelPrice> candidates, string effectiveProvider, string trimmedModel)
    {
        var list = candidates as IReadOnlyList<AiModelPrice> ?? candidates.ToArray();
        return list.FirstOrDefault(p => p.Provider == effectiveProvider && string.Equals(p.ModelPattern, trimmedModel, StringComparison.OrdinalIgnoreCase))
            ?? list.FirstOrDefault(p => p.Provider == "" && string.Equals(p.ModelPattern, trimmedModel, StringComparison.OrdinalIgnoreCase))
            ?? list.Where(p => p.Provider == effectiveProvider && MatchesModelPrefix(trimmedModel, p.ModelPattern))
                .OrderByDescending(p => p.ModelPattern.Length)
                .FirstOrDefault()
            ?? list.Where(p => p.Provider == "" && MatchesModelPrefix(trimmedModel, p.ModelPattern))
                .OrderByDescending(p => p.ModelPattern.Length)
                .FirstOrDefault();
    }

    public static string FormatSpend(decimal usd) => usd switch
    {
        <= 0m => "$0.00",
        < 0.01m => string.Create(CultureInfo.InvariantCulture, $"${usd:0.0000}"),
        _ => string.Create(CultureInfo.InvariantCulture, $"${usd:0.00}")
    };

    private static AiModelPrice NormalizePrice(AiModelPrice price) => price with
    {
        Provider = NormalizeProviderKey(price.Provider),
        ModelPattern = price.ModelPattern.Trim(),
        InputPerMillionUsd = Math.Max(0m, decimal.Round(price.InputPerMillionUsd, 6)),
        OutputPerMillionUsd = Math.Max(0m, decimal.Round(price.OutputPerMillionUsd, 6)),
        Note = (price.Note ?? "").Trim()
    };

    private static string NormalizeProviderKey(string? provider) => string.IsNullOrWhiteSpace(provider) ? "" : provider.Trim().ToLowerInvariant();

    private static bool MatchesModelPrefix(string model, string pattern)
    {
        if (!model.StartsWith(pattern, StringComparison.OrdinalIgnoreCase)) return false;
        if (model.Length == pattern.Length) return true;
        var next = model[pattern.Length];
        return next is '-' or '.' or ':' or '/';
    }

    private static AiBudgetSettings NormalizeBudget(AiBudgetSettings settings)
    {
        var dailyCost = settings.DailyCostCapUsd is { } d ? decimal.Round(d, 4) : (decimal?)null;
        var monthlyCost = settings.MonthlyCostCapUsd is { } m ? decimal.Round(m, 4) : (decimal?)null;
        return new(
            settings.DailyTokenCap is > 0 ? settings.DailyTokenCap : null,
            settings.MonthlyTokenCap is > 0 ? settings.MonthlyTokenCap : null,
            dailyCost is > 0m ? dailyCost : null,
            monthlyCost is > 0m ? monthlyCost : null);
    }

    private static long ParseLong(string? value) => long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : 0;
    private static long? ParseNullableLong(string? value) => long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) && parsed > 0 ? parsed : null;
    private static decimal? ParseNullableDecimal(string? value) => decimal.TryParse(value, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingWhite | NumberStyles.AllowTrailingWhite, CultureInfo.InvariantCulture, out var parsed) && parsed > 0m ? parsed : null;
    private static decimal ParseConfigDecimalOrZero(string? value) => string.IsNullOrWhiteSpace(value)
        ? 0m
        : decimal.TryParse(value, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingWhite | NumberStyles.AllowTrailingWhite, CultureInfo.InvariantCulture, out var parsed) ? parsed : -1m;

    private sealed class MutableUsage(string key = "", string label = "", string? subtitle = null)
    {
        public string Key { get; } = key;
        public string Label { get; } = label;
        public string? Subtitle { get; } = subtitle;
        public int CallCount { get; private set; }
        public long InputTokens { get; private set; }
        public long OutputTokens { get; private set; }
        public long TotalTokens => InputTokens + OutputTokens;
        public decimal EstimatedCostUsd { get; private set; }
        public int UnpricedCallCount { get; private set; }
        public int ZeroRatedCallCount { get; private set; }

        public void Add(long input, long output, AiPricingQuote quote)
        {
            CallCount++;
            InputTokens += input;
            OutputTokens += output;
            EstimatedCostUsd += quote.EstimatedCostUsd;
            if (!quote.PricingMatched) UnpricedCallCount++;
            else if (quote.IsZeroRated) ZeroRatedCallCount++;
        }

        public AiUsageTotals ToTotals() => new(CallCount, InputTokens, OutputTokens, TotalTokens, EstimatedCostUsd, UnpricedCallCount, ZeroRatedCallCount);
    }
}
