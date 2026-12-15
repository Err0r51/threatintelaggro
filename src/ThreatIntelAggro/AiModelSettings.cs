using System.Text.Json;
using System.Text.RegularExpressions;

namespace ThreatIntelAggro;

public sealed record AiModelSettings(
    string Model = "",
    string Effort = "",
    string ResearchModel = "",
    string ResearchEffort = "",
    string ArticleModel = "",
    string ArticleEffort = "",
    string DetectionModel = "",
    string DetectionEffort = "",
    string RepairModel = "",
    string RepairEffort = "",
    long Revision = 0,
    string Provider = "",
    string ResearchProvider = "",
    string ArticleProvider = "",
    string DetectionProvider = "",
    string RepairProvider = "",
    string GroupingProvider = "",
    string GroupingModel = "",
    string GroupingEffort = "")
{
    public const string GroupNamingStage = "group-naming";
    public const string GroupMembershipReviewStage = "group-membership-review";

    /// <summary>The closed set of provider IDs.</summary>
    public static IReadOnlyList<string> KnownProviders { get; } = [AiProviderIds.OpenAI, AiProviderIds.Anthropic, AiProviderIds.Local];
    public static bool IsKnownProvider(string? provider) => provider is AiProviderIds.OpenAI or AiProviderIds.Anthropic or AiProviderIds.Local;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Model) && IsValidEffort(Effort);

    /// <summary>An empty default provider means OpenAI, which keeps settings and snapshots from before providers existed readable.</summary>
    public string DefaultProvider => Provider.Length == 0 ? AiProviderIds.OpenAI : Provider;

    /// <summary>
    /// The provider, model and effort a stage runs with. A stage either inherits the default pair or uses its own stored
    /// pair; effort inherits on its own. An unknown provider fails here, before any lookup or request.
    /// </summary>
    public (string Provider, string Model, string? Effort) ResolveStage(string stage)
    {
        var own = StageFields(stage) ?? ("", "", "");
        var provider = DefaultProvider;
        var model = Model;
        if (!string.IsNullOrWhiteSpace(own.Model))
        {
            provider = own.Provider.Length == 0 ? AiProviderIds.OpenAI : own.Provider;
            model = own.Model;
        }
        var effort = own.Effort.Length > 0 ? own.Effort : Effort.Length == 0 ? null : Effort;

        if (!IsKnownProvider(provider))
            throw new AiSettingsException($"The {StageLabel(stage)} stage names an unsupported AI provider. Choose a provider in Settings, then retry.");
        return (provider, model, effort);
    }

    // The default provider plus every stage override that has a model, with an empty stage provider meaning OpenAI as in ResolveStage.
    public IReadOnlyList<string> ProvidersInUse()
    {
        var overrides = new[]
        {
            (ResearchProvider, ResearchModel),
            (ArticleProvider, ArticleModel),
            (DetectionProvider, DetectionModel),
            (RepairProvider, RepairModel),
            (GroupingProvider, GroupingModel)
        };
        return overrides
            .Where(x => !string.IsNullOrWhiteSpace(x.Item2))
            .Select(x => x.Item1.Length == 0 ? AiProviderIds.OpenAI : x.Item1)
            .Prepend(DefaultProvider)
            .Distinct()
            .ToArray();
    }

    private (string Provider, string Model, string Effort)? StageFields(string stage) => stage switch
    {
        "research" => (ResearchProvider, ResearchModel, ResearchEffort),
        "article-analysis" => (ArticleProvider, ArticleModel, ArticleEffort),
        "detection-generation" => (DetectionProvider, DetectionModel, DetectionEffort),
        GroupNamingStage => (GroupingProvider, GroupingModel, GroupingEffort),
        _ when IsRepairStage(stage) => (RepairProvider, RepairModel, RepairEffort),
        _ => null
    };

    private static bool IsRepairStage(string stage) =>
        stage.StartsWith("kql-repair-", StringComparison.Ordinal)
        || stage.EndsWith("-evidence-repair", StringComparison.Ordinal)
        || stage.EndsWith("-validation-repair", StringComparison.Ordinal);

    public static string StageLabel(string stage) => stage switch
    {
        "research" => "research",
        "article-analysis" => "article analysis",
        "detection-generation" => "detection generation",
        GroupNamingStage => "group naming",
        GroupMembershipReviewStage => "group membership review",
        "screenshot-extraction" => "screenshot extraction",
        "article-search-citations" => "article search citations",
        "briefing-generation" => "briefing",
        _ when IsRepairStage(stage) => "repair",
        _ => stage
    };

    public static bool IsValidEffort(string? effort) => effort is "" or "none" or "low" or "medium" or "high" or "xhigh" or "max";
    public static bool IsValidModel(string? model) => !string.IsNullOrWhiteSpace(model) && model.Length <= 200 && Regex.IsMatch(model, "^[A-Za-z0-9][A-Za-z0-9._:/-]*$");
}

/// <summary>A stored setting or snapshot names a provider outside the closed set, or a stage pair is incomplete.</summary>
public sealed class AiSettingsException(string message) : InvalidOperationException(message);

public sealed class AiModelSettingsService(AppDatabase database, IConfiguration configuration)
{
    private const string Key = "ai_model_settings";
    private const string ProviderMigrationKey = "ai_settings_provider_migrated";
    private const string LegacyGroupingModel = "gpt-6-luna";
    private readonly object _gate = new();

    public AiModelSettings Read()
    {
        lock (_gate)
        {
            return MigrateProviders(ReadCore());
        }
    }

    private AiModelSettings ReadCore()
    {
        var saved = IocExclusionSettings.Get(database, Key);
        if (!string.IsNullOrWhiteSpace(saved))
        {
            try { return JsonSerializer.Deserialize<AiModelSettings>(saved) ?? new(); }
            catch (JsonException) { return new(); }
        }

        // Import the old effective defaults only for a database that already contains application data.
        if (database.ScalarInt("SELECT COUNT(*) FROM articles") == 0 && IocExclusionSettings.Get(database, "ai_settings_legacy_pending") != "true")
            return new();

        var legacy = new AiModelSettings(
            Model: configuration["OpenAI:Model"] ?? "gpt-6-luna",
            Effort: configuration["OpenAI:ReasoningEffort"] ?? "medium",
            ResearchEffort: configuration["OpenAI:ResearchEffort"] ?? "low",
            ArticleEffort: configuration["OpenAI:AnalysisEffort"] ?? "medium",
            DetectionEffort: configuration["OpenAI:AnalysisEffort"] ?? "medium",
            RepairEffort: configuration["OpenAI:RepairEffort"] ?? "low",
            Revision: 1);
        SaveCore(legacy);
        IocExclusionSettings.Set(database, "ai_settings_legacy_pending", "false");
        return legacy;
    }

    /// <summary>
    /// One-time import of settings saved before providers existed: each stage with a model gets OpenAI written
    /// explicitly, and group naming keeps its old OpenAI model and effort. A marker tells an old row from a new one
    /// that leaves group naming empty to inherit.
    /// </summary>
    private AiModelSettings MigrateProviders(AiModelSettings settings)
    {
        if (IocExclusionSettings.Get(database, ProviderMigrationKey) == "true") return settings;
        if (!string.IsNullOrWhiteSpace(IocExclusionSettings.Get(database, Key)))
        {
            static string Pin(string provider, string model) => model.Length > 0 && provider.Length == 0 ? AiProviderIds.OpenAI : provider;
            settings = settings with
            {
                ResearchProvider = Pin(settings.ResearchProvider, settings.ResearchModel),
                ArticleProvider = Pin(settings.ArticleProvider, settings.ArticleModel),
                DetectionProvider = Pin(settings.DetectionProvider, settings.DetectionModel),
                RepairProvider = Pin(settings.RepairProvider, settings.RepairModel)
            };
            if (settings.GroupingModel.Length == 0 && settings.GroupingProvider.Length == 0 && settings.GroupingEffort.Length == 0)
                settings = settings with { GroupingProvider = AiProviderIds.OpenAI, GroupingModel = LegacyGroupingModel, GroupingEffort = "low" };
            SaveCore(settings);
        }
        IocExclusionSettings.Set(database, ProviderMigrationKey, "true");
        return settings;
    }

    public AiModelSettings Save(AiModelSettings settings)
    {
        if (!AiModelSettings.IsValidModel(settings.Model)) throw new ArgumentException("Enter a valid model or deployment ID (letters, numbers, dot, underscore, colon, slash, or hyphen).", nameof(settings));
        foreach (var (name, value) in new[]
        {
            ("default", settings.Effort), ("research", settings.ResearchEffort), ("article analysis", settings.ArticleEffort),
            ("detection generation", settings.DetectionEffort), ("KQL repair", settings.RepairEffort), ("group naming", settings.GroupingEffort)
        })
            if (!AiModelSettings.IsValidEffort(value)) throw new ArgumentException($"Choose a supported effort for {name}.", nameof(settings));
        foreach (var (name, value) in new[]
        {
            ("research", settings.ResearchModel), ("article analysis", settings.ArticleModel),
            ("detection generation", settings.DetectionModel), ("KQL repair", settings.RepairModel), ("group naming", settings.GroupingModel)
        })
            if (value.Length > 0 && !AiModelSettings.IsValidModel(value)) throw new ArgumentException($"Enter a valid model ID for {name}.", nameof(settings));
        if (settings.Provider.Length > 0 && !AiModelSettings.IsKnownProvider(settings.Provider)) throw new ArgumentException("Choose a supported provider for the default model.", nameof(settings));
        var pinned = settings;
        foreach (var (name, provider, model, apply) in StagePairs(settings))
        {
            if (provider.Length > 0 && !AiModelSettings.IsKnownProvider(provider)) throw new ArgumentException($"Choose a supported provider for {name}.", nameof(settings));
            if (provider.Length > 0 && model.Length == 0) throw new ArgumentException($"Enter a model for {name}, or clear its provider to inherit the default.", nameof(settings));
            // A model saved without a provider gets the default provider written explicitly, so the pair survives a later default change.
            if (model.Length > 0 && provider.Length == 0) pinned = apply(pinned, settings.DefaultProvider);
        }

        lock (_gate)
        {
            // A row saved now is already in the provider-aware form; it must not be imported again later.
            IocExclusionSettings.Set(database, ProviderMigrationKey, "true");
            var revision = ReadRevision() + 1;
            return SaveCore(pinned with { Revision = revision });
        }
    }

    private static IEnumerable<(string Name, string Provider, string Model, Func<AiModelSettings, string, AiModelSettings> Apply)> StagePairs(AiModelSettings settings) =>
    [
        ("research", settings.ResearchProvider, settings.ResearchModel, (s, p) => s with { ResearchProvider = p }),
        ("article analysis", settings.ArticleProvider, settings.ArticleModel, (s, p) => s with { ArticleProvider = p }),
        ("detection generation", settings.DetectionProvider, settings.DetectionModel, (s, p) => s with { DetectionProvider = p }),
        ("KQL repair", settings.RepairProvider, settings.RepairModel, (s, p) => s with { RepairProvider = p }),
        ("group naming", settings.GroupingProvider, settings.GroupingModel, (s, p) => s with { GroupingProvider = p })
    ];

    public static object Snapshot(AiModelSettings settings) => new
    {
        settings.Model, settings.Effort, settings.ResearchModel, settings.ResearchEffort,
        settings.ArticleModel, settings.ArticleEffort, settings.DetectionModel, settings.DetectionEffort,
        settings.RepairModel, settings.RepairEffort, settings.Revision,
        settings.Provider, settings.ResearchProvider, settings.ArticleProvider, settings.DetectionProvider, settings.RepairProvider
    };

    public static AiModelSettings FromSnapshot(string json) => JsonSerializer.Deserialize<AiModelSettings>(json) ?? new();

    private long ReadRevision()
    {
        var current = IocExclusionSettings.Get(database, Key);
        if (current is null) return 0;
        try { return JsonSerializer.Deserialize<AiModelSettings>(current)?.Revision ?? 0; }
        catch (JsonException) { return 0; }
    }

    private AiModelSettings SaveCore(AiModelSettings settings)
    {
        database.Execute("INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", Key, JsonSerializer.Serialize(settings));
        return settings;
    }
}
