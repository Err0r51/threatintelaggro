using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace ThreatIntelAggro.Pages;

public sealed class SettingsModel(AppDatabase database, AiModelSettingsService aiModelSettings, AiProviderRegistry aiProviders, BriefingService briefings, HomeFeedRoute? homeRoute = null, BackupManager? backups = null, IHttpClientFactory? httpClients = null, IConfiguration? configuration = null, NotificationSettingsService? notificationSettings = null, NotificationService? notificationService = null, TlpPolicyService? tlpPolicyService = null, AiUsageService? aiUsage = null) : PageModel
{
    public IReadOnlyList<Dictionary<string, string?>> BriefingFollows { get; private set; } = [];
    public IReadOnlyList<string> AvailableBriefingVendors { get; private set; } = [];
    public IReadOnlyList<string> AvailableBriefingIndustries { get; private set; } = [];
    public IReadOnlyList<string> AvailableBriefingProducts { get; private set; } = [];
    public bool BriefingEnabled { get; private set; } = true;
    public string BriefingTimeUtc { get; private set; } = "06:00";
    public string BriefingPrompt { get; private set; } = BriefingService.DefaultPrompt;
    public bool BriefingFeedActive { get; private set; }
    public bool DiagnosticsVisible { get; private set; }
    public string DefaultCoverageView { get; private set; } = InboxCoverageSettings.DefaultView;
    public bool GroupingAiReviewEnabled { get; private set; }
    public int GroupingAiReviewBudget { get; private set; } = ArticleGroupingAiSettings.DefaultBudget;
    public bool NotificationsGloballyEnabled { get; private set; } = true;
    public IReadOnlyList<NotificationChannelView> NotificationChannels { get; private set; } = [];
    public IReadOnlyList<NotificationDeliverySummary> RecentNotificationDeliveries { get; private set; } = [];
    public int ActiveNotificationChannelCount => NotificationChannels.Count(c => c.IsActive);
    public BackupSummary? BackupInfo { get; private set; }
    [TempData] public string? GeneratedBriefingFeedUrl { get; set; }
    [BindProperty] public string FollowKind { get; set; } = "vendor";
    [BindProperty] public string FollowName { get; set; } = "";
    [BindProperty] public bool BriefingEnabledInput { get; set; } = true;
    [BindProperty] public bool DiagnosticsVisibleInput { get; set; }
    [BindProperty] public string DefaultCoverageViewInput { get; set; } = InboxCoverageSettings.DefaultView;
    [BindProperty] public bool GroupingAiReviewEnabledInput { get; set; }
    [BindProperty] public int GroupingAiReviewBudgetInput { get; set; } = ArticleGroupingAiSettings.DefaultBudget;
    [BindProperty] public string BriefingTimeInput { get; set; } = "06:00";
    [BindProperty] public string? BriefingPromptInput { get; set; } = BriefingService.DefaultPrompt;
    public IReadOnlyList<Dictionary<string, string?>> IocExclusions { get; private set; } = [];
    public bool ExcludeM365 { get; private set; }
    public string M365RefreshedUtc { get; private set; } = "";
    public string M365RefreshError { get; private set; } = "";
    public bool VulnEnrichmentEnabled { get; private set; } = true;
    public string VulnKevRefreshedUtc { get; private set; } = "";
    public string VulnKevCount { get; private set; } = "";
    public string VulnKevError { get; private set; } = "";
    public string VulnEpssRefreshedUtc { get; private set; } = "";
    public string VulnEpssError { get; private set; } = "";
    public string VulnNvdRefreshedUtc { get; private set; } = "";
    public string VulnNvdError { get; private set; } = "";
    public IocExpiryDays ExpiryDays { get; private set; } = ExpirySettings.ReadDefaults();
    public bool ApiKeyActive { get; private set; }
    public string ApiKeyLastRotatedUtc { get; private set; } = "";
    public AiModelSettings CurrentAiSettings { get; private set; } = new();
    public bool ApiKeyConfigured { get; private set; }
    public IReadOnlyList<string> AvailableModels { get; private set; } = [];
    [BindProperty] public string AiModel { get; set; } = "";
    [BindProperty] public string AiEffort { get; set; } = "";
    [BindProperty] public string ResearchModel { get; set; } = "";
    [BindProperty] public string ResearchEffort { get; set; } = "";
    [BindProperty] public string ArticleModel { get; set; } = "";
    [BindProperty] public string ArticleEffort { get; set; } = "";
    [BindProperty] public string DetectionModel { get; set; } = "";
    [BindProperty] public string DetectionEffort { get; set; } = "";
    [BindProperty] public string RepairModel { get; set; } = "";
    [BindProperty] public string RepairEffort { get; set; } = "";
    [BindProperty] public string AiProvider { get; set; } = "";
    [BindProperty] public string ResearchProvider { get; set; } = "";
    [BindProperty] public string ArticleProvider { get; set; } = "";
    [BindProperty] public string DetectionProvider { get; set; } = "";
    [BindProperty] public string RepairProvider { get; set; } = "";
    [BindProperty] public string GroupingProvider { get; set; } = "";
    [BindProperty] public string GroupingModel { get; set; } = "";
    [BindProperty] public string GroupingEffort { get; set; } = "";
    [BindProperty] public string ModelListProvider { get; set; } = "";
    public IReadOnlyList<AiProviderStatus> ProviderStatuses { get; private set; } = [];
    public bool AiProvidersReady { get; private set; }
    public bool ShowStageOverrides { get; private set; }
    public bool KqlValidatorEnabled => configuration?.GetValue("KqlValidator:Enabled", true) ?? true;
    public bool KqlValidatorIsLocal => configuration?.GetValue("KqlValidator:IsLocal", false) ?? false;
    public bool LocalProviderConfigured => aiProviders.IsConfigured(AiProviderIds.Local);
    public string? LocalConfiguredDefaultModel => aiProviders.LocalDefaultModel;
    public TlpPolicySettings CurrentTlpPolicy { get; private set; } = new();
    [BindProperty] public string TlpAiThresholdInput { get; set; } = TlpLevels.AmberStrict;
    [BindProperty] public string TlpKqlThresholdInput { get; set; } = TlpLevels.AmberStrict;
    [BindProperty] public string TlpExportThresholdInput { get; set; } = TlpLevels.AmberStrict;
    [BindProperty] public bool TlpExcludeRssInput { get; set; } = true;
    [BindProperty] public bool TlpExcludeApiInput { get; set; } = true;
    [BindProperty] public bool TlpExcludeCsvInput { get; set; }
    [BindProperty] public bool TlpBlockNotificationsInput { get; set; } = true;
    [BindProperty] public bool TlpRouteLocalInput { get; set; } = true;
    [BindProperty] public string TlpLocalModelInput { get; set; } = "";
    [BindProperty] public string TlpLocalEffortInput { get; set; } = "";
    public AiBudgetSettings CurrentBudgetSettings { get; private set; } = new();
    public AiBudgetStatus CurrentBudgetStatus { get; private set; } = new(false, false, DateTimeOffset.UtcNow, 0, null, 0, null, 0m, null, 0m, null, []);
    public IReadOnlyList<AiModelPrice> EffectivePriceTable { get; private set; } = [];
    public IReadOnlyList<AiModelPrice> CustomModelPrices { get; private set; } = [];
    [BindProperty] public string? DailyTokenCapInput { get; set; }
    [BindProperty] public string? MonthlyTokenCapInput { get; set; }
    [BindProperty] public string? DailyCostCapInput { get; set; }
    [BindProperty] public string? MonthlyCostCapInput { get; set; }
    [BindProperty] public string PriceProviderInput { get; set; } = "";
    [BindProperty] public string PriceModelInput { get; set; } = "";
    [BindProperty] public string PriceInputPerMillionInput { get; set; } = "0";
    [BindProperty] public string PriceOutputPerMillionInput { get; set; } = "0";
    private AiUsageService UsageService => aiUsage ?? new AiUsageService(database, configuration);

    private bool StageOverridesEntered() => new[]
    {
        ResearchProvider, ResearchModel, ResearchEffort, ArticleProvider, ArticleModel, ArticleEffort,
        DetectionProvider, DetectionModel, DetectionEffort, RepairProvider, RepairModel, RepairEffort,
        GroupingProvider, GroupingModel, GroupingEffort
    }.Any(x => !string.IsNullOrEmpty(x));
    [BindProperty] public string IocExclusion { get; set; } = "";
    [BindProperty] public int IpExpiryDays { get; set; } = ExpirySettings.DefaultIpDays;
    [BindProperty] public int DomainExpiryDays { get; set; } = ExpirySettings.DefaultDomainDays;
    [BindProperty] public int HashExpiryDays { get; set; } = ExpirySettings.DefaultHashDays;
    [BindProperty] public int UrlExpiryDays { get; set; } = ExpirySettings.DefaultUrlDays;
    [BindProperty] public int EmailExpiryDays { get; set; } = ExpirySettings.DefaultEmailDays;
    [BindProperty] public int SoftwareIdExpiryDays { get; set; } = ExpirySettings.DefaultSoftwareIdDays;
    [BindProperty] public int FileArtifactExpiryDays { get; set; } = ExpirySettings.DefaultFileArtifactDays;
    [BindProperty] public int HostArtifactExpiryDays { get; set; } = ExpirySettings.DefaultHostArtifactDays;
    [BindProperty] public int CertificateExpiryDays { get; set; } = ExpirySettings.DefaultCertificateDays;
    [BindProperty] public int OtherExpiryDays { get; set; } = ExpirySettings.DefaultOtherDays;
    [TempData] public string? Notice { get; set; }
    [TempData] public string? GeneratedApiKey { get; set; }

    public string DefaultFetchRoute => HomeFeedRoute.DefaultRoute(database);

    /// <summary>
    /// Provider choices for a select: configured providers, plus the stored value when it is no longer configured so the
    /// form never silently changes it. The default select's empty value means OpenAI.
    /// </summary>
    public IReadOnlyList<(string Value, string Label)> ProviderOptions(string current, bool isDefault)
    {
        var options = new List<(string, string)>
        {
            ("", isDefault ? DefaultOpenAiLabel() : "Inherit default")
        };
        foreach (var status in ProviderStatuses)
        {
            if (isDefault && status.Id == AiProviderIds.OpenAI) continue;
            if (status.Configured) options.Add((status.Id, status.DisplayName));
            else if (status.Id == current) options.Add((status.Id, $"{status.DisplayName} · missing"));
        }
        return options;
    }

    private string DefaultOpenAiLabel() =>
        ProviderStatuses.Any(x => x.Id == AiProviderIds.OpenAI && !x.Configured)
            ? $"{AiProviderIds.DisplayName(AiProviderIds.OpenAI)} · missing"
            : AiProviderIds.DisplayName(AiProviderIds.OpenAI);

    public Task<bool> CheckHomeRouteAsync(CancellationToken cancellationToken) =>
        homeRoute?.CheckAvailabilityAsync(cancellationToken) ?? Task.FromResult(false);

    public async Task<IActionResult> OnPostSaveFeedRouteAsync(string? route, CancellationToken cancellationToken)
    {
        if (route is not ("direct" or "home"))
        {
            Notice = "Select a valid default feed route.";
            return RedirectToPage();
        }
        if (route == "home" && !await CheckHomeRouteAsync(cancellationToken))
        {
            Notice = "The Tailscale Exit Node is unavailable. Check the Tailscale sidecar and proxy.";
            return RedirectToPage();
        }
        IocExclusionSettings.Set(database, HomeFeedRoute.DefaultSetting, route);
        Notice = "Default feed route saved.";
        return RedirectToPage();
    }

    public void OnGet()
    {
        Load();
        if (!string.IsNullOrWhiteSpace(GeneratedApiKey) || !string.IsNullOrWhiteSpace(GeneratedBriefingFeedUrl)) Response.Headers.CacheControl = "no-store";
    }

    public IActionResult OnPostSaveTlpPolicy()
    {
        if (!TlpLevels.IsValidThreshold(TlpAiThresholdInput) ||
            !TlpLevels.IsValidThreshold(TlpKqlThresholdInput) ||
            !TlpLevels.IsValidThreshold(TlpExportThresholdInput))
        {
            Notice = "Select valid TLP thresholds.";
            Load();
            return Page();
        }
        try
        {
            var service = tlpPolicyService ?? new TlpPolicyService(database, configuration);
            CurrentTlpPolicy = service.Save(new TlpPolicySettings(
                AiBlockThreshold: TlpLevels.NormalizeThreshold(TlpAiThresholdInput),
                KqlValidatorBlockThreshold: TlpLevels.NormalizeThreshold(TlpKqlThresholdInput),
                ExportBlockThreshold: TlpLevels.NormalizeThreshold(TlpExportThresholdInput),
                ExcludeRestrictedFromRss: TlpExcludeRssInput,
                ExcludeRestrictedFromApi: TlpExcludeApiInput,
                ExcludeRestrictedFromCsv: TlpExcludeCsvInput,
                BlockRestrictedNotifications: TlpBlockNotificationsInput,
                RouteRestrictedToLocalAi: TlpRouteLocalInput,
                LocalAiModel: (TlpLocalModelInput ?? "").Trim(),
                LocalAiEffort: TlpLocalEffortInput ?? ""));
            Notice = "TLP data-handling guardrails saved.";
            return RedirectToPage();
        }
        catch (ArgumentException ex)
        {
            Notice = ex.ParamName is null ? ex.Message : ex.Message.Replace($" (Parameter '{ex.ParamName}')", "", StringComparison.Ordinal);
            Load();
            return Page();
        }
    }

    public IActionResult OnPostSaveAiSettings()
    {
        AiProvider = (AiProvider ?? "").Trim();
        AiModel = (AiModel ?? "").Trim();
        AiEffort ??= "";
        ResearchProvider = (ResearchProvider ?? "").Trim();
        ResearchModel = (ResearchModel ?? "").Trim();
        ResearchEffort ??= "";
        ArticleProvider = (ArticleProvider ?? "").Trim();
        ArticleModel = (ArticleModel ?? "").Trim();
        ArticleEffort ??= "";
        DetectionProvider = (DetectionProvider ?? "").Trim();
        DetectionModel = (DetectionModel ?? "").Trim();
        DetectionEffort ??= "";
        RepairProvider = (RepairProvider ?? "").Trim();
        RepairModel = (RepairModel ?? "").Trim();
        RepairEffort ??= "";
        GroupingProvider = (GroupingProvider ?? "").Trim();
        GroupingModel = (GroupingModel ?? "").Trim();
        GroupingEffort ??= "";
        // A provider chosen in the form must have a credential. An empty default provider still means OpenAI
        // and can be saved before its credential is added. Every failing stage is reported at once.
        var chosenProviders = new[]
        {
            ("default model", AiProvider),
            ("research", ResearchProvider),
            ("article analysis", ArticleProvider),
            ("detection generation", DetectionProvider),
            ("KQL repair", RepairProvider),
            ("group naming", GroupingProvider)
        };
        // Only these errors block the save. Blank optional fields also put binding errors into ModelState, so its
        // error count says nothing about this form.
        var missingProviders = chosenProviders
            .Where(x => x.Item2.Length > 0 && AiModelSettings.IsKnownProvider(x.Item2) && !aiProviders.IsConfigured(x.Item2))
            .ToArray();
        if (missingProviders.Length > 0)
        {
            ModelState.Clear();
            foreach (var (stage, provider) in missingProviders)
                ModelState.AddModelError(string.Empty, $"The {stage} provider {AiProviderIds.DisplayName(provider)} is not configured. Add its credential through deployment configuration, or choose another provider.");
            ShowStageOverrides = true;
            Notice = null;
            Load(preserveAiInput: true);
            return Page();
        }
        try
        {
            CurrentAiSettings = aiModelSettings.Save(new AiModelSettings(AiModel, AiEffort,
                ResearchModel, ResearchEffort, ArticleModel, ArticleEffort,
                DetectionModel, DetectionEffort, RepairModel, RepairEffort,
                Provider: AiProvider,
                ResearchProvider: ResearchProvider,
                ArticleProvider: ArticleProvider,
                DetectionProvider: DetectionProvider,
                RepairProvider: RepairProvider,
                GroupingProvider: GroupingProvider,
                GroupingModel: GroupingModel,
                GroupingEffort: GroupingEffort));
            Notice = "AI model settings saved. They apply to analyses that start from now on.";
            return RedirectToPage();
        }
        catch (ArgumentException ex)
        {
            ModelState.AddModelError(string.Empty, ex.ParamName is null ? ex.Message : ex.Message.Replace($" (Parameter '{ex.ParamName}')", "", StringComparison.Ordinal));
            // A rejected stage pair is only visible, and fixable, with the overrides open.
            ShowStageOverrides = StageOverridesEntered();
            Notice = null;
            Load(preserveAiInput: true);
            return Page();
        }
    }

    public IActionResult OnPostSaveAiBudget()
    {
        if (!TryParseOptionalLong(DailyTokenCapInput, out var dailyTokens) ||
            !TryParseOptionalLong(MonthlyTokenCapInput, out var monthlyTokens))
        {
            Notice = "Enter valid non-negative whole numbers for token caps (leave blank or 0 to disable).";
            Load(preserveBudgetInput: true);
            return Page();
        }
        if (!TryParseOptionalDecimal(DailyCostCapInput, out var dailyCost) ||
            !TryParseOptionalDecimal(MonthlyCostCapInput, out var monthlyCost))
        {
            Notice = "Enter valid non-negative USD amounts for spend caps (leave blank or 0 to disable).";
            Load(preserveBudgetInput: true);
            return Page();
        }
        try
        {
            UsageService.SaveBudgetSettings(new AiBudgetSettings(dailyTokens, monthlyTokens, dailyCost, monthlyCost));
            Notice = "AI budget caps saved.";
            return RedirectToPage(null, null, "ai-budget-settings");
        }
        catch (ArgumentException ex)
        {
            Notice = ex.ParamName is null ? ex.Message : ex.Message.Replace($" (Parameter '{ex.ParamName}')", "", StringComparison.Ordinal);
            Load(preserveBudgetInput: true);
            return Page();
        }
    }

    public IActionResult OnPostSaveModelPrice()
    {
        const System.Globalization.NumberStyles DecimalStyle =
            System.Globalization.NumberStyles.AllowDecimalPoint |
            System.Globalization.NumberStyles.AllowLeadingWhite |
            System.Globalization.NumberStyles.AllowTrailingWhite;
        if (!decimal.TryParse((PriceInputPerMillionInput ?? "").Trim(), DecimalStyle, System.Globalization.CultureInfo.InvariantCulture, out var inputRate) ||
            !decimal.TryParse((PriceOutputPerMillionInput ?? "").Trim(), DecimalStyle, System.Globalization.CultureInfo.InvariantCulture, out var outputRate))
        {
            Notice = "Enter valid numeric USD rates per 1M input and output tokens.";
            Load();
            return Page();
        }
        try
        {
            UsageService.SaveCustomPrice(PriceProviderInput, PriceModelInput, inputRate, outputRate);
            Notice = $"Saved model price rate for {(PriceModelInput ?? "").Trim()}.";
            return RedirectToPage(null, null, "ai-budget-settings");
        }
        catch (ArgumentException ex)
        {
            Notice = ex.ParamName is null ? ex.Message : ex.Message.Replace($" (Parameter '{ex.ParamName}')", "", StringComparison.Ordinal);
            Load();
            return Page();
        }
    }

    public IActionResult OnPostRemoveModelPrice(string? provider, string? modelPattern)
    {
        UsageService.RemoveCustomPrice(provider, modelPattern);
        Notice = $"Removed custom model price override for {(modelPattern ?? "").Trim()}.";
        return RedirectToPage(null, null, "ai-budget-settings");
    }

    private static bool TryParseOptionalLong(string? raw, out long? value)
    {
        value = null;
        if (string.IsNullOrWhiteSpace(raw)) return true;
        if (!long.TryParse(raw.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsed) || parsed < 0)
            return false;
        value = parsed == 0 ? null : parsed;
        return true;
    }

    private static bool TryParseOptionalDecimal(string? raw, out decimal? value)
    {
        value = null;
        if (string.IsNullOrWhiteSpace(raw)) return true;
        const System.Globalization.NumberStyles DecimalStyle =
            System.Globalization.NumberStyles.AllowDecimalPoint |
            System.Globalization.NumberStyles.AllowLeadingWhite |
            System.Globalization.NumberStyles.AllowTrailingWhite;
        if (!decimal.TryParse(raw.Trim(), DecimalStyle, System.Globalization.CultureInfo.InvariantCulture, out var parsed) || parsed < 0m)
            return false;
        value = parsed == 0m ? null : parsed;
        return true;
    }

    public IActionResult OnPostCreateBackup()
    {
        if (backups is null)
        {
            Notice = "Backup service is unavailable.";
            return RedirectToPage();
        }
        try
        {
            var path = backups.CreateBackup();
            backups.Prune(DateTimeOffset.UtcNow);
            Notice = $"Database backup created: {Path.GetFileName(path)}";
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException)
        {
            Notice = $"Database backup failed: {ex.Message}";
        }
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostTestKqlValidatorAsync(CancellationToken cancellationToken)
    {
        if (!KqlValidatorEnabled)
        {
            Notice = "KQL validation is turned off (KqlValidator:Enabled=false), so no probe was sent.";
            return RedirectToPage();
        }
        var endpoint = configuration?["KqlValidator:Endpoint"] ?? "https://mcp.xdrinternals.com/mcp";
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            using var fallbackClient = httpClients is null ? new HttpClient() : null;
            var client = httpClients?.CreateClient() ?? fallbackClient!;
            var payload = new System.Text.Json.Nodes.JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = 1,
                ["method"] = "tools/call",
                ["params"] = new System.Text.Json.Nodes.JsonObject
                {
                    ["name"] = "validate_kql",
                    ["arguments"] = new System.Text.Json.Nodes.JsonObject
                    {
                        ["environment"] = "Unified",
                        ["profile"] = "Detection",
                        ["query"] = "DeviceEvents | take 1"
                    }
                }
            };
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = new StringContent(payload.ToJsonString(), System.Text.Encoding.UTF8, "application/json")
            };
            request.Headers.Accept.ParseAdd("application/json");
            request.Headers.Accept.ParseAdd("text/event-stream");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseContentRead, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                Notice = $"KQL validator returned HTTP {(int)response.StatusCode} {response.ReasonPhrase}.";
                return RedirectToPage();
            }
            var body = await response.Content.ReadAsStringAsync(timeout.Token);
            var parsed = KqlResponseParser.Parse(body, response.Content.Headers.ContentType?.MediaType);
            var valid = parsed.TryGetProperty("valid", out var v) ? v.GetBoolean().ToString() : "unknown";
            var state = parsed.TryGetProperty("state", out var s) ? s.GetString() : "ok";
            Notice = $"KQL validator reachable (state: {state}, probe valid: {valid}).";
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            Notice = $"KQL validator unreachable: {ex.Message}";
        }
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostRefreshModelsAsync(CancellationToken cancellationToken)
    {
        var provider = AiModelSettings.IsKnownProvider(ModelListProvider) ? ModelListProvider : AiProviderIds.OpenAI;
        if (!aiProviders.IsConfigured(provider))
        {
            Notice = provider == AiProviderIds.OpenAI
                ? "Add the OpenAI API key through deployment configuration before loading model IDs."
                : $"Add the {AiProviderIds.DisplayName(provider)} configuration through deployment configuration before loading model IDs.";
            Load();
            return Page();
        }
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            AvailableModels = await aiProviders.ListModelsAsync(provider, timeout.Token);
            Notice = $"Loaded {AvailableModels.Count} model IDs from {AiProviderIds.DisplayName(provider)}. Choose one below or enter a deployment ID manually.";
        }
        catch (Exception ex) when (ex is HttpRequestException or System.Text.Json.JsonException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            Notice = $"Could not load model IDs from {AiProviderIds.DisplayName(provider)}. Check the credential and network, or enter a model/deployment ID manually.";
        }
        Load();
        return Page();
    }

    public IActionResult OnPostAddIocExclusion()
    {
        IocExclusion = (IocExclusion ?? "").Trim();
        if (!IocExclusionMatcher.IsValidRule(IocExclusion))
        {
            Notice = "Enter a domain, IP address, or IP range in CIDR notation (for example, example.com or 192.0.2.0/24).";
            Load();
            return Page();
        }
        database.Execute("INSERT OR IGNORE INTO ioc_exclusions(value,created_utc) VALUES(?,?)", IocExclusion, DateTimeOffset.UtcNow.ToString("O"));
        Notice = "IOC exclusion saved. Matching indicators are hidden from IOC results, exports, and the API.";
        return RedirectToPage();
    }

    public IActionResult OnPostRemoveIocExclusion(long id)
    {
        database.Execute("DELETE FROM ioc_exclusions WHERE id=?", id);
        Notice = "IOC exclusion removed.";
        return RedirectToPage();
    }

    public IActionResult OnPostSaveBriefing()
    {
        var prompt = (BriefingPromptInput ?? "").Trim();
        if (!TimeOnly.TryParse(BriefingTimeInput, out var time) || prompt.Length > 10000 || (prompt.Length > 0 && prompt.Length < 20))
        {
            Notice = "Enter a valid UTC generation time and a prompt of at most 10,000 characters (or leave it blank to restore the default)."; Load(); return Page();
        }
        IocExclusionSettings.Set(database, "briefing_enabled", BriefingEnabledInput ? "true" : "false");
        IocExclusionSettings.Set(database, "briefing_time_utc", time.ToString("HH:mm"));
        if (prompt.Length == 0) database.Execute("DELETE FROM app_settings WHERE key='briefing_prompt'");
        else IocExclusionSettings.Set(database, "briefing_prompt", prompt);
        Notice = prompt.Length == 0 ? "Threat briefing settings saved. The default system prompt has been restored." : "Threat briefing settings saved."; return RedirectToPage();
    }

    public IActionResult OnPostAddBriefingFollow()
    {
        FollowName = (FollowName ?? "").Trim();
        if (FollowKind is not ("vendor" or "industry" or "product") || FollowName.Length is < 2 or > 200)
        { Notice = "Choose a vendor, industry, or product and enter a name between 2 and 200 characters."; Load(); return Page(); }
        var kind = FollowKind;
        var existing = briefings.Available(kind);
        database.Execute("INSERT OR IGNORE INTO briefing_follows(kind,name,is_enabled,is_custom) VALUES(?,?,1,?)", kind, FollowName, existing.Contains(FollowName, StringComparer.OrdinalIgnoreCase) ? 0 : 1);
        Notice = "Followed item added."; return RedirectToPage();
    }

    public IActionResult OnPostToggleBriefingFollow(long id)
    {
        database.Execute("UPDATE briefing_follows SET is_enabled=CASE is_enabled WHEN 1 THEN 0 ELSE 1 END WHERE id=?", id); Notice = "Followed item status updated."; return RedirectToPage();
    }
    public IActionResult OnPostRemoveBriefingFollow(long id)
    {
        database.Execute("DELETE FROM briefing_follows WHERE id=?", id); Notice = "Followed item removed."; return RedirectToPage();
    }
    public IActionResult OnPostRotateBriefingFeed()
    {
        var token = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        IocExclusionSettings.Set(database, "briefing_rss_hash", BriefingService.HashFeedId(token));
        GeneratedBriefingFeedUrl = $"{Request.Scheme}://{Request.Host}/briefings/rss/{token}";
        Response.Headers.CacheControl = "no-store"; Notice = "Briefing RSS access ID generated. Copy the feed URL now; it cannot be displayed again."; return RedirectToPage();
    }

    public IActionResult OnPostRevokeBriefingFeed()
    {
        IocExclusionSettings.Set(database, "briefing_rss_hash", "");
        GeneratedBriefingFeedUrl = null;
        Notice = "Briefing RSS access revoked.";
        return RedirectToPage();
    }

    public IActionResult OnPostSaveNotificationChannel(string? channelId, bool enabled, string[]? triggers)
    {
        if (notificationSettings is null)
        {
            Notice = "Notification settings service is unavailable.";
            return RedirectToPage();
        }
        Notice = notificationSettings.SaveChannelOverride(channelId ?? "", enabled, triggers ?? [])
            ? "Outbound notification channel routing saved."
            : "Notification channel could not be updated. Check deployment configuration.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostTestNotificationAsync(string? channelId, CancellationToken cancellationToken)
    {
        if (notificationService is null)
        {
            Notice = "Outbound notification service is unavailable.";
            return RedirectToPage();
        }
        var requestBaseUrl = HttpContext is null ? null : $"{Request.Scheme}://{Request.Host}";
        var result = await notificationService.SendTestAsync(channelId ?? "", requestBaseUrl, cancellationToken);
        Notice = result.Success ? result.Message : $"Test notification failed: {result.Message}";
        return RedirectToPage();
    }

    public IActionResult OnPostRetryNotificationDelivery(long deliveryId)
    {
        if (notificationService is null)
        {
            Notice = "Outbound notification service is unavailable.";
            return RedirectToPage();
        }
        Notice = notificationService.RetryDelivery(deliveryId)
            ? "Failed delivery queued for retry."
            : "Delivery is not in a failed state.";
        return RedirectToPage();
    }

    public IActionResult OnPostToggleM365(bool enabled)
    {
        IocExclusionSettings.Set(database, "exclude_m365_endpoints", enabled ? "true" : "false");
        Notice = enabled ? "Microsoft 365 URL and IP range exclusions enabled." : "Microsoft 365 URL and IP range exclusions disabled.";
        return RedirectToPage();
    }

    public IActionResult OnPostToggleVulnEnrichment(bool enabled)
    {
        IocExclusionSettings.Set(database, "vuln_enrichment_enabled", enabled ? "true" : "false");
        Notice = enabled ? "Vulnerability prioritization enrichment (CISA KEV, EPSS, NVD CVSS) enabled." : "Vulnerability prioritization enrichment disabled.";
        return RedirectToPage();
    }

    public IActionResult OnPostSaveDiagnosticsVisibility()
    {
        IocExclusionSettings.Set(database, "diagnostics_visible", DiagnosticsVisibleInput ? "true" : "false");
        Notice = DiagnosticsVisibleInput ? "Diagnostics tab enabled." : "Diagnostics tab hidden.";
        return RedirectToPage();
    }

    public IActionResult OnPostSaveInboxDefaults()
    {
        if (!InboxCoverageSettings.IsValidView(DefaultCoverageViewInput))
        {
            Notice = "Choose a valid default coverage view.";
            Load();
            return Page();
        }
        IocExclusionSettings.Set(database, InboxCoverageSettings.DefaultViewKey, DefaultCoverageViewInput);
        Notice = "Inbox defaults saved.";
        return RedirectToPage();
    }

    public IActionResult OnPostSaveGroupingAiReview()
    {
        if (GroupingAiReviewBudgetInput is < ArticleGroupingAiSettings.MinBudget or > ArticleGroupingAiSettings.MaxBudget)
        {
            Notice = $"Enter an AI grouping review budget between {ArticleGroupingAiSettings.MinBudget} and {ArticleGroupingAiSettings.MaxBudget} candidates per run.";
            Load();
            return Page();
        }
        var saved = ArticleGroupingAiSettings.Save(database, GroupingAiReviewEnabledInput, GroupingAiReviewBudgetInput);
        Notice = saved.Enabled
            ? $"Optional AI grouping review enabled (up to {saved.Budget} candidates per run)."
            : "Optional AI grouping review disabled.";
        return RedirectToPage();
    }

    public IActionResult OnPostSaveIocExpiry()
    {
        var values = new[] { IpExpiryDays, DomainExpiryDays, HashExpiryDays, UrlExpiryDays, EmailExpiryDays, SoftwareIdExpiryDays, FileArtifactExpiryDays, HostArtifactExpiryDays, CertificateExpiryDays, OtherExpiryDays };
        if (values.Any(value => value is < 0 or > 3650))
        {
            Notice = "IOC expiry must be between 0 and 3650 days. Use 0 to keep that IOC type active indefinitely.";
            Load();
            return Page();
        }
        IocExclusionSettings.Set(database, "ioc_expiry_ip_days", IpExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_domain_days", DomainExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_hash_days", HashExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_url_days", UrlExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_email_days", EmailExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_software_id_days", SoftwareIdExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_file_artifact_days", FileArtifactExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_host_artifact_days", HostArtifactExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_certificate_days", CertificateExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        IocExclusionSettings.Set(database, "ioc_expiry_other_days", OtherExpiryDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Notice = "IOC expiry settings saved.";
        return RedirectToPage();
    }

    public IActionResult OnPostRotateApiKey()
    {
        var now = DateTimeOffset.UtcNow;
        var currentHash = IocExclusionSettings.Get(database, "api_key_current_hash");
        if (!string.IsNullOrWhiteSpace(currentHash))
        {
            IocExclusionSettings.Set(database, "api_key_previous_hash", currentHash);
            IocExclusionSettings.Set(database, "api_key_previous_expires_utc", now.AddHours(24).ToString("O"));
        }
        else
        {
            IocExclusionSettings.Set(database, "api_key_previous_hash", "");
            IocExclusionSettings.Set(database, "api_key_previous_expires_utc", "");
        }

        var key = ApiKeySecurity.Generate();
        IocExclusionSettings.Set(database, "api_key_current_hash", ApiKeySecurity.Hash(key));
        IocExclusionSettings.Set(database, "api_key_last_rotated_utc", now.ToString("O"));
        GeneratedApiKey = key;
        Notice = "API key rotated. Copy the new value now; it will not be shown again.";
        return RedirectToPage();
    }

    private void Load(bool preserveAiInput = false, bool preserveBudgetInput = false)
    {
        BriefingFollows = database.Query("SELECT * FROM briefing_follows ORDER BY kind,name COLLATE NOCASE");
        var available = briefings.AvailableByKind("vendor", "industry", "product");
        AvailableBriefingVendors = available["vendor"];
        AvailableBriefingIndustries = available["industry"];
        AvailableBriefingProducts = available["product"];
        BriefingEnabled = IocExclusionSettings.Get(database, "briefing_enabled") != "false";
        var savedTime = IocExclusionSettings.Get(database, "briefing_time_utc");
        BriefingTimeUtc = TimeOnly.TryParse(savedTime, out var configuredTime) ? configuredTime.ToString("HH:mm") : "06:00";
        BriefingPrompt = BriefingService.ResolvePrompt(IocExclusionSettings.Get(database, "briefing_prompt"));
        BriefingEnabledInput = BriefingEnabled; BriefingTimeInput = BriefingTimeUtc; BriefingPromptInput = BriefingPrompt;
        BriefingFeedActive = !string.IsNullOrWhiteSpace(IocExclusionSettings.Get(database, "briefing_rss_hash"));
        DiagnosticsVisible = IocExclusionSettings.Get(database, "diagnostics_visible") == "true";
        DiagnosticsVisibleInput = DiagnosticsVisible;
        DefaultCoverageView = InboxCoverageSettings.ReadDefaultView(database);
        DefaultCoverageViewInput = DefaultCoverageView;
        var groupingAi = ArticleGroupingAiSettings.Read(database);
        GroupingAiReviewEnabled = groupingAi.Enabled;
        GroupingAiReviewEnabledInput = groupingAi.Enabled;
        GroupingAiReviewBudget = groupingAi.Budget;
        GroupingAiReviewBudgetInput = groupingAi.Budget;
        BackupInfo = backups?.GetSummary();
        ApiKeyConfigured = aiProviders.IsConfigured(AiProviderIds.OpenAI);
        CurrentAiSettings = aiModelSettings.Read();
        if (!preserveAiInput)
        {
            AiModel = CurrentAiSettings.Model;
            AiEffort = CurrentAiSettings.Effort;
            ResearchModel = CurrentAiSettings.ResearchModel;
            ResearchEffort = CurrentAiSettings.ResearchEffort;
            ArticleModel = CurrentAiSettings.ArticleModel;
            ArticleEffort = CurrentAiSettings.ArticleEffort;
            DetectionModel = CurrentAiSettings.DetectionModel;
            DetectionEffort = CurrentAiSettings.DetectionEffort;
            RepairModel = CurrentAiSettings.RepairModel;
            RepairEffort = CurrentAiSettings.RepairEffort;
            AiProvider = CurrentAiSettings.Provider;
            ResearchProvider = CurrentAiSettings.ResearchProvider;
            ArticleProvider = CurrentAiSettings.ArticleProvider;
            DetectionProvider = CurrentAiSettings.DetectionProvider;
            RepairProvider = CurrentAiSettings.RepairProvider;
            GroupingProvider = CurrentAiSettings.GroupingProvider;
            GroupingModel = CurrentAiSettings.GroupingModel;
            GroupingEffort = CurrentAiSettings.GroupingEffort;
        }
        ProviderStatuses = AiModelSettings.KnownProviders
            .Select(id => new AiProviderStatus(id, AiProviderIds.DisplayName(id), aiProviders.IsConfigured(id), AiProviderRegistry.RetentionNote(id)))
            .ToArray();
        AiProvidersReady = CurrentAiSettings.IsConfigured && CurrentAiSettings.ProvidersInUse().All(aiProviders.IsConfigured);
        if (!aiProviders.IsConfigured(ModelListProvider))
        {
            ModelListProvider = aiProviders.IsConfigured(CurrentAiSettings.DefaultProvider)
                ? CurrentAiSettings.DefaultProvider
                : aiProviders.ConfiguredProviders.FirstOrDefault() ?? AiProviderIds.OpenAI;
        }
        ApiKeyActive = !string.IsNullOrWhiteSpace(IocExclusionSettings.Get(database, "api_key_current_hash"));
        ApiKeyLastRotatedUtc = IocExclusionSettings.Get(database, "api_key_last_rotated_utc");
        IocExclusions = database.Query("SELECT id,value,created_utc FROM ioc_exclusions ORDER BY value COLLATE NOCASE");
        ExcludeM365 = IocExclusionSettings.Get(database, "exclude_m365_endpoints") == "true";
        M365RefreshedUtc = IocExclusionSettings.Get(database, "m365_endpoints_refreshed_utc");
        M365RefreshError = IocExclusionSettings.Get(database, "m365_endpoints_error");
        VulnEnrichmentEnabled = VulnerabilityEnrichmentStore.IsEnabled(database, configuration);
        VulnKevRefreshedUtc = IocExclusionSettings.Get(database, "vuln_kev_refreshed_utc");
        VulnKevCount = IocExclusionSettings.Get(database, "vuln_kev_count");
        VulnKevError = IocExclusionSettings.Get(database, "vuln_kev_error");
        VulnEpssRefreshedUtc = IocExclusionSettings.Get(database, "vuln_epss_refreshed_utc");
        VulnEpssError = IocExclusionSettings.Get(database, "vuln_epss_error");
        VulnNvdRefreshedUtc = IocExclusionSettings.Get(database, "vuln_nvd_refreshed_utc");
        VulnNvdError = IocExclusionSettings.Get(database, "vuln_nvd_error");
        ExpiryDays = ExpirySettings.Read(database);
        IpExpiryDays = ExpiryDays.Ip;
        DomainExpiryDays = ExpiryDays.Domain;
        HashExpiryDays = ExpiryDays.Hash;
        UrlExpiryDays = ExpiryDays.Url;
        EmailExpiryDays = ExpiryDays.Email;
        SoftwareIdExpiryDays = ExpiryDays.SoftwareId;
        FileArtifactExpiryDays = ExpiryDays.FileArtifact;
        HostArtifactExpiryDays = ExpiryDays.HostArtifact;
        CertificateExpiryDays = ExpiryDays.Certificate;
        OtherExpiryDays = ExpiryDays.Other;
        NotificationsGloballyEnabled = notificationSettings?.IsGloballyEnabled ?? true;
        var latestByChannel = notificationService?.ReadLatestByChannel();
        NotificationChannels = notificationSettings?.ReadChannelViews(latestByChannel) ?? [];
        RecentNotificationDeliveries = notificationService?.ReadRecentDeliveries(20) ?? [];
        CurrentTlpPolicy = (tlpPolicyService ?? new TlpPolicyService(database, configuration)).Read();
        TlpAiThresholdInput = CurrentTlpPolicy.AiBlockThreshold;
        TlpKqlThresholdInput = CurrentTlpPolicy.KqlValidatorBlockThreshold;
        TlpExportThresholdInput = CurrentTlpPolicy.ExportBlockThreshold;
        TlpExcludeRssInput = CurrentTlpPolicy.ExcludeRestrictedFromRss;
        TlpExcludeApiInput = CurrentTlpPolicy.ExcludeRestrictedFromApi;
        TlpExcludeCsvInput = CurrentTlpPolicy.ExcludeRestrictedFromCsv;
        TlpBlockNotificationsInput = CurrentTlpPolicy.BlockRestrictedNotifications;
        TlpRouteLocalInput = CurrentTlpPolicy.RouteRestrictedToLocalAi;
        TlpLocalModelInput = CurrentTlpPolicy.LocalAiModel;
        TlpLocalEffortInput = CurrentTlpPolicy.LocalAiEffort;
        CurrentBudgetSettings = UsageService.ReadBudgetSettings();
        CurrentBudgetStatus = UsageService.GetBudgetStatus();
        EffectivePriceTable = UsageService.ReadEffectivePriceTable();
        CustomModelPrices = UsageService.ReadCustomPrices();
        if (!preserveBudgetInput)
        {
            DailyTokenCapInput = CurrentBudgetSettings.DailyTokenCap?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";
            MonthlyTokenCapInput = CurrentBudgetSettings.MonthlyTokenCap?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";
            DailyCostCapInput = CurrentBudgetSettings.DailyCostCapUsd?.ToString("0.####", System.Globalization.CultureInfo.InvariantCulture) ?? "";
            MonthlyCostCapInput = CurrentBudgetSettings.MonthlyCostCapUsd?.ToString("0.####", System.Globalization.CultureInfo.InvariantCulture) ?? "";
        }
    }
}

public sealed record AiProviderStatus(string Id, string DisplayName, bool Configured, string RetentionNote);
