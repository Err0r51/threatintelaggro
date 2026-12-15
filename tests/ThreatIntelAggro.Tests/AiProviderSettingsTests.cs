using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro.Pages;
using Xunit;
using static ThreatIntelAggro.Tests.AiStageRunnerTests;

namespace ThreatIntelAggro.Tests;

/// <summary>Per-stage provider settings, snapshots and egress controls.</summary>
[Collection("Database checks")]
public sealed class AiProviderSettingsTests
{
    private const string Research = """{"related_sources":[],"search_excerpts":[]}""";
    private const string Article = """{"schema_version":"1.2","language":"en","category":"Existing Research","category_rationale":"r","summary":{"headline":"h","overview":"o","key_findings":[],"evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture article"}]},"iocs":[],"references":[{"source_id":"src_article","url":"https://example.org/","title":"Fixture","kind":"original","inspection_status":"fetched","relevance":"original"}],"mitre_mappings":[],"industries":[],"threat_actors":[],"vendors":[],"products":[],"malware":[],"campaigns":[],"vulnerabilities":[],"targeted_countries":[],"detection_assessment":{"potential":"uncertain","reason":"r","evidence":[]},"coverage":{"limitations":[],"uninspected_source_ids":[],"conflicting_claims":[]}}""";
    private const string NoDetections = """{"schema_version":"1.1","outcome":"no_supported_detection","reason":"r","detections":[],"coverage":[]}""";

    // Settings and a snapshot saved before providers existed: no provider fields at all.
    private const string LegacySettings = """{"Model":"legacy-default","Effort":"medium","ResearchModel":"","ResearchEffort":"low","ArticleModel":"","ArticleEffort":"high","DetectionModel":"deployment-prod","DetectionEffort":"high","RepairModel":"","RepairEffort":"low","Revision":3}""";
    private const string LegacySnapshot = """{"Model":"legacy-default","Effort":"medium","ResearchModel":"","ResearchEffort":"low","ArticleModel":"","ArticleEffort":"high","DetectionModel":"deployment-prod","DetectionEffort":"high","RepairModel":"","RepairEffort":"low","Revision":3}""";

    [Fact]
    public async Task Settings_and_snapshots_saved_before_providers_existed_resolve_to_openai_with_their_old_models()
    {
        // Given settings saved before providers existed, including a stage with a model and no provider, and a snapshot taken under them
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        db.Execute("INSERT INTO app_settings(key,value) VALUES('ai_model_settings',?)", LegacySettings);
        InsertArticle(db, "pending");
        db.Execute("INSERT INTO article_ai_config(article_id,config_json) VALUES(1,?)", LegacySnapshot);
        var config = Config();

        // When they are read after the upgrade
        var settings = new AiModelSettingsService(db, config).Read();
        var snapshot = AiModelSettingsService.FromSnapshot(LegacySnapshot);

        // Then every stage resolves to openai with its old model and effort
        foreach (var resolved in new[] { settings, snapshot })
        {
            Assert.Equal(("openai", "legacy-default", "low"), resolved.ResolveStage("research"));
            Assert.Equal(("openai", "legacy-default", "high"), resolved.ResolveStage("article-analysis"));
            Assert.Equal(("openai", "deployment-prod", "high"), resolved.ResolveStage("detection-generation"));
            Assert.Equal(("openai", "legacy-default", "low"), resolved.ResolveStage("kql-repair-0"));
            Assert.Equal(("openai", "legacy-default", "medium"), resolved.ResolveStage("screenshot-extraction"));
        }
        // and group naming resolves to openai/gpt-6-luna/low, with the provider written explicitly
        Assert.Equal(("openai", "gpt-6-luna", "low"), settings.ResolveStage(AiModelSettings.GroupNamingStage));
        using (var stored = JsonDocument.Parse(db.Query("SELECT value FROM app_settings WHERE key='ai_model_settings'")[0]["value"]!))
        {
            Assert.Equal("openai", stored.RootElement.GetProperty("DetectionProvider").GetString());
            Assert.Equal("openai", stored.RootElement.GetProperty("GroupingProvider").GetString());
            Assert.Equal("gpt-6-luna", stored.RootElement.GetProperty("GroupingModel").GetString());
            Assert.Equal("low", stored.RootElement.GetProperty("GroupingEffort").GetString());
            Assert.Equal(3, stored.RootElement.GetProperty("Revision").GetInt64());
        }
        Assert.Equal(settings, new AiModelSettingsService(db, config).Read());

        // An analysis that retries under the old snapshot sends every stage to openai with the old models
        var handler = StageHandler(Research, Article, NoDetections);
        Assert.True(await Service(db, config, handler).AnalyzeOneAsync(1), db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);
        var rows = db.Query("SELECT stage_key,provider,requested_model FROM analysis_responses WHERE article_id=1");
        Assert.All(rows, row => Assert.Equal("openai", row["provider"]));
        Assert.Equal("deployment-prod", rows.Single(x => x["stage_key"] == "detection-generation")["requested_model"]);
        Assert.Equal("legacy-default", rows.Single(x => x["stage_key"] == "research")["requested_model"]);
    }

    [Fact]
    public void Settings_save_rejects_a_provider_without_a_model_and_shows_the_stored_pairs()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = Config();
        IocExclusionSettings.Set(db, "briefing_prompt", "Custom briefing prompt");
        var registry = AiTestWiring.Registry(new CapturingHandler(_ => throw new InvalidOperationException("No request expected.")), config);
        SettingsModel Page() => new(db, new AiModelSettingsService(db, config), registry, new BriefingService(db, new NoopWriter())) { PageContext = new() };

        // A stage that sets a provider without a model is rejected with a message naming the stage
        var page = Page();
        page.AiModel = "default-model";
        page.ResearchProvider = "openai";
        page.ResearchModel = "";
        Assert.IsType<Microsoft.AspNetCore.Mvc.RazorPages.PageResult>(page.OnPostSaveAiSettings());
        Assert.Contains("research", Errors(page));
        Assert.Equal("", new AiModelSettingsService(db, config).Read().Model);
        // and the re-rendered page keeps the overrides open and the other forms' saved values
        Assert.True(page.ShowStageOverrides);
        Assert.Equal("Custom briefing prompt", page.BriefingPromptInput);

        // A stage that sets an unconfigured provider is rejected with a message naming the stage
        page = Page();
        page.AiModel = "default-model";
        page.ArticleProvider = "anthropic";
        page.ArticleModel = "claude-opus-5-5";
        page.OnPostSaveAiSettings();
        Assert.Contains("article analysis", Errors(page));
        Assert.Contains("not configured", Errors(page));

        // A stage that sets a model without a provider is saved with the default provider, shown explicitly
        page = Page();
        page.AiModel = "default-model";
        page.AiEffort = "medium";
        page.DetectionModel = "detection-model";
        page.DetectionEffort = "high";
        page.OnPostSaveAiSettings();
        Assert.Empty(Errors(page));
        var reloaded = Page();
        reloaded.OnGet();
        Assert.Equal("openai", reloaded.DetectionProvider);
        Assert.Equal("detection-model", reloaded.DetectionModel);
        Assert.Contains(reloaded.ProviderOptions(reloaded.DetectionProvider, isDefault: false), option => option.Value == "openai");
        // and the page lists each provider with its retention note
        Assert.Equal(["openai", "anthropic", "local"], reloaded.ProviderStatuses.Select(x => x.Id));
        Assert.All(reloaded.ProviderStatuses, status => Assert.False(string.IsNullOrWhiteSpace(status.RetentionNote)));
        Assert.True(reloaded.ProviderStatuses.Single(x => x.Id == "openai").Configured);
        Assert.False(reloaded.ProviderStatuses.Single(x => x.Id == "anthropic").Configured);
        Assert.False(reloaded.ProviderStatuses.Single(x => x.Id == "local").Configured);
    }

    [Theory]
    [InlineData("anthropic", "Anthropic")]
    [InlineData("openai", "OpenAI")]
    public void Settings_save_reports_every_stage_whose_provider_is_not_configured(string missing, string displayName)
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        // Only the default provider has a credential; two stages name the missing one
        var config = missing == "anthropic" ? Config() : new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["AI:Providers:Anthropic:ApiKey"] = "fixture" }).Build();
        var registry = AiTestWiring.Registry(new CapturingHandler(_ => throw new InvalidOperationException("No request expected.")), config);
        var page = new SettingsModel(db, new AiModelSettingsService(db, config), registry, new BriefingService(db, new NoopWriter())) { PageContext = new() };
        page.AiProvider = missing == "anthropic" ? "openai" : "anthropic";
        page.AiModel = "default-model";
        page.ArticleProvider = missing;
        page.ArticleModel = "article-model";
        page.GroupingProvider = missing;
        page.GroupingModel = "grouping-model";

        Assert.IsType<Microsoft.AspNetCore.Mvc.RazorPages.PageResult>(page.OnPostSaveAiSettings());

        var errors = page.ModelState.Values.SelectMany(x => x.Errors).Select(x => x.ErrorMessage).ToArray();
        Assert.Equal(2, errors.Length);
        Assert.Contains(errors, x => x.Contains($"article analysis provider {displayName} is not configured", StringComparison.Ordinal));
        Assert.Contains(errors, x => x.Contains($"group naming provider {displayName} is not configured", StringComparison.Ordinal));
        Assert.Equal("", new AiModelSettingsService(db, config).Read().Model);
        Assert.True(page.ShowStageOverrides);
    }

    [Fact]
    public void Settings_save_succeeds_when_blank_optional_fields_left_binding_errors()
    {
        // A real form post leaves a "required" binding error for every blank non-nullable string, such as an
        // effort left on the provider default or an empty stage override.
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = Config();
        var registry = AiTestWiring.Registry(new CapturingHandler(_ => throw new InvalidOperationException("No request expected.")), config);
        var page = new SettingsModel(db, new AiModelSettingsService(db, config), registry, new BriefingService(db, new NoopWriter())) { PageContext = new() };
        page.AiModel = "default-model";
        page.ModelState.AddModelError(nameof(SettingsModel.AiEffort), "The AiEffort field is required.");
        page.ModelState.AddModelError(nameof(SettingsModel.ResearchModel), "The ResearchModel field is required.");

        Assert.IsType<Microsoft.AspNetCore.Mvc.RedirectToPageResult>(page.OnPostSaveAiSettings());

        Assert.Equal("default-model", new AiModelSettingsService(db, config).Read().Model);
        Assert.False(page.ShowStageOverrides);
    }

    [Theory]
    [InlineData("openai", "", true, true)]
    [InlineData("openai", "", false, false)]
    [InlineData("anthropic", "", true, false)]
    [InlineData("openai", "anthropic", true, false)]
    public void Settings_badge_is_ready_only_when_every_provider_in_use_has_a_credential(string defaultProvider, string researchProvider, bool openAiKey, bool ready)
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = openAiKey ? Config() : new ConfigurationBuilder().Build();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("default-model", "high",
            ResearchModel: researchProvider.Length == 0 ? "" : "research-model",
            Provider: defaultProvider,
            ResearchProvider: researchProvider));
        var registry = AiTestWiring.Registry(new CapturingHandler(_ => throw new InvalidOperationException("No request expected.")), config);
        var page = new SettingsModel(db, new AiModelSettingsService(db, config), registry, new BriefingService(db, new NoopWriter())) { PageContext = new() };

        page.OnGet();

        Assert.True(page.CurrentAiSettings.IsConfigured);
        Assert.Equal(ready, page.AiProvidersReady);
    }

    [Theory]
    [InlineData("settings")]
    [InlineData("snapshot")]
    public async Task An_unknown_provider_fails_analysis_before_any_configuration_lookup_or_request(string where)
    {
        // Given a stored settings row or snapshot carrying a crafted provider ID
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        const string crafted = "Evil.Provider";
        var recording = new RecordingConfigurationSource();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "fixture" }).Add(recording).Build();
        var service = new AiModelSettingsService(db, config);
        service.Save(new AiModelSettings("fixture-model", "high"));
        var craftedJson = JsonSerializer.Serialize(new AiModelSettings("fixture-model", "high", ResearchProvider: crafted, ResearchModel: "x", Revision: 9));
        if (where == "settings") db.Execute("UPDATE app_settings SET value=? WHERE key='ai_model_settings'", craftedJson);
        InsertArticle(db, "pending");
        if (where == "snapshot") db.Execute("INSERT INTO article_ai_config(article_id,config_json) VALUES(1,?)", craftedJson);
        var handler = new CapturingHandler(_ => throw new InvalidOperationException("No request expected."));

        // When analysis reads it
        Assert.False(await Service(db, config, handler).AnalyzeOneAsync(1));

        // Then it fails with a message naming the stage, before any request or a lookup that uses the crafted ID
        var article = db.Query("SELECT ai_status,ai_error FROM articles WHERE id=1")[0];
        Assert.Equal("failed", article["ai_status"]);
        Assert.Contains("research stage", article["ai_error"]);
        Assert.Empty(handler.Requests);
        Assert.DoesNotContain(recording.Keys, key => key.Contains(crafted, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Model_list_provider_starts_on_the_default_provider_when_it_is_configured()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["OpenAI:ApiKey"] = "fixture-openai",
            ["AI:Providers:Anthropic:ApiKey"] = "fixture-anthropic"
        }).Build();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("claude-opus-5-5", "low", Provider: "anthropic"));
        var registry = AiTestWiring.Registry(new CapturingHandler(_ => throw new InvalidOperationException("No request expected.")), config);
        var page = new SettingsModel(db, new AiModelSettingsService(db, config), registry, new BriefingService(db, new NoopWriter())) { PageContext = new() };

        page.OnGet();

        Assert.Equal("anthropic", page.ModelListProvider);
        Assert.True(page.AiProvidersReady);
    }

    [Fact]
    public async Task An_unknown_default_provider_fails_briefing_and_group_naming_before_any_request()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = Config();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("fixture-model", "high"));
        db.Execute("UPDATE app_settings SET value=? WHERE key='ai_model_settings'", JsonSerializer.Serialize(new AiModelSettings("fixture-model", "high", Provider: "../../etc", Revision: 9)));
        var handler = new CapturingHandler(_ => throw new InvalidOperationException("No request expected."));
        var runner = AiTestWiring.Runner(handler, db, config);

        var briefing = await Assert.ThrowsAsync<AiSettingsException>(() => new AiBriefingWriter(runner, config, settings, NullLogger<AiBriefingWriter>.Instance).WriteAsync("prompt", [], [], CancellationToken.None));
        Assert.Contains("briefing stage", briefing.Message);

        var logger = new ListLogger<AiArticleGroupNameGenerator>();
        var now = DateTimeOffset.UtcNow.ToString("O");
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES('F','CVE-2026-33333 Acme Gateway update','https://example.org/a','Acme Gateway update.',?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}')", now, now);
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES('F','CVE-2026-33333 Acme Gateway mitigation','https://example.org/b','Install the Acme Gateway update.',?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}')", now, now);
        var grouping = new ArticleGroupingService(db);
        var candidates = grouping.Build(db.Query("SELECT id,title,url,summary,published_utc,first_seen_utc,is_read,feed_title,ai_status,analysis_json,evidence_verified FROM articles ORDER BY id"), "topics");
        var named = await new AiArticleGroupNameGenerator(runner, settings, grouping, logger).EnsureNamesAsync(candidates, CancellationToken.None);

        Assert.Null(Assert.Single(named).GeneratedLabel);
        Assert.Contains(logger.Messages, message => message.Contains("group naming stage", StringComparison.Ordinal));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Retry_keeps_the_snapshot_reanalysis_uses_current_settings_and_an_unconfigured_snapshot_provider_fails_first()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = Config();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("model-a", "high"));
        InsertArticle(db, "pending");
        var original = StageHandler(Research); // research succeeds, then the article stage gets no answer and fails
        Assert.False(await Service(db, config, original).AnalyzeOneAsync(1));
        Assert.Equal("failed", db.Query("SELECT ai_status FROM articles WHERE id=1")[0]["ai_status"]);

        // When a failed analysis is retried after the settings change, it keeps the snapshot
        settings.Save(new AiModelSettings("model-b", "low"));
        var service = Service(db, config, new CapturingHandler(_ => throw new InvalidOperationException("No request expected.")));
        service.QueueAnalysis(1);
        var retry = StageHandler(Article, NoDetections);
        Assert.True(await Service(db, config, retry).AnalyzeOneAsync(1), db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);
        Assert.Equal(2, retry.Requests.Count);
        Assert.All(retry.Requests, request => Assert.Equal("model-a", request.Body!["model"]!.GetValue<string>()));

        // When it is reanalysed, it runs on the current settings
        Assert.True(service.QueueReanalysis(1));
        var reanalysis = StageHandler(Research, Article, NoDetections);
        Assert.True(await Service(db, config, reanalysis).AnalyzeOneAsync(1));
        Assert.Equal(3, reanalysis.Requests.Count);
        Assert.All(reanalysis.Requests, request => Assert.Equal("model-b", request.Body!["model"]!.GetValue<string>()));

        // When the snapshot's provider is no longer configured, the article fails before any request, naming the provider
        Assert.True(service.QueueReanalysis(1));
        db.Execute("INSERT INTO article_ai_config(article_id,config_json) VALUES(1,?)", JsonSerializer.Serialize(new AiModelSettings("model-b", "low", DetectionProvider: "anthropic", DetectionModel: "claude-opus-5-5", Revision: 7)));
        db.Execute("INSERT INTO analysis_responses(article_id,stage_key,status,result_text,updated_utc) VALUES(1,'research','completed',?,?)", Research, DateTimeOffset.UtcNow.ToString("O"));
        var blocked = StageHandler();
        Assert.False(await Service(db, config, blocked).AnalyzeOneAsync(1));
        Assert.Empty(blocked.Requests);
        var failed = db.Query("SELECT ai_status,ai_error FROM articles WHERE id=1")[0];
        Assert.Equal("failed", failed["ai_status"]);
        Assert.Contains("'anthropic'", failed["ai_error"]);
        Assert.Equal(0, db.ScalarInt("SELECT COUNT(*) FROM article_ai_config WHERE article_id=1"));
        Assert.Equal(0, db.ScalarInt("SELECT COUNT(*) FROM analysis_responses WHERE article_id=1"));

        // and the next retry uses the current settings
        service.QueueAnalysis(1);
        var next = StageHandler(Research, Article, NoDetections);
        Assert.True(await Service(db, config, next).AnalyzeOneAsync(1));
        Assert.All(next.Requests, request => Assert.Equal("model-b", request.Body!["model"]!.GetValue<string>()));
    }

    [Fact]
    public async Task A_disabled_kql_validator_receives_nothing_and_reports_unavailable()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "fixture", ["KqlValidator:Enabled"] = "false" }).Build();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("fixture-model", "high"));
        InsertArticle(db, "pending");
        var detections = JsonSerializer.Serialize(new
        {
            schema_version = "1.1", outcome = "drafts_generated", reason = "r", coverage = Array.Empty<string>(),
            detections = new[] { new { local_key = "d1", alert_title = "Generated", description = "d", severity = "medium", rationale = "r", kql = "DeviceEvents | take 1", tactic = "", techniques = Array.Empty<string>(), behaviors = new[] { new { description = "b", basis = "source_reported", confidence = "high", evidence = new[] { new { source_id = "src_article", locator = "p1", excerpt = "Fixture article" } } } }, source_ids = new[] { "src_article" }, playbook = new { title = "t", triage_steps = Array.Empty<string>(), investigation_steps = Array.Empty<string>(), response_options = Array.Empty<string>() }, mitre_mappings = Array.Empty<object>(), telemetry = new { tables = Array.Empty<string>(), required_columns = Array.Empty<string>(), assumptions = Array.Empty<string>(), known_gaps = Array.Empty<string>() } } }
        });
        var validator = new CapturingHandler(_ => throw new InvalidOperationException("The KQL validator must not be called."));
        var service = new AnalysisService(new HttpClient(validator), new SafePublicFetcher(new CapturingHandler(_ => throw new InvalidOperationException())), db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), AiTestWiring.Runner(StageHandler(Research, Article, detections), db, config));

        Assert.True(await service.AnalyzeOneAsync(1), db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);

        Assert.Empty(validator.Requests);
        var detection = db.Query("SELECT validation_state,validation_json FROM detections WHERE article_id=1").Single();
        Assert.Equal("unavailable", detection["validation_state"]);
        Assert.Contains("KQL validation is disabled by configuration", detection["validation_json"]);
        Assert.Equal(0, db.ScalarInt("SELECT COUNT(*) FROM analysis_responses WHERE stage_key LIKE 'kql-repair-%'"));
    }

    [Fact]
    public async Task The_kql_validator_probe_sends_nothing_when_validation_is_disabled()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "fixture", ["KqlValidator:Enabled"] = "false" }).Build();
        var probe = new CapturingHandler(_ => throw new InvalidOperationException("The KQL validator must not be called."));
        var page = new SettingsModel(db, new AiModelSettingsService(db, config), AiTestWiring.Registry(probe, config), new BriefingService(db, new NoopWriter()),
            httpClients: AiTestWiring.ClientFactory(probe), configuration: config) { PageContext = new() };

        Assert.False(page.KqlValidatorEnabled);
        Assert.IsType<Microsoft.AspNetCore.Mvc.RedirectToPageResult>(await page.OnPostTestKqlValidatorAsync(CancellationToken.None));

        Assert.Empty(probe.Requests);
        Assert.Contains("KQL validation is turned off", page.Notice);
    }

    [Theory]
    [InlineData("article-analysis")]
    [InlineData("detection-generation")]
    public async Task A_reply_that_is_not_json_goes_to_validation_repair(string stage)
    {
        // Given a provider whose first reply for the stage is not JSON, and whose repair reply is valid
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = Config();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("fixture-model", "high"));
        InsertArticle(db, "pending");
        var handler = stage == "article-analysis"
            ? StageHandler(Research, "{not json", Article, NoDetections)
            : StageHandler(Research, Article, "{not json", NoDetections);

        // When the article is analysed, then the repair reply is used and the analysis completes
        Assert.True(await Service(db, config, handler).AnalyzeOneAsync(1), db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);
        Assert.Equal(4, handler.Requests.Count);
        Assert.Equal("completed", db.Query("SELECT status FROM analysis_responses WHERE article_id=1 AND stage_key=?", $"{stage}-validation-repair").Single()["status"]);
    }

    [Fact]
    public async Task A_detection_repair_reply_that_does_not_validate_is_asked_again_on_retry()
    {
        // Given a detection reply outside the contract whose repair is outside it too
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = Config();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("fixture-model", "high"));
        InsertArticle(db, "pending");
        const string outsideContract = """{"schema_version":"1.1","outcome":"undecided","reason":"r","detections":[],"coverage":[]}""";
        Assert.False(await Service(db, config, StageHandler(Research, Article, outsideContract, outsideContract)).AnalyzeOneAsync(1));
        Assert.Equal("failed", db.Query("SELECT status FROM analysis_responses WHERE article_id=1 AND stage_key='detection-generation-validation-repair'").Single()["status"]);

        // When the article is retried, then the detection stage and its repair are asked again, not replayed
        db.Execute("UPDATE articles SET ai_status='pending' WHERE id=1");
        var retry = StageHandler(outsideContract, NoDetections);
        Assert.True(await Service(db, config, retry).AnalyzeOneAsync(1), db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);
        Assert.Equal(2, retry.Requests.Count);
    }

    [Fact]
    public async Task An_unreadable_research_reply_is_discarded_so_a_retry_asks_again()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = Config();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("fixture-model", "high"));
        InsertArticle(db, "pending");

        // When the research reply is not JSON, the analysis fails and the reply is not kept
        Assert.False(await Service(db, config, StageHandler("{not json")).AnalyzeOneAsync(1));
        Assert.Contains("research reply could not be read", db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);
        var row = db.Query("SELECT status,result_text FROM analysis_responses WHERE article_id=1 AND stage_key='research'").Single();
        Assert.Equal("failed", row["status"]);
        Assert.Null(row["result_text"]);

        // Then a retry asks for research again and completes
        var service = Service(db, config, new CapturingHandler(_ => throw new InvalidOperationException("No request expected.")));
        service.QueueAnalysis(1);
        var retry = StageHandler(Research, Article, NoDetections);
        Assert.True(await Service(db, config, retry).AnalyzeOneAsync(1), db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);
        Assert.Equal(3, retry.Requests.Count);
    }

    private static void InsertArticle(AppDatabase db, string status) =>
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,content_text,ai_status) VALUES('Fixture','Fixture','https://example.org/','',?,'Fixture article',?)", DateTimeOffset.UtcNow.ToString("O"), status);

    private static IConfiguration Config() => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "fixture" }).Build();

    private static AnalysisService Service(AppDatabase db, IConfiguration config, CapturingHandler handler) =>
        new(new HttpClient(new CapturingHandler(_ => Json("""{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"valid":true}}}"""))),
            new SafePublicFetcher(new CapturingHandler(_ => throw new InvalidOperationException("No fetch expected."))),
            db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), AiTestWiring.Runner(handler, db, config));

    /// <summary>Answers each OpenAI request with the next stage output; with none left, returns HTTP 500.</summary>
    private static CapturingHandler StageHandler(params string[] outputs)
    {
        var queue = new Queue<string>(outputs);
        return new CapturingHandler(_ => queue.Count == 0
            ? new HttpResponseMessage(System.Net.HttpStatusCode.InternalServerError) { Content = new StringContent("""{"error":{"message":"no fixture"}}""") }
            : Json(JsonSerializer.Serialize(new { id = "resp_fixture", status = "completed", model = "fixture", output = new[] { new { type = "message", role = "assistant", content = new[] { new { type = "output_text", text = queue.Dequeue() } } } } })));
    }

    private static HttpResponseMessage Json(string body) => new(System.Net.HttpStatusCode.OK) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };

    private static string Errors(SettingsModel page) => string.Join(" ", page.ModelState.Values.SelectMany(x => x.Errors).Select(x => x.ErrorMessage));

    private sealed class NoopWriter : IBriefingWriter
    {
        public Task<BriefingDraft> WriteAsync(string prompt, IReadOnlyList<BriefingArticle> articles, IReadOnlyList<Dictionary<string, string?>> detections, CancellationToken ct) => throw new NotSupportedException();
    }

    private sealed class ListLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => Messages.Add(formatter(state, exception));
    }

    /// <summary>Records every configuration key the app asks for.</summary>
    private sealed class RecordingConfigurationSource : IConfigurationSource
    {
        public List<string> Keys { get; } = [];
        public IConfigurationProvider Build(IConfigurationBuilder builder) => new Provider(Keys);
        private sealed class Provider(List<string> keys) : ConfigurationProvider
        {
            public override bool TryGet(string key, out string? value) { lock (keys) keys.Add(key); value = null; return false; }
        }
    }
}
