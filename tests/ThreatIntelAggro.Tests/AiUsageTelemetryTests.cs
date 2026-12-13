using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

[Collection("Database checks")]
public sealed class AiUsageTelemetryTests
{
    private const string ResearchJson = """{"related_sources":[],"search_excerpts":[]}""";
    private const string ArticleJson = """
        {
          "schema_version":"1.2","language":"en","category":"Novel Research","category_rationale":"Fixture rationale.",
          "summary":{"headline":"Fixture headline","overview":"Observed threat activity.","key_findings":[],"evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture article body"}]},
          "iocs":[{"type":"domain","value":"evil-c2.example","normalized_value":"evil-c2.example","role":"malicious","context":"C2 domain","confidence":"high","basis":"source_reported","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"evil-c2.example"}]}],
          "references":[{"source_id":"src_article","url":"https://example.org/report","title":"Fixture report","kind":"original","inspection_status":"fetched","relevance":"original"}],
          "mitre_mappings":[],"industries":[{"name":"Technology","sector_id":"technology","confidence":"high","basis":"source_reported","rationale":"Targeted","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture article body"}]}],
          "threat_actors":[],"vendors":[{"name":"Acme","confidence":"high","basis":"source_reported","rationale":"Affected","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture article body"}]}],
          "products":[],"malware":[],"campaigns":[],"vulnerabilities":[],"targeted_countries":[],
          "detection_assessment":{"potential":"sufficient","reason":"Observable behavior","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture article body"}]},
          "coverage":{"limitations":[],"uninspected_source_ids":[],"conflicting_claims":[]}
        }
        """;
    private const string DetectionJson = """
        {
          "schema_version":"1.1","outcome":"drafts_generated","reason":"Supported",
          "detections":[
            {
              "local_key":"d1","alert_title":"Fixture detection","description":"Detects activity","severity":"high","rationale":"Grounded",
              "kql":"DeviceNetworkEvents | where RemoteUrl has 'evil-c2.example'",
              "tactic":"CommandAndControl","techniques":["T1071"],
              "behaviors":[{"description":"C2 traffic","basis":"source_reported","confidence":"high","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"evil-c2.example"}]}],
              "source_ids":["src_article"],
              "playbook":{"title":"Triage","triage_steps":["Check host"],"investigation_steps":["Inspect DNS"],"response_options":["Isolate"]},
              "mitre_mappings":[],"telemetry":{"tables":["DeviceNetworkEvents"],"required_columns":["RemoteUrl"],"assumptions":[],"known_gaps":[]}
            }
          ],
          "coverage":[]
        }
        """;

    [Fact]
    public async Task Persists_and_aggregates_tokens_across_all_pipeline_stages_models_and_feeds()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;
        var config = OpenAiConfig();
        new AiModelSettingsService(db, config).Save(new AiModelSettings(
            Model: "gpt-4.1",
            Effort: "medium",
            GroupingProvider: AiProviderIds.OpenAI,
            GroupingModel: "gpt-4.1-mini",
            GroupingEffort: "low"));

        db.Execute("INSERT INTO feeds(id,title,url,interval_hours,enabled,created_utc) VALUES(1,'Unit 42','https://unit42.example/feed',6,1,?)",
            DateTimeOffset.UtcNow.ToString("O"));
        db.Execute("INSERT INTO articles(id,feed_id,feed_title,title,url,summary,first_seen_utc,content_text,ai_status) VALUES(1,1,'Unit 42','Threat report 1','https://example.org/report','Summary',?,?, 'pending')",
            DateTimeOffset.UtcNow.ToString("O"), "Fixture article body with evil-c2.example indicator.");
        db.Execute("INSERT INTO articles(id,feed_id,feed_title,title,url,summary,first_seen_utc,content_text,ai_status,analysis_json,evidence_verified) VALUES(2,1,'Unit 42','Threat report 2','https://example.org/report-2','Summary 2',?,?, 'analyzed', ?, 1)",
            DateTimeOffset.UtcNow.ToString("O"), "Fixture article body 2", ArticleJson);
        db.Execute("INSERT INTO briefing_follows(kind,name,is_enabled,is_custom) VALUES('vendor','Acme',1,0)");

        var kqlRepairAttempt = 0;
        var handler = new StubHandler(request =>
        {
            var body = request.Content is null ? "" : request.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            if (request.RequestUri!.AbsoluteUri.Contains("mcp.xdrinternals.com", StringComparison.OrdinalIgnoreCase))
            {
                kqlRepairAttempt++;
                return JsonResponse(kqlRepairAttempt == 1
                    ? """{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"valid\":false,\"diagnostics\":[{\"message\":\"Syntax error\"}]}"}]}}"""
                    : """{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"valid\":true,\"diagnostics\":[]}"}]}}""");
            }
            if (body.Contains("related_sources", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1-2025-04-14", ResearchJson, inputTokens: 1000, outputTokens: 200));
            if (body.Contains("article_group_names", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1-mini-2025-04-14", """{"groups":[{"key":"dup:1","label":"Fixture cluster"}]}""", inputTokens: 400, outputTokens: 100));
            if (body.Contains("article_group_membership_review", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1-mini", """{"relationship":"same_campaign","anchor_label":"Shared campaign","reason":"Same report","citations":[]}""", inputTokens: 300, outputTokens: 80));
            if (body.Contains("daily_threat_briefing", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1", """{"title":"Daily briefing","executive_summary":"Summary","detection_summary":"Detections","ioc_summary":"IOCs"}""", inputTokens: 2000, outputTokens: 500));
            if (body.Contains("Repair this Microsoft Defender XDR", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1", """{"kql":"DeviceNetworkEvents | where RemoteUrl has 'evil-c2.example'"}""", inputTokens: 600, outputTokens: 150));
            if (body.Contains("drafts_generated", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1", DetectionJson, inputTokens: 1500, outputTokens: 400));
            return JsonResponse(OpenAiCompleted("gpt-4.1", ArticleJson, inputTokens: 3000, outputTokens: 800));
        });

        var usageService = new AiUsageService(db, config);
        var runner = new AiStageRunner(AiTestWiring.Registry(handler, config), db, NullLogger<AiStageRunner>.Instance, usageService: usageService);
        var analysis = new AnalysisService(new HttpClient(handler), new SafePublicFetcher(handler), db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), runner, usageService: usageService);

        Assert.True(await analysis.AnalyzeOneAsync(1));

        // Briefing stage
        var writer = new AiBriefingWriter(runner, config, new AiModelSettingsService(db, config), NullLogger<AiBriefingWriter>.Instance);
        var briefingService = new BriefingService(db, writer);
        Assert.True(await briefingService.GenerateAsync(DateTimeOffset.UtcNow.AddMinutes(5)) > 0);

        // Group naming stage
        var grouping = new ArticleGroupingService(db);
        var nameGen = new AiArticleGroupNameGenerator(runner, new AiModelSettingsService(db, config), grouping, NullLogger<AiArticleGroupNameGenerator>.Instance);
        var groupMember1 = db.Query($"SELECT {ArticleGroupingService.ArticleColumns} FROM articles WHERE id=1").Single();
        var groupMember2 = db.Query($"SELECT {ArticleGroupingService.ArticleColumns} FROM articles WHERE id=2").Single();
        var candidateGroup = new ArticleGroup("dup:1", "duplicate", "Fallback", "Shared URL", "sig1", [new ArticleGroupMember(groupMember1), new ArticleGroupMember(groupMember2)]);
        await nameGen.EnsureNamesAsync([candidateGroup], CancellationToken.None);

        // Group membership review stage
        await runner.RunAsync(new AiStageRequest(AiModelSettings.GroupMembershipReviewStage, AiProviderIds.OpenAI, "gpt-4.1-mini", "low", "Review", "article_group_membership_review"), CancellationToken.None);

        var telemetry = usageService.GetTelemetry("month");

        // Total:
        // research (1000+200) + article_analysis (3000+800) + detections (1500+400) + kql_repair (600+150) + briefings (2000+500) + group_naming (400+100) + group_review (300+80)
        Assert.Equal(7, telemetry.Month.CallCount);
        Assert.Equal(8800, telemetry.Month.InputTokens);
        Assert.Equal(2230, telemetry.Month.OutputTokens);
        Assert.Equal(11030, telemetry.Month.TotalTokens);
        Assert.Equal(0, telemetry.Month.UnpricedCallCount);
        Assert.True(telemetry.Month.EstimatedCostUsd > 0m);

        // Every stage bucket is populated
        Assert.Contains(telemetry.ByStage, r => r.Key == AiUsageStages.Research && r.TotalTokens == 1200);
        Assert.Contains(telemetry.ByStage, r => r.Key == AiUsageStages.ArticleAnalysis && r.TotalTokens == 3800);
        Assert.Contains(telemetry.ByStage, r => r.Key == AiUsageStages.Detections && r.TotalTokens == 1900);
        Assert.Contains(telemetry.ByStage, r => r.Key == AiUsageStages.KqlRepair && r.TotalTokens == 750);
        Assert.Contains(telemetry.ByStage, r => r.Key == AiUsageStages.Briefings && r.TotalTokens == 2500);
        Assert.Contains(telemetry.ByStage, r => r.Key == AiUsageStages.GroupNaming && r.TotalTokens == 500);
        Assert.Contains(telemetry.ByStage, r => r.Key == AiUsageStages.GroupReview && r.TotalTokens == 380);

        // Breakdown by model and feed sum to identical total
        Assert.Equal(telemetry.Month.TotalTokens, telemetry.ByModel.Sum(m => m.TotalTokens));
        Assert.Equal(telemetry.Month.TotalTokens, telemetry.ByFeed.Sum(f => f.TotalTokens));
        Assert.Contains(telemetry.ByFeed, f => f.Label == "Unit 42" && f.TotalTokens == 7650);
        Assert.Contains(telemetry.ByFeed, f => f.Label == "System · Briefings" && f.TotalTokens == 2500);
        Assert.Contains(telemetry.ByFeed, f => f.Label == "System · Grouping" && f.TotalTokens == 880);
    }

    [Fact]
    public void Pricing_table_handles_local_zero_cost_custom_overrides_and_unpriced_models()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;
        var usage = new AiUsageService(db);

        // Local model defaults to $0
        usage.RecordEvent("article-analysis", AiProviderIds.Local, "qwen2.5:14b", "qwen2.5:14b", 10_000, 5_000);
        // Unpriced custom cloud model
        usage.RecordEvent("research", AiProviderIds.OpenAI, "gpt-6-luna", "gpt-6-luna", 1_000_000, 500_000);

        var telemetry = usage.GetTelemetry("month");
        Assert.Equal(2, telemetry.Month.CallCount);
        Assert.Equal(0m, telemetry.Month.EstimatedCostUsd);
        Assert.Equal(1, telemetry.Month.ZeroRatedCallCount);
        Assert.Equal(1, telemetry.Month.UnpricedCallCount);

        // Adding custom price rate updates estimated cost dynamically
        usage.SaveCustomPrice(AiProviderIds.OpenAI, "gpt-6-luna", 1.50m, 6.00m);
        var updated = usage.GetTelemetry("month");
        Assert.Equal(0, updated.Month.UnpricedCallCount);
        // 1M * $1.50 + 0.5M * $6.00 = $4.50
        Assert.Equal(4.50m, updated.Month.EstimatedCostUsd);

        // Removing custom override reverts to unpriced
        usage.RemoveCustomPrice(AiProviderIds.OpenAI, "gpt-6-luna");
        Assert.Equal(1, usage.GetTelemetry("month").Month.UnpricedCallCount);
    }

    [Fact]
    public void Backfills_legacy_completed_analysis_responses_once_on_initialization()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;
        db.Execute("DELETE FROM app_settings WHERE key='ai_usage_backfill_v1'");
        db.Execute("INSERT INTO feeds(id,title,url,interval_hours,enabled,created_utc) VALUES(10,'CISA Alerts','https://cisa.example/feed',6,1,?)", DateTimeOffset.UtcNow.ToString("O"));
        db.Execute("INSERT INTO articles(id,feed_id,feed_title,title,url,first_seen_utc,ai_status) VALUES(10,10,'CISA Alerts','Advisory','https://cisa.example/1',?,'analyzed')", DateTimeOffset.UtcNow.ToString("O"));
        db.Execute("""
            INSERT INTO analysis_responses(article_id,stage_key,status,result_text,updated_utc,requested_model,actual_model,input_tokens,output_tokens,provider)
            VALUES(10,'article-analysis','completed','{}',?,'gpt-4.1','gpt-4.1',4000,1000,'openai')
            """, DateTimeOffset.UtcNow.ToString("O"));

        db.Initialize();
        db.Initialize(); // Idempotent on second call

        var usage = new AiUsageService(db);
        var telemetry = usage.GetTelemetry("month");
        Assert.Equal(1, telemetry.Month.CallCount);
        Assert.Equal(5000, telemetry.Month.TotalTokens);
        Assert.Contains(telemetry.ByFeed, f => f.Label == "CISA Alerts" && f.TotalTokens == 5000);
    }

    [Fact]
    public async Task Budget_caps_pause_background_ai_cleanly_while_allowing_manual_overrides_browsing_and_exports()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;
        var config = OpenAiConfig();
        new AiModelSettingsService(db, config).Save(new AiModelSettings(Model: "gpt-4.1", Effort: "low"));

        var usageService = new AiUsageService(db, config);
        usageService.SaveBudgetSettings(new AiBudgetSettings(DailyTokenCap: 1000));
        // Already at daily token cap
        usageService.RecordEvent("research", AiProviderIds.OpenAI, "gpt-4.1", "gpt-4.1", 800, 200);

        Assert.True(usageService.GetBudgetStatus().IsPaused);

        // Two pending articles: #1 queued in background, #2 has manual override via InboxModel
        db.Execute("INSERT INTO articles(id,feed_title,title,url,first_seen_utc,content_text,ai_status) VALUES(1,'Unit 42','Background pending','https://example.org/bg',?,'Body text', 'pending')", DateTimeOffset.UtcNow.AddMinutes(-5).ToString("O"));
        db.Execute("INSERT INTO articles(id,feed_title,title,url,first_seen_utc,content_text,ai_status) VALUES(2,'Unit 42','Manual override article','https://example.org/manual',?,'Fixture article body with evil-c2.example', 'pending')", DateTimeOffset.UtcNow.ToString("O"));
        // Analyzed article #3 for browsing & export check
        db.Execute("INSERT INTO articles(id,feed_title,title,url,first_seen_utc,ai_status,analysis_json,evidence_verified) VALUES(3,'Unit 42','Analyzed report','https://example.org/analyzed',?,'analyzed', ?, 1)", DateTimeOffset.UtcNow.ToString("O"), ArticleJson);
        IocIndex.ApproveArticle(db, 3, ArticleJson);

        var aiCalls = 0;
        var handler = new StubHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri.Contains("mcp.xdrinternals.com", StringComparison.OrdinalIgnoreCase))
                return JsonResponse("""{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"valid\":true,\"diagnostics\":[]}"}]}}""");
            aiCalls++;
            var body = request.Content is null ? "" : request.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            if (body.Contains("related_sources", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1", ResearchJson, 100, 50));
            if (body.Contains("drafts_generated", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1", """{"schema_version":"1.1","outcome":"no_supported_detection","reason":"None","detections":[],"coverage":[]}""", 100, 50));
            if (body.Contains("daily_threat_briefing", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1", """{"title":"Manual briefing","executive_summary":"Summary","detection_summary":"None","ioc_summary":"None"}""", 100, 50));
            return JsonResponse(OpenAiCompleted("gpt-4.1", ArticleJson, 100, 50));
        });

        var runner = new AiStageRunner(AiTestWiring.Registry(handler, config), db, NullLogger<AiStageRunner>.Instance, usageService: usageService);
        var analysis = new AnalysisService(new HttpClient(handler), new SafePublicFetcher(handler), db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), runner, usageService: usageService);

        // 1. Background analysis pauses cleanly without touching pending article or recording failure diagnostics
        Assert.False(await analysis.AnalyzeOneAsync());
        Assert.Equal(0, aiCalls);
        Assert.Equal("pending", db.Query("SELECT ai_status FROM articles WHERE id=1").Single()["ai_status"]);
        Assert.Equal(0, db.ScalarInt("SELECT COUNT(*) FROM analysis_diagnostics"));

        // 2. Background scheduled briefing pauses cleanly when calling AiBriefingWriter directly
        db.Execute("INSERT INTO briefing_follows(kind,name,is_enabled,is_custom) VALUES('vendor','Acme',1,0)");
        var writer = new AiBriefingWriter(runner, config, new AiModelSettingsService(db, config), NullLogger<AiBriefingWriter>.Instance);
        var briefingService = new BriefingService(db, writer);
        await Assert.ThrowsAsync<AiBudgetPausedException>(() => briefingService.GenerateAsync(DateTimeOffset.UtcNow.AddMinutes(5)));
        Assert.Equal(0, db.ScalarInt("SELECT COUNT(*) FROM analysis_diagnostics"));

        // 3. Manual briefing override succeeds even while budget cap is active
        using (AiBudgetOverrideScope.Enter())
        {
            Assert.True(await briefingService.GenerateAsync(DateTimeOffset.UtcNow.AddMinutes(5)) > 0);
        }

        // 4. Manual article override via InboxModel succeeds while background article #1 remains pending
        var inbox = new InboxModel(db, analysis) { PageContext = new() };
        inbox.OnPostAnalyze(2, null, null, null, null, null, null, false, null, "recent");
        Assert.True(await analysis.AnalyzeOneAsync());
        Assert.Equal("analyzed", db.Query("SELECT ai_status FROM articles WHERE id=2").Single()["ai_status"]);
        Assert.Equal("pending", db.Query("SELECT ai_status FROM articles WHERE id=1").Single()["ai_status"]);

        // 5. Browsing, manual read state, and IOC exports remain completely unblocked
        await inbox.OnGetAsync();
        Assert.True(inbox.TotalCount >= 3);
        inbox.OnPostRead(1, null, null, null, null, null, null, false, null, "recent");
        Assert.Equal("1", db.Query("SELECT is_read FROM articles WHERE id=1").Single()["is_read"]);
        var exportedIocs = IocIndex.Read(db, days: 30);
        Assert.Contains(exportedIocs, ioc => ioc.Value == "evil-c2.example");
    }

    [Fact]
    public async Task Monthly_cost_cap_from_configuration_enforces_pause_and_settings_and_insights_reflect_state()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["OpenAI:ApiKey"] = "sk-test",
                ["AI:Budget:MonthlyCostCapUsd"] = "1.00"
            })
            .Build();

        var usage = new AiUsageService(db, config);
        // gpt-4.1 is $2.00 / 1M input, $8.00 / 1M output -> 500k input = $1.00
        usage.RecordEvent("article-analysis", AiProviderIds.OpenAI, "gpt-4.1", "gpt-4.1", 500_000, 0);

        var status = usage.GetBudgetStatus();
        Assert.True(status.IsPaused);
        Assert.Equal(1.00m, status.MonthlyCostCapUsd);
        Assert.Contains(status.TriggeredCaps, c => c.Contains("Monthly estimated spend cap", StringComparison.Ordinal));

        // Insights displays telemetry
        var insights = new InsightsModel(db, usage, config);
        insights.OnGet(30, aiPeriod: "today");
        Assert.Equal("today", insights.AiPeriod);
        Assert.Equal(500_000, insights.AiTelemetry.Today.TotalTokens);
        Assert.True(insights.AiTelemetry.Budget.IsPaused);

        // Settings saves budget caps and custom pricing
        var settings = new SettingsModel(
            db,
            new AiModelSettingsService(db, config),
            AiTestWiring.Registry(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)), config),
            new BriefingService(db, new NoopWriter()),
            configuration: config,
            aiUsage: usage)
        {
            PageContext = new()
        };
        settings.DailyTokenCapInput = "600000";
        settings.MonthlyTokenCapInput = "0";
        settings.DailyCostCapInput = "2.50";
        settings.MonthlyCostCapInput = "50.00";
        Assert.IsType<RedirectToPageResult>(settings.OnPostSaveAiBudget());

        settings.PriceProviderInput = AiProviderIds.Local;
        settings.PriceModelInput = "llama3.1:8b";
        settings.PriceInputPerMillionInput = "0";
        settings.PriceOutputPerMillionInput = "0";
        Assert.IsType<RedirectToPageResult>(settings.OnPostSaveModelPrice());

        settings.OnGet();
        Assert.False(settings.CurrentBudgetStatus.IsPaused);
        Assert.Equal(600_000, settings.CurrentBudgetSettings.DailyTokenCap);
        Assert.Null(settings.CurrentBudgetSettings.MonthlyTokenCap);
        Assert.Equal(2.50m, settings.CurrentBudgetSettings.DailyCostCapUsd);
        Assert.Equal(50.00m, settings.CurrentBudgetSettings.MonthlyCostCapUsd);
        Assert.Contains(settings.CustomModelPrices, p => p.ModelPattern == "llama3.1:8b" && p.InputPerMillionUsd == 0m);
    }

    [Fact]
    public async Task Group_naming_pauses_cleanly_under_budget_cap_without_blocking_deterministic_grouping()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;
        var config = OpenAiConfig();
        new AiModelSettingsService(db, config).Save(new AiModelSettings(Model: "gpt-4.1", Effort: "low"));

        var usage = new AiUsageService(db, config);
        usage.SaveBudgetSettings(new AiBudgetSettings(DailyTokenCap: 100));
        usage.RecordEvent("research", AiProviderIds.OpenAI, "gpt-4.1", "gpt-4.1", 100, 0);

        db.Execute("INSERT INTO articles(id,feed_title,title,url,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified) VALUES(1,'Feed A','Shared CVE-2026-1234 report','https://a.example/1',?,?, 'analyzed', ?, 1)",
            DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"),
            """{"vendors":[{"name":"Acme"}],"industries":[],"threat_actors":[],"vulnerabilities":[{"name":"CVE-2026-1234"}],"campaigns":[],"summary":{"overview":"CVE-2026-1234 details"},"iocs":[],"references":[]}""");
        db.Execute("INSERT INTO articles(id,feed_title,title,url,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified) VALUES(2,'Feed B','Another CVE-2026-1234 analysis','https://b.example/2',?,?, 'analyzed', ?, 1)",
            DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"),
            """{"vendors":[{"name":"Acme"}],"industries":[],"threat_actors":[],"vulnerabilities":[{"name":"CVE-2026-1234"}],"campaigns":[],"summary":{"overview":"More CVE-2026-1234 details"},"iocs":[],"references":[]}""");

        var grouping = new ArticleGroupingService(db);
        var reconciled = grouping.Reconcile();
        Assert.NotEmpty(reconciled);

        var aiCalls = 0;
        var handler = new StubHandler(_ =>
        {
            aiCalls++;
            return JsonResponse(OpenAiCompleted("gpt-4.1", """{"groups":[]}""", 10, 10));
        });
        var runner = new AiStageRunner(AiTestWiring.Registry(handler, config), db, NullLogger<AiStageRunner>.Instance, usageService: usage);
        var nameGen = new AiArticleGroupNameGenerator(runner, new AiModelSettingsService(db, config), grouping, NullLogger<AiArticleGroupNameGenerator>.Instance);

        var result = await nameGen.EnsureNamesAsync(reconciled, CancellationToken.None);
        Assert.Equal(0, aiCalls);
        Assert.All(result, g => Assert.Null(g.GeneratedLabel));
    }

    [Fact]
    public void Subcent_spend_cap_rounding_any_provider_override_and_comma_decimal_validation_behave_safely()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;

        // Config value below $0.0001 rounds to 0 and becomes null (no cap), never a permanent $0.00 pause
        var subcentConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["OpenAI:ApiKey"] = "sk-test",
                ["AI:Budget:DailyCostCapUsd"] = "0.00001"
            })
            .Build();
        var usage = new AiUsageService(db, subcentConfig);
        Assert.Null(usage.ReadBudgetSettings().DailyCostCapUsd);
        Assert.False(usage.GetBudgetStatus().IsPaused);

        // SaveBudgetSettings rejects positive caps below $0.0001
        Assert.Throws<ArgumentException>(() => usage.SaveBudgetSettings(new AiBudgetSettings(DailyCostCapUsd: 0.00001m)));
        Assert.Throws<ArgumentException>(() => usage.SaveBudgetSettings(new AiBudgetSettings(DailyTokenCap: -1)));

        // Custom "Any provider" override takes precedence over built-in OpenAI defaults
        usage.SaveCustomPrice("", "gpt-4.1", 10.00m, 20.00m);
        var quote = usage.Quote(AiProviderIds.OpenAI, "gpt-4.1", 1_000_000, 0);
        Assert.Equal(10.00m, quote.EstimatedCostUsd);

        // Configured AI:Pricing without Provider also overrides built-in OpenAI defaults
        var configuredPricing = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AI:Pricing:gpt-4.1:InputPerMillionUsd"] = "5.00",
                ["AI:Pricing:gpt-4.1:OutputPerMillionUsd"] = "15.00"
            })
            .Build();
        var configuredUsage = new AiUsageService(db, configuredPricing);
        Assert.Equal(10.00m, configuredUsage.Quote(AiProviderIds.OpenAI, "gpt-4.1", 1_000_000, 0).EstimatedCostUsd);
        usage.RemoveCustomPrice("", "gpt-4.1");
        Assert.Equal(5.00m, configuredUsage.Quote(AiProviderIds.OpenAI, "gpt-4.1", 1_000_000, 0).EstimatedCostUsd);

        // Settings rejects comma decimals cleanly instead of parsing "1,50" as 150
        var settings = new SettingsModel(
            db,
            new AiModelSettingsService(db, subcentConfig),
            AiTestWiring.Registry(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)), subcentConfig),
            new BriefingService(db, new NoopWriter()),
            configuration: subcentConfig,
            aiUsage: usage)
        {
            PageContext = new()
        };
        settings.DailyCostCapInput = "1,50";
        Assert.IsType<PageResult>(settings.OnPostSaveAiBudget());
        Assert.Contains("valid non-negative USD", settings.Notice);
        Assert.Null(usage.ReadBudgetSettings().DailyCostCapUsd);

        settings.PriceProviderInput = "";
        settings.PriceModelInput = "custom-model";
        settings.PriceInputPerMillionInput = "1,50";
        settings.PriceOutputPerMillionInput = "2.00";
        Assert.IsType<PageResult>(settings.OnPostSaveModelPrice());
        Assert.Contains("valid numeric USD rates", settings.Notice);
    }

    [Fact]
    public async Task Mid_article_budget_pause_preserves_cached_stages_and_resumes_when_cap_lifts()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;
        var config = OpenAiConfig();
        new AiModelSettingsService(db, config).Save(new AiModelSettings(Model: "gpt-4.1", Effort: "low"));

        var usage = new AiUsageService(db, config);
        usage.SaveBudgetSettings(new AiBudgetSettings(DailyTokenCap: 500));

        db.Execute("INSERT INTO articles(id,feed_title,title,url,first_seen_utc,content_text,ai_status) VALUES(1,'Unit 42','Mid-pause report','https://example.org/mid',?,'Fixture article body with evil-c2.example', 'pending')",
            DateTimeOffset.UtcNow.ToString("O"));

        var researchCalls = 0;
        var articleCalls = 0;
        var handler = new StubHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri.Contains("mcp.xdrinternals.com", StringComparison.OrdinalIgnoreCase))
                return JsonResponse("""{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"valid\":true,\"diagnostics\":[]}"}]}}""");
            var body = request.Content is null ? "" : request.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            if (body.Contains("related_sources", StringComparison.Ordinal))
            {
                researchCalls++;
                // Pushes daily tokens to 600 >= 500 cap before article-analysis runs
                return JsonResponse(OpenAiCompleted("gpt-4.1", ResearchJson, 500, 100));
            }
            if (body.Contains("drafts_generated", StringComparison.Ordinal))
                return JsonResponse(OpenAiCompleted("gpt-4.1", """{"schema_version":"1.1","outcome":"no_supported_detection","reason":"None","detections":[],"coverage":[]}""", 50, 50));
            articleCalls++;
            return JsonResponse(OpenAiCompleted("gpt-4.1", ArticleJson, 100, 50));
        });

        var runner = new AiStageRunner(AiTestWiring.Registry(handler, config), db, NullLogger<AiStageRunner>.Instance, usageService: usage);
        var analysis = new AnalysisService(new HttpClient(handler), new SafePublicFetcher(handler), db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), runner, usageService: usage);

        // First run completes research, hits cap at article-analysis, resets cleanly to pending
        Assert.False(await analysis.AnalyzeOneAsync());
        Assert.Equal(1, researchCalls);
        Assert.Equal(0, articleCalls);
        Assert.Equal("pending", db.Query("SELECT ai_status FROM articles WHERE id=1").Single()["ai_status"]);
        Assert.Equal(0, db.ScalarInt("SELECT COUNT(*) FROM analysis_diagnostics"));

        // Lifting the cap resumes from cached research without calling research again
        usage.SaveBudgetSettings(new AiBudgetSettings(DailyTokenCap: 5000));
        Assert.True(await analysis.AnalyzeOneAsync());
        Assert.Equal(1, researchCalls);
        Assert.Equal(1, articleCalls);
        Assert.Equal("analyzed", db.Query("SELECT ai_status FROM articles WHERE id=1").Single()["ai_status"]);
    }

    [Fact]
    public async Task Grouping_ai_reviewer_pauses_cleanly_under_budget_cap_and_telemetry_respects_utc_windows()
    {
        using var fixture = TelemetryFixture.Create();
        var db = fixture.Database;
        var config = OpenAiConfig();
        new AiModelSettingsService(db, config).Save(new AiModelSettings(Model: "gpt-4.1", Effort: "low"));
        ArticleGroupingAiSettings.Save(db, enabled: true, budget: 5);

        var usage = new AiUsageService(db, config);
        var now = new DateTimeOffset(2026, 12, 11, 12, 0, 0, TimeSpan.Zero);
        usage.RecordEvent("research", AiProviderIds.OpenAI, "gpt-4.1", "gpt-4.1", 100, 50, occurredUtc: now.AddDays(-5));
        usage.RecordEvent("article-analysis", AiProviderIds.OpenAI, "gpt-4.1", "gpt-4.1", 300, 200, occurredUtc: now);

        var todayTelemetry = usage.GetTelemetry("today", 30, now);
        Assert.Equal(500, todayTelemetry.Period.TotalTokens);
        Assert.Equal(650, todayTelemetry.Month.TotalTokens);

        var windowTelemetry = usage.GetTelemetry("window", 7, now);
        Assert.Equal(650, windowTelemetry.Period.TotalTokens);

        usage.SaveBudgetSettings(new AiBudgetSettings(DailyTokenCap: 100));
        usage.RecordEvent("research", AiProviderIds.OpenAI, "gpt-4.1", "gpt-4.1", 100, 0);

        const string articleA = """{"vendors":[{"name":"Acme"}],"industries":[],"threat_actors":[],"vulnerabilities":[],"campaigns":[{"name":"Op Alpha"}],"summary":{"overview":"Alpha"},"iocs":[],"references":[{"source_id":"src_article","url":"https://vendor.example/advisory-1","title":"Advisory 1","kind":"related_report","inspection_status":"fetched","relevance":"shared"}]}""";
        db.Execute("INSERT INTO articles(id,feed_title,title,url,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified) VALUES(1,'Feed A','Report A','https://a.example/1',?,?, 'analyzed', ?, 1)",
            DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"), articleA);
        db.Execute("INSERT INTO articles(id,feed_title,title,url,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified) VALUES(2,'Feed B','Report B','https://b.example/2',?,?, 'analyzed', ?, 1)",
            DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"), articleA);

        var aiCalls = 0;
        var handler = new StubHandler(_ => { aiCalls++; return JsonResponse(OpenAiCompleted("gpt-4.1", "{}", 10, 10)); });
        var runner = new AiStageRunner(AiTestWiring.Registry(handler, config), db, NullLogger<AiStageRunner>.Instance, usageService: usage);
        var reviewer = new ArticleGroupingAiReviewer(db, runner, NullLogger<ArticleGroupingAiReviewer>.Instance, new AiModelSettingsService(db, config));

        var rows = db.Query($"SELECT {ArticleGroupingService.ArticleColumns} FROM articles");
        var accepted = await reviewer.ReviewCandidatesAsync(rows, [], CancellationToken.None);
        Assert.Equal(0, accepted);
        Assert.Equal(0, aiCalls);
    }

    private static IConfiguration OpenAiConfig() => new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "sk-test" })
        .Build();

    private static HttpResponseMessage JsonResponse(string json) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json")
    };

    private static string OpenAiCompleted(string model, string outputText, long inputTokens, long outputTokens) => JsonSerializer.Serialize(new
    {
        id = $"resp_{Guid.NewGuid():N}",
        status = "completed",
        model,
        output = new object[]
        {
            new
            {
                type = "message",
                role = "assistant",
                content = new object[]
                {
                    new { type = "output_text", text = outputText }
                }
            }
        },
        usage = new
        {
            input_tokens = inputTokens,
            output_tokens = outputTokens,
            total_tokens = inputTokens + outputTokens
        }
    });

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    private sealed class NoopWriter : IBriefingWriter
    {
        public Task<BriefingDraft> WriteAsync(string prompt, IReadOnlyList<BriefingArticle> articles, IReadOnlyList<Dictionary<string, string?>> detections, CancellationToken ct)
            => Task.FromResult(new BriefingDraft("Title", "Exec", "Det", "IOC"));
    }

    private sealed class TelemetryFixture(string directory, AppDatabase database) : IDisposable
    {
        public AppDatabase Database { get; } = database;

        public static TelemetryFixture Create()
        {
            var directory = Path.Combine(Path.GetTempPath(), "AggroTelemetryTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var env = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            var db = new AppDatabase(env, directory);
            db.Initialize();
            return new TelemetryFixture(directory, db);
        }

        public void Dispose()
        {
            Database.Dispose();
            try { Directory.Delete(directory, recursive: true); } catch { }
        }
    }
}
