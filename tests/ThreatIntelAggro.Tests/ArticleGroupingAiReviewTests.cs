using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

public sealed class ArticleGroupingAiReviewTests
{
    [Fact]
    public async Task Optional_ai_review_is_off_by_default_and_makes_no_provider_calls()
    {
        using var f = new Fixture();
        InsertSharedCandidatePair(f.Db);
        var handler = new ScriptedAiHandler(_ => new { relationship = "same_incident", anchor_label = "Should not run", reason = "N/A", citations = Array.Empty<object>() });
        var reviewer = new ArticleGroupingAiReviewer(f.Db, AiTestWiring.Runner(handler, f.Db, Config()), NullLogger<ArticleGroupingAiReviewer>.Instance);

        var accepted = await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);

        Assert.False(ArticleGroupingAiSettings.Read(f.Db).Enabled);
        Assert.Equal(0, accepted);
        Assert.Equal(0, handler.Calls);
        Assert.Empty(f.TopicGroups());
    }

    [Fact]
    public async Task Enabled_ai_review_validates_citations_caches_decisions_and_creates_group()
    {
        using var f = new Fixture();
        var (leftId, rightId) = InsertSharedCandidatePair(f.Db);
        ArticleGroupingAiSettings.Save(f.Db, enabled: true, budget: 5);

        var handler = new ScriptedAiHandler(_ => new
        {
            relationship = "same_incident",
            anchor_label = "Shared cloud backup intrusion",
            reason = "Both reports describe the same downstream tenant compromise.",
            citations = new[]
            {
                new { article_id = leftId, source_id = "src_article", excerpt = "compromised downstream cloud backup tenants" },
                new { article_id = rightId, source_id = "src_article", excerpt = "cloud backup tenant breach investigation" }
            }
        });
        var reviewer = new ArticleGroupingAiReviewer(f.Db, AiTestWiring.Runner(handler, f.Db, Config()), NullLogger<ArticleGroupingAiReviewer>.Instance);

        var firstAccepted = await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);
        Assert.Equal(1, firstAccepted);
        Assert.Equal(1, handler.Calls);

        // Second run hits cache and makes zero additional AI calls.
        var secondAccepted = await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);
        Assert.Equal(0, secondAccepted);
        Assert.Equal(1, handler.Calls);

        var group = Assert.Single(f.TopicGroups(), g => g.Key.StartsWith("topic:ai:", StringComparison.Ordinal));
        Assert.Equal("Shared cloud backup intrusion", group.Label);
        Assert.Equal(new[] { leftId, rightId }, group.Members.Select(m => long.Parse(m.Article["id"]!)).Order().ToArray());

        // Analyst exclusion cannot be bypassed by cached AI acceptance.
        f.Service.ExcludeMember(group.Key, rightId);
        Assert.DoesNotContain(f.TopicGroups(), g => g.Key == group.Key);
    }

    [Theory]
    [InlineData("background_context", true)]
    [InlineData("uncertain", true)]
    [InlineData("same_incident", false)]
    public async Task Rejects_non_matching_or_unverified_citation_decisions(string relationship, bool validCitations)
    {
        using var f = new Fixture();
        var (leftId, rightId) = InsertSharedCandidatePair(f.Db);
        ArticleGroupingAiSettings.Save(f.Db, enabled: true, budget: 5);

        var handler = new ScriptedAiHandler(_ => new
        {
            relationship,
            anchor_label = "Candidate incident",
            reason = "Test decision.",
            citations = validCitations
                ? new object[]
                {
                    new { article_id = leftId, source_id = "src_article", excerpt = "compromised downstream cloud backup tenants" },
                    new { article_id = rightId, source_id = "src_article", excerpt = "cloud backup tenant breach investigation" }
                }
                : new object[]
                {
                    new { article_id = leftId, source_id = "src_article", excerpt = "compromised downstream cloud backup tenants" },
                    new { article_id = rightId, source_id = "src_article", excerpt = "completely fabricated text not in article" }
                }
        });
        var reviewer = new ArticleGroupingAiReviewer(f.Db, AiTestWiring.Runner(handler, f.Db, Config()), NullLogger<ArticleGroupingAiReviewer>.Instance);

        var accepted = await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);

        Assert.Equal(0, accepted);
        Assert.Equal(1, handler.Calls);
        Assert.Empty(f.TopicGroups());
    }

    [Fact]
    public async Task Enforces_per_run_budget_and_handles_transient_provider_errors()
    {
        using var f = new Fixture();
        InsertSharedCandidatePair(f.Db, suffix: "1");
        InsertSharedCandidatePair(f.Db, suffix: "2");
        ArticleGroupingAiSettings.Save(f.Db, enabled: true, budget: 1);

        var handler = new ScriptedAiHandler(_ => throw new HttpRequestException("Simulated 503"));
        var reviewer = new ArticleGroupingAiReviewer(f.Db, AiTestWiring.Runner(handler, f.Db, Config()), NullLogger<ArticleGroupingAiReviewer>.Instance);

        var accepted = await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);

        Assert.Equal(0, accepted);
        Assert.Equal(1, handler.Calls);
        Assert.Empty(f.TopicGroups());
    }

    [Fact]
    public void Settings_saves_grouping_ai_review_preferences_and_validates_budget()
    {
        using var f = new Fixture();
        var config = Config();
        var page = new SettingsModel(
            f.Db,
            new AiModelSettingsService(f.Db, config),
            AiTestWiring.Registry(new ScriptedAiHandler(_ => new { }), config),
            new BriefingService(f.Db, new EmptyWriter()))
        {
            GroupingAiReviewEnabledInput = true,
            GroupingAiReviewBudgetInput = 15
        };

        var redirect = Assert.IsType<RedirectToPageResult>(page.OnPostSaveGroupingAiReview());
        Assert.Null(redirect.PageName);
        var saved = ArticleGroupingAiSettings.Read(f.Db);
        Assert.True(saved.Enabled);
        Assert.Equal(15, saved.Budget);

        page.GroupingAiReviewBudgetInput = 999;
        var invalid = Assert.IsType<PageResult>(page.OnPostSaveGroupingAiReview());
        Assert.NotNull(invalid);
        Assert.Equal(15, ArticleGroupingAiSettings.Read(f.Db).Budget);
    }

    [Fact]
    public async Task Unknown_default_provider_skips_grouping_ai_review_before_any_lookup_or_request()
    {
        using var f = new Fixture();
        InsertSharedCandidatePair(f.Db);
        ArticleGroupingAiSettings.Save(f.Db, enabled: true, budget: 5);
        const string crafted = "Evil.Provider";
        var recording = new RecordingConfigurationSource();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "fixture-key" })
            .Add(recording)
            .Build();
        var settingsService = new AiModelSettingsService(f.Db, config);
        settingsService.Save(new AiModelSettings("fixture-model", "high"));
        f.Db.Execute("UPDATE app_settings SET value=? WHERE key='ai_model_settings'",
            JsonSerializer.Serialize(new AiModelSettings("fixture-model", "high", Provider: crafted, Revision: 9)));
        var handler = new ScriptedAiHandler(_ => throw new InvalidOperationException("No request expected."));
        var logger = new ListLogger<ArticleGroupingAiReviewer>();
        var reviewer = new ArticleGroupingAiReviewer(f.Db, AiTestWiring.Runner(handler, f.Db, config), logger, settingsService);

        var accepted = await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);

        Assert.Equal(0, accepted);
        Assert.Equal(0, handler.Calls);
        Assert.Contains(logger.Messages, m => m.Contains("group membership review stage", StringComparison.Ordinal));
        Assert.DoesNotContain(recording.Keys, key => key.Contains(crafted, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Unconfigured_ai_model_skips_grouping_ai_review_without_provider_calls()
    {
        using var f = new Fixture();
        InsertSharedCandidatePair(f.Db);
        ArticleGroupingAiSettings.Save(f.Db, enabled: true, budget: 5);
        IocExclusionSettings.Set(f.Db, "ai_model_settings", JsonSerializer.Serialize(new AiModelSettings()));
        var config = Config();
        var settingsService = new AiModelSettingsService(f.Db, config);
        var handler = new ScriptedAiHandler(_ => throw new InvalidOperationException("No request expected."));
        var reviewer = new ArticleGroupingAiReviewer(f.Db, AiTestWiring.Runner(handler, f.Db, config), NullLogger<ArticleGroupingAiReviewer>.Instance, settingsService);

        var accepted = await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);

        Assert.Equal(0, accepted);
        Assert.Equal(0, handler.Calls);
    }

    [Fact]
    public async Task Configured_default_model_is_resolved_and_sent_by_grouping_ai_review()
    {
        using var f = new Fixture();
        var (leftId, rightId) = InsertSharedCandidatePair(f.Db);
        ArticleGroupingAiSettings.Save(f.Db, enabled: true, budget: 5);
        var config = Config();
        var settingsService = new AiModelSettingsService(f.Db, config);
        settingsService.Save(new AiModelSettings("custom-review-model", "high"));
        var handler = new ScriptedAiHandler(_ => new
        {
            relationship = "same_incident",
            anchor_label = "Shared cloud backup intrusion",
            reason = "Both reports describe the same downstream tenant compromise.",
            citations = new[]
            {
                new { article_id = leftId, source_id = "src_article", excerpt = "compromised downstream cloud backup tenants" },
                new { article_id = rightId, source_id = "src_article", excerpt = "cloud backup tenant breach investigation" }
            }
        });
        var reviewer = new ArticleGroupingAiReviewer(f.Db, AiTestWiring.Runner(handler, f.Db, config), NullLogger<ArticleGroupingAiReviewer>.Instance, settingsService);

        var accepted = await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);

        Assert.Equal(1, accepted);
        Assert.Equal(1, handler.Calls);
        Assert.Equal("custom-review-model", handler.LastModel);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Disable_external_workers_gates_all_outbound_background_workers(bool disabled)
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ThreatIntelAggro:DisableExternalWorkers"] = disabled ? "true" : "false"
            })
            .Build();

        ExternalWorkerRegistration.AddExternalWorkers(services, config);

        var registered = services
            .Where(d => d.ServiceType == typeof(IHostedService))
            .Select(d => d.ImplementationType)
            .ToArray();

        if (disabled)
        {
            Assert.Empty(registered);
        }
        else
        {
            Assert.Equal(
                [
                    typeof(ArticleGroupingWorker),
                    typeof(BriefingScheduler),
                    typeof(FeedScheduler),
                    typeof(AnalysisQueue),
                    typeof(M365EndpointUpdater),
                    typeof(VulnerabilityEnrichmentUpdater),
                    typeof(NotificationWorker)
                ],
                registered);
        }
    }

    [Fact]
    public async Task Ai_review_uses_the_default_provider_and_model_as_a_pair()
    {
        using var f = new Fixture();
        InsertSharedCandidatePair(f.Db);
        ArticleGroupingAiSettings.Save(f.Db, enabled: true, budget: 1);
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["OpenAI:ApiKey"] = "fixture-openai",
                ["AI:Providers:Anthropic:ApiKey"] = "fixture-anthropic"
            })
            .Build();
        var settings = new AiModelSettingsService(f.Db, config);
        settings.Save(new AiModelSettings("claude-opus-5-5", "low", Provider: "anthropic"));
        var handler = new AiStageRunnerTests.CapturingHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"type":"error","error":{"type":"invalid_request_error","message":"fixture"}}""", Encoding.UTF8, "application/json")
        });
        var reviewer = new ArticleGroupingAiReviewer(f.Db, AiTestWiring.Runner(handler, f.Db, config), NullLogger<ArticleGroupingAiReviewer>.Instance, settings);

        await reviewer.ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);

        // The Claude model goes to Anthropic, not to OpenAI.
        var request = Assert.Single(handler.Requests);
        Assert.Equal("api.anthropic.com", request.Uri.Host);
        Assert.Equal("claude-opus-5-5", request.Body!["model"]!.GetValue<string>());
    }

    [LiveFact("AGGRO_LIVE_ANTHROPIC_KEY_FILE")]
    public async Task Live_anthropic_accepts_the_group_membership_review_schema()
    {
        // Given a real Anthropic key as the default provider and one candidate pair
        using var f = new Fixture();
        var (leftId, rightId) = InsertSharedCandidatePair(f.Db);
        ArticleGroupingAiSettings.Save(f.Db, enabled: true, budget: 1);
        var key = File.ReadAllText(Environment.GetEnvironmentVariable("AGGRO_LIVE_ANTHROPIC_KEY_FILE")!).Trim();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["AI:Providers:Anthropic:ApiKey"] = key }).Build();
        var settings = new AiModelSettingsService(f.Db, config);
        settings.Save(new AiModelSettings("claude-opus-5-5", "low", Provider: "anthropic"));
        var logger = new ListLogger<ArticleGroupingAiReviewer>();
        var runner = new AiStageRunner(new AiProviderRegistry(config, AiTestWiring.LiveClientFactory()), f.Db, NullLogger<AiStageRunner>.Instance);

        // When the real reviewer runs
        await new ArticleGroupingAiReviewer(f.Db, runner, logger, settings).ReviewCandidatesAsync(f.Rows(), [], CancellationToken.None);

        // Then Anthropic accepted the schema and the decision was stored
        Assert.Empty(logger.Messages);
        var review = Assert.Single(f.Db.Query("SELECT * FROM article_group_ai_reviews"));
        Console.WriteLine("Anthropic live review: " + string.Join("; ", review.Select(x => $"{x.Key}={x.Value}")) + $" (pair {leftId},{rightId})");
    }

    private static (long LeftId, long RightId) InsertSharedCandidatePair(AppDatabase db, string suffix = "a")
    {
        var sharedReport1 = $"https://vendor.test/reports/incident-{suffix}-primary";
        var sharedReport2 = $"https://partner.test/reports/incident-{suffix}-telemetry";
        var leftJson = JsonSerializer.Serialize(new
        {
            campaigns = Array.Empty<object>(),
            vulnerabilities = Array.Empty<object>(),
            products = new[]
            {
                new { name = $"CloudVault-{suffix}", vendor_name = "Acme", affected_role = "exploited", basis = "source_reported", confidence = "high", evidence = new[] { new { source_id = "src_article", excerpt = "compromised downstream cloud backup tenants" } } }
            },
            references = new[]
            {
                new { url = sharedReport1, title = $"Incident Analysis {suffix}", source_id = "src_related_1", kind = "related_report", inspection_status = "fetched" },
                new { url = sharedReport2, title = $"Telemetry Followup {suffix}", source_id = "src_related_2", kind = "related_report", inspection_status = "fetched" }
            }
        });
        var rightJson = JsonSerializer.Serialize(new
        {
            campaigns = Array.Empty<object>(),
            vulnerabilities = Array.Empty<object>(),
            products = new[]
            {
                new { name = $"CloudVault-{suffix}", vendor_name = "Acme", affected_role = "mentioned_affected", basis = "source_reported", confidence = "high", evidence = new[] { new { source_id = "src_article", excerpt = "cloud backup tenant breach investigation" } } }
            },
            references = new[]
            {
                new { url = sharedReport1, title = $"Incident Analysis {suffix}", source_id = "src_related_1", kind = "related_report", inspection_status = "fetched" },
                new { url = sharedReport2, title = $"Telemetry Followup {suffix}", source_id = "src_related_2", kind = "related_report", inspection_status = "fetched" }
            }
        });

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status,evidence_verified,analysis_json) VALUES('Feed A',?,?,?,?, 'analyzed', 1, ?)",
            $"Report Left {suffix}", $"https://news-a.test/post-{suffix}", "compromised downstream cloud backup tenants", "2026-11-20T00:00:00Z", leftJson);
        var leftId = db.ScalarInt("SELECT last_insert_rowid()");

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status,evidence_verified,analysis_json) VALUES('Feed B',?,?,?,?, 'analyzed', 1, ?)",
            $"Report Right {suffix}", $"https://news-b.test/post-{suffix}", "cloud backup tenant breach investigation", "2026-11-21T00:00:00Z", rightJson);
        var rightId = db.ScalarInt("SELECT last_insert_rowid()");
        return (leftId, rightId);
    }

    private static IConfiguration Config() => new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "fixture-key" })
        .Build();

    private sealed class EmptyWriter : IBriefingWriter
    {
        public Task<BriefingDraft> WriteAsync(string prompt, IReadOnlyList<BriefingArticle> articles, IReadOnlyList<Dictionary<string, string?>> detections, CancellationToken ct) =>
            Task.FromResult(new BriefingDraft("", "", "", ""));
    }

    private sealed class ListLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => Messages.Add(formatter(state, exception));
    }

    private sealed class RecordingConfigurationSource : IConfigurationSource
    {
        public List<string> Keys { get; } = [];
        public IConfigurationProvider Build(IConfigurationBuilder builder) => new Provider(Keys);
        private sealed class Provider(List<string> keys) : ConfigurationProvider
        {
            public override bool TryGet(string key, out string? value) { lock (keys) keys.Add(key); value = null; return false; }
        }
    }

    private sealed class ScriptedAiHandler(Func<JsonElement, object> respond) : HttpMessageHandler
    {
        public int Calls { get; private set; }
        public string? LastModel { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            var body = await request.Content!.ReadAsStringAsync(cancellationToken);
            using var doc = JsonDocument.Parse(body);
            LastModel = doc.RootElement.TryGetProperty("model", out var modelEl) ? modelEl.GetString() : null;
            var result = respond(doc.RootElement);
            var text = JsonSerializer.Serialize(result);
            var response = JsonSerializer.Serialize(new { output = new[] { new { type = "message", role = "assistant", content = new[] { new { type = "output_text", text } } } } });
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(response, Encoding.UTF8, "application/json") };
        }
    }

    private sealed class Fixture : IDisposable
    {
        private readonly string path = Path.Combine(Path.GetTempPath(), "AggroGroupingAiReviewTests", Guid.NewGuid().ToString("N"));
        public AppDatabase Db { get; }
        public ArticleGroupingService Service { get; }
        public Fixture()
        {
            Directory.CreateDirectory(path);
            var env = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = path }).Environment;
            Db = new AppDatabase(env, path);
            Db.Initialize();
            Service = new(Db);
        }
        public List<Dictionary<string, string?>> Rows() => Db.Query($"SELECT {ArticleGroupingService.ArticleColumns} FROM articles ORDER BY id");
        public IReadOnlyList<ArticleGroup> TopicGroups() => Service.Build(Rows(), "topics", false);
        public void Dispose() { Db.Dispose(); Directory.Delete(path, true); }
    }
}
