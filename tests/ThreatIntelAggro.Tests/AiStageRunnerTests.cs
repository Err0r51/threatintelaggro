using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

/// <summary>
/// OpenAI behaviour through the IChatClient stage runner. Responses are minimal Responses API bodies built by
/// <see cref="Response"/>, plus one real capture with web-search sources in Fixtures/ProviderCaptures.
/// </summary>
[Collection("Database checks")]
public sealed class AiStageRunnerTests
{
    private const string Stage = "research";

    [Fact]
    public async Task Resume_after_restart_polls_the_stored_resume_handle_without_resubmitting()
    {
        // Given a background stage that is in_progress when the service instance is discarded
        using var fixture = Fixture.Create();
        var config = Config();
        using var discard = new CancellationTokenSource();
        // The instance is discarded just after its first poll reports in_progress, while it waits to poll again.
        var first = new CapturingHandler(request =>
        {
            if (request.Method == HttpMethod.Post) return Json(Response("queued"));
            discard.CancelAfter(TimeSpan.FromMilliseconds(300));
            return Json(Response("in_progress"));
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => AiTestWiring.Runner(first, fixture.Database, config).RunAsync(StageRequest(), discard.Token));
        var row = fixture.Row();
        Assert.Equal("in_progress", row["status"]);
        Assert.False(string.IsNullOrWhiteSpace(row["resume_handle"]));
        var responseId = row["response_id"]!;

        // When a new instance retries the stage
        var second = new CapturingHandler(request => request.Method == HttpMethod.Get ? Captured("openai-background-get-completed-with-sources") : throw new InvalidOperationException("A new request was submitted."));
        var result = await AiTestWiring.Runner(second, fixture.Database, config).RunAsync(StageRequest(), CancellationToken.None);

        // Then it polls the stored handle and submits no new request
        Assert.Equal(1, first.Requests.Count(x => x.Method == HttpMethod.Post));
        Assert.DoesNotContain(second.Requests, x => x.Method == HttpMethod.Post);
        var poll = Assert.Single(second.Requests);
        Assert.EndsWith($"/responses/{responseId}", poll.Uri.AbsolutePath);
        Assert.Contains("web_search_call.action.sources", Uri.UnescapeDataString(poll.Uri.Query));
        row = fixture.Row();
        Assert.Equal("completed", row["status"]);
        Assert.Equal(result.Text, row["result_text"]);
        Assert.Equal("gpt-6-luna", row["actual_model"]);
        Assert.True(long.Parse(row["input_tokens"]!) > 0 && long.Parse(row["output_tokens"]!) > 0);
        Assert.Contains("https://", row["search_citations_json"]);
    }

    [Fact]
    public async Task A_poll_that_returns_an_unreadable_body_fails_instead_of_polling_on()
    {
        // Given a background response whose poll returns an HTML page with HTTP 200
        using var fixture = Fixture.Create();
        var handler = new CapturingHandler(request => request.Method == HttpMethod.Post ? Json(Response("queued"))
            : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html><body>Gateway maintenance</body></html>", Encoding.UTF8, "text/html") });
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        // When the runner polls it
        var error = await Assert.ThrowsAsync<AiProviderException>(() => AiTestWiring.Runner(handler, fixture.Database, Config()).RunAsync(StageRequest(), guard.Token));

        // Then the first unreadable poll fails the stage: asking again would return the same page
        Assert.Equal("AI provider 'openai' request for stage 'research' failed: the response could not be read.", error.Message);
        Assert.Single(handler.Requests, x => x.Method == HttpMethod.Get);
    }

    [Fact]
    public async Task A_poll_404_resubmits_once()
    {
        // Given a stored background response whose poll returns 404
        using var fixture = Fixture.Create();
        var config = Config();
        await SeedQueuedRowAsync(fixture, config);
        var handler = new CapturingHandler(request => request.Method == HttpMethod.Get ? NotFound() : Json(Response("completed", Research)));

        // When the runner handles it
        var result = await AiTestWiring.Runner(handler, fixture.Database, config).RunAsync(StageRequest(), CancellationToken.None);

        // Then it resubmits once
        Assert.Equal(1, handler.Requests.Count(x => x.Method == HttpMethod.Get));
        Assert.Equal(1, handler.Requests.Count(x => x.Method == HttpMethod.Post));
        Assert.Equal("completed", fixture.Row()["status"]);
        Assert.False(string.IsNullOrWhiteSpace(result.Text));
    }

    [Fact]
    public async Task A_row_saved_before_resume_handles_existed_is_polled_by_response_id_without_resubmitting()
    {
        // Given an in-progress row written by the previous version: a response ID, no resume handle
        using var fixture = Fixture.Create();
        SeedLegacyRow(fixture, "resp_legacy");
        var handler = new CapturingHandler(request => request.Method == HttpMethod.Get ? Captured("openai-background-get-completed-with-sources") : throw new InvalidOperationException("A new request was submitted."));

        // When the upgraded runner retries the stage
        var result = await AiTestWiring.Runner(handler, fixture.Database, Config()).RunAsync(StageRequest(), CancellationToken.None);

        // Then it polls the saved response, with search sources, and submits nothing
        Assert.DoesNotContain(handler.Requests, x => x.Method == HttpMethod.Post);
        var poll = Assert.Single(handler.Requests);
        Assert.EndsWith("/responses/resp_legacy", poll.Uri.AbsolutePath);
        Assert.Contains("web_search_call.action.sources", Uri.UnescapeDataString(poll.Uri.Query));
        var row = fixture.Row();
        Assert.Equal("completed", row["status"]);
        Assert.Equal(result.Text, row["result_text"]);
        Assert.Contains("https://", row["search_citations_json"]);
    }

    [Fact]
    public async Task A_row_saved_before_resume_handles_existed_is_resubmitted_once_after_a_404()
    {
        using var fixture = Fixture.Create();
        SeedLegacyRow(fixture, "resp_legacy");
        var handler = new CapturingHandler(request => request.Method == HttpMethod.Get ? NotFound() : Json(Response("completed", Research)));

        await AiTestWiring.Runner(handler, fixture.Database, Config()).RunAsync(StageRequest(), CancellationToken.None);

        Assert.Equal(1, handler.Requests.Count(x => x.Method == HttpMethod.Get));
        Assert.Equal(1, handler.Requests.Count(x => x.Method == HttpMethod.Post));
        Assert.Equal("completed", fixture.Row()["status"]);
    }

    [Fact]
    public async Task A_provider_error_body_reaches_briefing_diagnostics_in_full()
    {
        // Given a provider error body longer than the 1,200-character message snippet, with line breaks
        using var fixture = Fixture.Create(seedStageArticle: false);
        var config = Config();
        var settings = new AiModelSettingsService(fixture.Database, config);
        settings.Save(new AiModelSettings("fixture-model", "high"));
        var body = "{\"error\":{\n  \"message\": \"" + new string('x', 3000) + "\",\n  \"type\": \"invalid_request_error\"\n},\"tail\":\"END-OF-BODY\"}";
        var handler = new CapturingHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent(body, Encoding.UTF8, "application/json") });

        // When the briefing request fails and the failure is recorded as BriefingService records it
        var error = await Assert.ThrowsAsync<BriefingGenerationException>(() =>
            new AiBriefingWriter(AiTestWiring.Runner(handler, fixture.Database, config), config, settings, NullLogger<AiBriefingWriter>.Instance).WriteAsync("prompt", [], [], CancellationToken.None));
        AnalysisDiagnostics.RecordBriefing(fixture.Database, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow, error.Message, error.RawOutput);

        // Then the retained diagnostic keeps the original body, formatting and tail included
        Assert.Equal(body, fixture.Database.Query("SELECT raw_output FROM analysis_diagnostics").Single()["raw_output"]);
    }

    [Fact]
    public async Task An_empty_output_200_briefing_response_reaches_briefing_diagnostics_with_its_raw_body()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var config = Config();
        var settings = new AiModelSettingsService(fixture.Database, config);
        settings.Save(new AiModelSettings("fixture-model", "high"));
        var body = Response("completed");
        var handler = new CapturingHandler(_ => Json(body));

        var error = await Assert.ThrowsAsync<BriefingGenerationException>(() =>
            new AiBriefingWriter(AiTestWiring.Runner(handler, fixture.Database, config), config, settings, NullLogger<AiBriefingWriter>.Instance).WriteAsync("prompt", [], [], CancellationToken.None));
        AnalysisDiagnostics.RecordBriefing(fixture.Database, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow, error.Message, error.RawOutput);

        Assert.Equal(body, fixture.Database.Query("SELECT raw_output FROM analysis_diagnostics").Single()["raw_output"]);
    }

    [Fact]
    public async Task A_cancelled_response_fails_with_a_message_naming_the_provider_and_stage()
    {
        using var fixture = Fixture.Create();
        var handler = new CapturingHandler(_ => Json(Response("cancelled")));

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => AiTestWiring.Runner(handler, fixture.Database, Config()).RunAsync(StageRequest(), CancellationToken.None));

        var expected = $"OpenAI ended stage '{Stage}' with status 'cancelled'.";
        Assert.Equal(expected, error.Message);
        Assert.Equal(expected, fixture.Row()["error"]);
        Assert.Equal("failed", fixture.Row()["status"]);
    }

    [Fact]
    public async Task An_unstored_stage_that_reaches_its_fixed_output_cap_says_so_instead_of_reporting_a_bare_status()
    {
        // Briefing, group naming and the grouping review run unstored, under their own fixed caps
        using var fixture = Fixture.Create();
        var handler = new CapturingHandler(_ => Json(Response("incomplete", incompleteReason: "max_output_tokens")));
        var request = StageRequest() with { Persistence = null, MaxOutputTokens = 700 };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => AiTestWiring.Runner(handler, fixture.Database, Config()).RunAsync(request, CancellationToken.None));

        Assert.Single(handler.Requests);
        Assert.Equal("OpenAI ended this stage before returning complete output because it reached its output cap. This stage's cap is fixed at 700 tokens; lower the reasoning effort, then retry.", error.Message);
    }

    [Fact]
    public async Task A_stored_stage_still_at_its_output_cap_after_the_retry_names_the_cap_setting_and_its_limit()
    {
        using var fixture = Fixture.Create();
        var handler = new CapturingHandler(_ => Json(Response("incomplete", incompleteReason: "max_output_tokens")));

        var error = await Assert.ThrowsAnyAsync<InvalidOperationException>(() => AiTestWiring.Runner(handler, fixture.Database, Config()).RunAsync(StageRequest(), CancellationToken.None));

        Assert.Equal(2, handler.Requests.Count);
        Assert.Equal("OpenAI ended this stage before returning complete output because it reached its output cap. Raise AI:Providers:OpenAI:MaxOutputTokens (up to 64,000) or lower the reasoning effort, then retry.", error.Message);
        Assert.Equal(error.Message, fixture.Row()["error"]);
    }

    [Fact]
    public async Task A_failed_response_keeps_the_existing_error_text()
    {
        using var fixture = Fixture.Create();
        var body = JsonNode.Parse(Response("failed"))!.AsObject();
        body["error"] = new JsonObject { ["code"] = "server_error", ["message"] = "The model failed to generate a response." };
        var sent = body.ToJsonString();
        var handler = new CapturingHandler(_ => Json(sent));

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => AiTestWiring.Runner(handler, fixture.Database, Config()).RunAsync(StageRequest(), CancellationToken.None));

        // The existing text: the response's error object as JSON, capped at 700 characters.
        using var document = JsonDocument.Parse(sent);
        var expected = document.RootElement.GetProperty("error").ToString();
        Assert.Equal(expected, error.Message);
        Assert.Equal(expected, fixture.Row()["error"]);
    }

    [Fact]
    public async Task An_output_limit_without_configured_cap_retries_once_at_64000_tokens()
    {
        using var fixture = Fixture.Create();
        var calls = 0;
        var handler = new CapturingHandler(_ => Json(calls++ == 0 ? Response("incomplete", incompleteReason: "max_output_tokens") : Response("completed", Research)));

        await AiTestWiring.Runner(handler, fixture.Database, Config()).RunAsync(StageRequest(), CancellationToken.None);

        Assert.Equal(2, handler.Requests.Count);
        Assert.Equal(32000, handler.Requests[0].Body!["max_output_tokens"]!.GetValue<int>());
        Assert.Equal(64000, handler.Requests[1].Body!["max_output_tokens"]!.GetValue<int>());
        Assert.Equal("completed", fixture.Row()["status"]);
    }

    [Fact]
    public async Task Every_openai_request_sends_store_false_and_the_apps_own_schema()
    {
        // Given analysis after a denied fetch, a briefing and group naming, all against the OpenAI HTTP fake
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow.ToString("O");
        db.Execute("INSERT INTO feeds(title,url,created_utc) VALUES(?,?,?)", "Fixture Blog", "https://example.org/feed", now);
        db.Execute("INSERT INTO articles(feed_id,feed_title,title,url,summary,first_seen_utc,ai_status) VALUES(1,?,?,?,?,?,'pending')", "Fixture Blog", "Denied article", "https://example.org/denied", "Feed summary.", now);
        const string excerpt = "The vendor said the issue affected internet-facing systems.";
        var research = JsonSerializer.Serialize(new { related_sources = Array.Empty<object>(), search_excerpts = Array.Empty<object>() });
        var article = """
        {"schema_version":"1.2","language":"en","category":"Existing Research","category_rationale":"Search excerpt supports the claim.","summary":{"headline":"h","overview":"o","key_findings":[],"evidence":[{"source_id":"src_article","locator":"web search excerpt","excerpt":"__EXCERPT__"}]},"iocs":[],"references":[{"source_id":"src_article","url":"https://example.org/denied","title":"Denied article","kind":"original","inspection_status":"search_excerpt","relevance":"original"}],"mitre_mappings":[],"industries":[],"threat_actors":[],"vendors":[],"products":[],"malware":[],"campaigns":[],"vulnerabilities":[],"targeted_countries":[],"detection_assessment":{"potential":"uncertain","reason":"r","evidence":[]},"coverage":{"limitations":["Search excerpt only."],"uninspected_source_ids":[],"conflicting_claims":[]},"search_excerpts":[{"title":"t","url":"https://example.org/denied","excerpt":"__EXCERPT__"}]}
        """.Replace("__EXCERPT__", excerpt, StringComparison.Ordinal);
        const string detections = "{\"schema_version\":\"1.1\",\"outcome\":\"no_supported_detection\",\"reason\":\"r\",\"detections\":[],\"coverage\":[]}";
        var stageOutputs = new Queue<string>([research, "The original article is available.", article, detections]);
        var handler = new CapturingHandler(_ => Json(JsonSerializer.Serialize(new
        {
            id = "resp_fixture", status = "completed", model = "gpt-6-luna",
            output = new object[]
            {
                new { type = "web_search_call", id = "ws_1", status = "completed", action = new { type = "search", sources = new[] { new { type = "url", url = "https://example.org/denied" } } } },
                new { type = "message", role = "assistant", content = new object[] { new { type = "output_text", text = stageOutputs.Count > 0 ? stageOutputs.Dequeue() : "{\"title\":\"t\",\"executive_summary\":\"e\",\"detection_summary\":\"d\",\"ioc_summary\":\"i\"}" } } }
            }
        })));
        var config = Config();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("fixture-model", "high"));
        var runner = AiTestWiring.Runner(handler, db, config);
        using var http = new HttpClient(new KqlHandler());
        using var fetcher = new SafePublicFetcher(new StatusHandler(HttpStatusCode.Forbidden));
        var service = new AnalysisService(http, fetcher, db, config, NullLogger<AnalysisService>.Instance, settings, runner);

        // When each sends its requests
        Assert.True(await service.AnalyzeOneAsync(1), db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);
        var analysisRequests = handler.Requests.Count;
        await new AiBriefingWriter(runner, config, settings, NullLogger<AiBriefingWriter>.Instance).WriteAsync("prompt", [], [], CancellationToken.None);
        var grouping = new ArticleGroupingService(db);
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES('F','CVE-2026-11111 Acme Gateway update','https://example.org/a','Acme Gateway update.',?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}')", now, now);
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES('F','CVE-2026-11111 Acme Gateway mitigation','https://example.org/b','Install the Acme Gateway update.',?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}')", now, now);
        var candidates = grouping.Build(db.Query("SELECT id,title,url,summary,published_utc,first_seen_utc,is_read,feed_title,ai_status,analysis_json,evidence_verified FROM articles WHERE id>1 ORDER BY id"), "topics");
        await new AiArticleGroupNameGenerator(runner, settings, grouping, NullLogger<AiArticleGroupNameGenerator>.Instance).EnsureNamesAsync(candidates, CancellationToken.None);

        // Then every request carries store:false and the app's schema, unchanged
        Assert.Equal(analysisRequests + 2, handler.Requests.Count);
        Assert.All(handler.Requests, request => Assert.False(request.Body!["store"]!.GetValue<bool>()));
        var schemas = new JsonObject?[] { AppSchema("ResearchSchema"), null, AppSchema("ArticleSearchSchema"), AppSchema("DetectionSchema"), BriefingSchema(), NamingSchema() };
        Assert.Equal(schemas.Length, handler.Requests.Count);
        for (var index = 0; index < schemas.Length; index++)
        {
            var body = handler.Requests[index].Body!;
            if (schemas[index] is null) { Assert.Null(body["text"]); continue; }
            var format = body["text"]!["format"]!;
            Assert.Equal("json_schema", format["type"]!.GetValue<string>());
            Assert.True(format["strict"]!.GetValue<bool>());
            Assert.True(JsonNode.DeepEquals(schemas[index], format["schema"]), $"Request {index} schema differs from the app's schema: {format["schema"]!.ToJsonString()}");
        }
        // Research after a denied fetch carries web_search, tool_choice required and the sources include
        var researchRequest = handler.Requests[0].Body!;
        Assert.Equal("web_search", researchRequest["tools"]![0]!["type"]!.GetValue<string>());
        Assert.Equal("required", researchRequest["tool_choice"]!.GetValue<string>());
        Assert.Contains(researchRequest["include"]!.AsArray(), x => x!.GetValue<string>() == "web_search_call.action.sources");
        Assert.True(researchRequest["background"]!.GetValue<bool>());
    }

    [Fact]
    public async Task A_key_only_in_OPENAI_API_KEY_is_used_by_every_call_site_and_its_absence_keeps_the_existing_outcomes()
    {
        var prior = Environment.GetEnvironmentVariable("OPENAI_API_KEY");
        try
        {
            // Given a key set only in OPENAI_API_KEY
            Environment.SetEnvironmentVariable("OPENAI_API_KEY", "env-only-key");
            var withKey = await RunAllCallSitesAsync();
            Assert.Equal(4, withKey.Sites.Count(x => x.Value > 0));
            Assert.All(withKey.Authorizations, value => Assert.Equal("Bearer env-only-key", value));

            // With no key set, each reports its existing outcome and nothing is sent
            Environment.SetEnvironmentVariable("OPENAI_API_KEY", null);
            var without = await RunAllCallSitesAsync();
            Assert.Empty(without.Authorizations);
            Assert.False(without.AnalysisResult);
            Assert.Equal("Briefing generation needs an AI provider credential, or configure a mock provider for local development.", without.BriefingError);
            Assert.Null(without.GeneratedLabel);
            Assert.Equal("Add the OpenAI API key through deployment configuration before loading model IDs.", without.SettingsNotice);
        }
        finally { Environment.SetEnvironmentVariable("OPENAI_API_KEY", prior); }
    }

    private static async Task<CallSiteRun> RunAllCallSitesAsync()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow.ToString("O");
        var sites = new Dictionary<string, int> { ["analysis"] = 0, ["briefing"] = 0, ["naming"] = 0, ["models"] = 0 };
        var current = "";
        var detections = "{\"schema_version\":\"1.1\",\"outcome\":\"no_supported_detection\",\"reason\":\"r\",\"detections\":[],\"coverage\":[]}";
        var article = """{"schema_version":"1.2","language":"en","category":"Existing Research","category_rationale":"r","summary":{"headline":"h","overview":"o","key_findings":[],"evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture article"}]},"iocs":[],"references":[{"source_id":"src_article","url":"https://example.org/","title":"Fixture","kind":"original","inspection_status":"fetched","relevance":"original"}],"mitre_mappings":[],"industries":[],"threat_actors":[],"vendors":[],"products":[],"malware":[],"campaigns":[],"vulnerabilities":[],"targeted_countries":[],"detection_assessment":{"potential":"uncertain","reason":"r","evidence":[]},"coverage":{"limitations":[],"uninspected_source_ids":[],"conflicting_claims":[]}}""";
        var analysisOutputs = new Queue<string>(["{\"related_sources\":[],\"search_excerpts\":[]}", article, detections]);
        var authorizations = new List<string>();
        var handler = new CapturingHandler(request =>
        {
            authorizations.Add(request.Authorization ?? "");
            sites[current]++;
            if (request.Uri.AbsolutePath.EndsWith("/models", StringComparison.Ordinal))
                return Json("{\"object\":\"list\",\"data\":[{\"id\":\"gpt-6-luna\",\"object\":\"model\",\"created\":0,\"owned_by\":\"openai\"}]}");
            var text = current switch
            {
                "analysis" => analysisOutputs.Dequeue(),
                "briefing" => "{\"title\":\"t\",\"executive_summary\":\"e\",\"detection_summary\":\"d\",\"ioc_summary\":\"i\"}",
                _ => JsonSerializer.Serialize(new { groups = new[] { new { key = JsonDocument.Parse(request.Body!["input"]![0]!["content"]![0]!["text"]!.GetValue<string>()).RootElement[0].GetProperty("key").GetString(), label = "Acme Gateway update" } } })
            };
            return Json(JsonSerializer.Serialize(new { id = "resp_fixture", status = "completed", model = "gpt-6-luna", output = new[] { new { type = "message", role = "assistant", content = new[] { new { type = "output_text", text } } } } }));
        });
        var config = new ConfigurationBuilder().Build();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("fixture-model", "high"));
        var registry = AiTestWiring.Registry(handler, config);
        var runner = new AiStageRunner(registry, db, NullLogger<AiStageRunner>.Instance);

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,content_text,ai_status) VALUES('Fixture','Fixture','https://example.org/','',?,'Fixture article','pending')", now);
        current = "analysis";
        using var http = new HttpClient(new KqlHandler());
        using var fetcher = new SafePublicFetcher(new StatusHandler(HttpStatusCode.OK));
        var analysisResult = await new AnalysisService(http, fetcher, db, config, NullLogger<AnalysisService>.Instance, settings, runner).AnalyzeOneAsync(1);

        current = "briefing";
        string? briefingError = null;
        try { await new AiBriefingWriter(runner, config, settings, NullLogger<AiBriefingWriter>.Instance).WriteAsync("prompt", [], [], CancellationToken.None); }
        catch (InvalidOperationException ex) { briefingError = ex.Message; }

        current = "naming";
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES('F','CVE-2026-22222 Acme Gateway update','https://example.org/a','Acme Gateway update.',?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}')", now, now);
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES('F','CVE-2026-22222 Acme Gateway mitigation','https://example.org/b','Install the Acme Gateway update.',?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}')", now, now);
        var grouping = new ArticleGroupingService(db);
        var candidates = grouping.Build(db.Query("SELECT id,title,url,summary,published_utc,first_seen_utc,is_read,feed_title,ai_status,analysis_json,evidence_verified FROM articles WHERE id>1 ORDER BY id"), "topics");
        var named = await new AiArticleGroupNameGenerator(runner, settings, grouping, NullLogger<AiArticleGroupNameGenerator>.Instance).EnsureNamesAsync(candidates, CancellationToken.None);

        current = "models";
        var page = new SettingsModel(db, settings, registry, new BriefingService(db, new NoWriter()));
        await page.OnPostRefreshModelsAsync(CancellationToken.None);

        return new CallSiteRun(sites, authorizations, analysisResult, briefingError, Assert.Single(named).GeneratedLabel, page.Notice);
    }

    private sealed record CallSiteRun(Dictionary<string, int> Sites, List<string> Authorizations, bool AnalysisResult, string? BriefingError, string? GeneratedLabel, string? SettingsNotice);

    private static async Task SeedQueuedRowAsync(Fixture fixture, IConfiguration config)
    {
        using var discard = new CancellationTokenSource();
        var seed = new CapturingHandler(_ => { discard.CancelAfter(TimeSpan.FromMilliseconds(300)); return Json(Response("queued")); });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => AiTestWiring.Runner(seed, fixture.Database, config).RunAsync(StageRequest(), discard.Token));
    }

    // The row the previous version left for a background response that was still running at upgrade time.
    private static void SeedLegacyRow(Fixture fixture, string responseId) =>
        fixture.Database.Execute("INSERT INTO analysis_responses(article_id,stage_key,response_id,status,search_citations_json,updated_utc,requested_model,reasoning_effort,config_revision) VALUES(1,?,?,'in_progress','[]',?,'gpt-6-luna','low',1)",
            Stage, responseId, DateTimeOffset.UtcNow.ToString("O"));

    private static AiStageRequest StageRequest() => new(Stage, AiProviderIds.OpenAI, "gpt-6-luna", "low", "Research this article.", "{\"title\":\"fixture\"}")
    {
        Schema = AppSchema("ResearchSchema"), Search = AiSearchMode.Required, Persistence = new AiStagePersistence(1, 1)
    };

    private static IConfiguration Config() => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "fixture" }).Build();

    private static JsonObject AppSchema(string name) =>
        (JsonObject)typeof(AnalysisService).GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, null)!;

    private static JsonObject BriefingSchema() =>
        (JsonObject)typeof(AiBriefingWriter).GetField("BriefingSchema", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;

    // The group-naming schema as written in AiArticleGroupNameGenerator.EnsureNamesAsync.
    private static JsonObject NamingSchema() => new()
    {
        ["type"] = "object", ["additionalProperties"] = false, ["required"] = new JsonArray("groups"),
        ["properties"] = new JsonObject { ["groups"] = new JsonObject { ["type"] = "array", ["items"] = new JsonObject {
            ["type"] = "object", ["additionalProperties"] = false, ["required"] = new JsonArray("key", "label"),
            ["properties"] = new JsonObject { ["key"] = new JsonObject { ["type"] = "string" }, ["label"] = new JsonObject { ["type"] = "string" } }
        } } }
    };

    private const string Research = "{\"related_sources\":[],\"search_excerpts\":[]}";

    /// <summary>
    /// A minimal OpenAI Responses API body: the fields the SDK and the runner read, in the shape of a real background
    /// response. <paramref name="text"/> becomes the assistant message; an incomplete reason sets incomplete_details.
    /// </summary>
    private static string Response(string status, string? text = null, string? incompleteReason = null) => JsonSerializer.Serialize(new Dictionary<string, object?>
    {
        ["id"] = "resp_test", ["object"] = "response", ["created_at"] = 1764500000, ["status"] = status, ["background"] = true,
        ["model"] = "gpt-6-luna", ["error"] = null,
        ["incomplete_details"] = incompleteReason is null ? null : new { reason = incompleteReason },
        ["output"] = text is null ? Array.Empty<object>() : new object[]
        {
            new { type = "message", id = "msg_test", status = "completed", role = "assistant", content = new object[] { new { type = "output_text", text, annotations = Array.Empty<object>() } } }
        },
        ["usage"] = text is null ? null : new { input_tokens = 100, output_tokens = 20, total_tokens = 120, input_tokens_details = new { cached_tokens = 0 }, output_tokens_details = new { reasoning_tokens = 0 } }
    });

    /// <summary>OpenAI's reply to a poll for a response ID it does not know (or no longer keeps).</summary>
    private static HttpResponseMessage NotFound() => new(HttpStatusCode.NotFound)
    {
        Content = new StringContent("{\"error\":{\"message\":\"Response with id 'resp_test' not found.\",\"type\":\"invalid_request_error\",\"param\":null,\"code\":null}}", Encoding.UTF8, "application/json")
    };

    private static HttpResponseMessage Captured(string name)
    {
        using var capture = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "ProviderCaptures", name + ".json")));
        return new HttpResponseMessage((HttpStatusCode)capture.RootElement.GetProperty("http_status").GetInt32())
        {
            Content = new StringContent(capture.RootElement.GetProperty("body").GetRawText(), Encoding.UTF8, "application/json")
        };
    }

    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    internal sealed record CapturedRequest(HttpMethod Method, Uri Uri, string? Authorization, JsonNode? Body);

    internal sealed class CapturingHandler(Func<CapturedRequest, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<CapturedRequest> Requests { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var text = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            var captured = new CapturedRequest(request.Method, request.RequestUri!, request.Headers.Authorization?.ToString(), string.IsNullOrEmpty(text) ? null : JsonNode.Parse(text));
            Requests.Add(captured);
            return respond(captured);
        }
    }

    private sealed class KqlHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Json("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"structuredContent\":{\"valid\":true}}}"));
    }

    private sealed class StatusHandler(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(new HttpResponseMessage(status));
    }

    private sealed class NoWriter : IBriefingWriter
    {
        public Task<BriefingDraft> WriteAsync(string prompt, IReadOnlyList<BriefingArticle> articles, IReadOnlyList<Dictionary<string, string?>> detections, CancellationToken ct) => throw new NotSupportedException();
    }

    internal sealed class Fixture : IDisposable
    {
        private readonly string _directory;
        public AppDatabase Database { get; }
        private Fixture(string directory, AppDatabase database) { _directory = directory; Database = database; }
        public static Fixture Create(bool seedStageArticle = true)
        {
            var directory = Path.Combine(Path.GetTempPath(), "AggroAiRunnerTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            var database = new AppDatabase(environment, directory);
            database.Initialize();
            var now = DateTimeOffset.UtcNow.ToString("O");
            if (seedStageArticle) database.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status) VALUES('Fixture','Fixture','https://example.org/stage','',?,'analyzing')", now);
            return new Fixture(directory, database);
        }
        public Dictionary<string, string?> Row() => Database.Query("SELECT * FROM analysis_responses WHERE article_id=1 AND stage_key=?", Stage).Single();
        public void Dispose() { Database.Dispose(); Directory.Delete(_directory, true); }
    }
}
