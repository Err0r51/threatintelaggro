using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using static ThreatIntelAggro.Tests.AiStageRunnerTests;

namespace ThreatIntelAggro.Tests;

/// <summary>The Anthropic provider. Anthropic responses are streamed captures.</summary>
[Collection("Database checks")]
public sealed class AnthropicProviderTests
{
    private const string ResearchCapture = "anthropic-stream-research-search-with-schema";
    private const string Article = """{"schema_version":"1.2","language":"en","category":"Existing Research","category_rationale":"r","summary":{"headline":"h","overview":"o","key_findings":[],"evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture article"}]},"iocs":[],"references":[{"source_id":"src_article","url":"https://example.org/","title":"Fixture","kind":"original","inspection_status":"fetched","relevance":"original"}],"mitre_mappings":[],"industries":[],"threat_actors":[],"vendors":[],"products":[],"malware":[],"campaigns":[],"vulnerabilities":[],"targeted_countries":[],"detection_assessment":{"potential":"uncertain","reason":"r","evidence":[]},"coverage":{"limitations":[],"uninspected_source_ids":[],"conflicting_claims":[]}}""";
    private const string NoResearch = """{"related_sources":[],"search_excerpts":[]}""";
    private const string NoDetections = """{"schema_version":"1.1","outcome":"no_supported_detection","reason":"r","detections":[],"coverage":[]}""";

    [Fact]
    public async Task Research_with_a_denied_fetch_sends_basic_web_search_without_forced_choice_and_stores_result_urls()
    {
        // Given research on Anthropic and a denied direct fetch
        using var fixture = Fixture.Create(seedStageArticle: false);
        var (handler, anthropic) = Handler([Stream(CapturedStream(ResearchCapture))], []);

        // When the stage runs
        await AnalyzeDeniedArticleOnAnthropicAsync(fixture.Database, handler);

        // Then the request carries web_search_20250305 without forced tool choice or dynamic filtering
        var request = anthropic[0];
        var tool = Assert.Single(request["tools"]!.AsArray())!;
        Assert.Equal("web_search_20250305", tool["type"]!.GetValue<string>());
        Assert.True(request["tool_choice"] is null || request["tool_choice"]!["type"]!.GetValue<string>() == "auto", request["tool_choice"]?.ToJsonString());
        Assert.DoesNotContain("allowed_callers", request.ToJsonString());
        Assert.DoesNotContain("web_search_20260209", request.ToJsonString());
        Assert.Contains("use web search at least once", request["system"]!.ToJsonString());
        // and a response with web-search result URLs completes the stage and stores them in search_citations_json
        var row = fixture.Database.Query("SELECT status,provider,actual_model,search_citations_json,input_tokens,output_tokens FROM analysis_responses WHERE article_id=1 AND stage_key='research'").Single();
        Assert.Equal("completed", row["status"]);
        Assert.Equal("anthropic", row["provider"]);
        Assert.Equal("claude-opus-5-5", row["actual_model"]);
        Assert.Contains("https://www.cisa.gov/news-events/alerts/2025/01/", row["search_citations_json"]);
        Assert.True(long.Parse(row["input_tokens"]!) > 0 && long.Parse(row["output_tokens"]!) > 0);
    }

    [Fact]
    public async Task A_response_without_web_search_results_is_retried_once_then_fails_the_stage()
    {
        // derived from anthropic-stream-research-search-with-schema.json: the server_tool_use and web_search_tool_result blocks removed.
        using var fixture = Fixture.Create(seedStageArticle: false);
        var noSearch = WithoutSearchBlocks(CapturedStream(ResearchCapture));
        var (handler, anthropic) = Handler([Stream(noSearch), Stream(noSearch)], []);

        await AnalyzeDeniedArticleOnAnthropicAsync(fixture.Database, handler);

        Assert.Equal(2, anthropic.Count);
        var article = fixture.Database.Query("SELECT ai_status,ai_error FROM articles WHERE id=1").Single();
        Assert.Equal("failed", article["ai_status"]);
        Assert.Contains("returned no web-search result for stage 'research', which requires search", article["ai_error"]);
    }

    [Fact]
    public async Task A_pause_turn_fails_the_stage_without_continuing_it()
    {
        // derived from anthropic-stream-research-search-with-schema.json: stop_reason end_turn changed to pause_turn.
        using var fixture = Fixture.Create(seedStageArticle: false);
        var paused = CapturedStream(ResearchCapture).Replace("\"stop_reason\":\"end_turn\"", "\"stop_reason\":\"pause_turn\"", StringComparison.Ordinal);
        Assert.Contains("pause_turn", paused);
        var (handler, anthropic) = Handler([Stream(paused)], []);

        await AnalyzeDeniedArticleOnAnthropicAsync(fixture.Database, handler);

        Assert.Single(anthropic);
        var article = fixture.Database.Query("SELECT ai_status,ai_error FROM articles WHERE id=1").Single();
        Assert.Equal("failed", article["ai_status"]);
        Assert.Contains("pause_turn", article["ai_error"]);
        Assert.Equal("failed", fixture.Database.Query("SELECT status FROM analysis_responses WHERE article_id=1 AND stage_key='research'").Single()["status"]);
    }

    [Fact]
    public async Task A_reply_cut_off_at_the_output_cap_is_retried_once_with_a_higher_cap_then_fails_the_stage()
    {
        // derived from anthropic-stream-research-search-with-schema.json: stop_reason end_turn changed to max_tokens.
        using var fixture = Fixture.Create(seedStageArticle: false);
        var capped = CapturedStream(ResearchCapture).Replace("\"stop_reason\":\"end_turn\"", "\"stop_reason\":\"max_tokens\"", StringComparison.Ordinal);
        Assert.Contains("max_tokens", capped);
        var (handler, anthropic) = Handler([Stream(capped), Stream(capped)], []);

        await AnalyzeDeniedArticleOnAnthropicAsync(fixture.Database, handler);

        Assert.Equal([32000, 64000], anthropic.Select(x => x["max_tokens"]!.GetValue<int>()));
        var article = fixture.Database.Query("SELECT ai_status,ai_error FROM articles WHERE id=1").Single();
        Assert.Equal("failed", article["ai_status"]);
        Assert.Contains("reached its output cap", article["ai_error"]);
    }

    [Fact]
    public async Task A_refusal_fails_the_stage_without_a_retry()
    {
        // derived from anthropic-stream-research-search-with-schema.json: stop_reason end_turn changed to refusal.
        using var fixture = Fixture.Create(seedStageArticle: false);
        var refused = CapturedStream(ResearchCapture).Replace("\"stop_reason\":\"end_turn\"", "\"stop_reason\":\"refusal\"", StringComparison.Ordinal);
        Assert.Contains("refusal", refused);
        var (handler, anthropic) = Handler([Stream(refused)], []);

        await AnalyzeDeniedArticleOnAnthropicAsync(fixture.Database, handler);

        Assert.Single(anthropic);
        var article = fixture.Database.Query("SELECT ai_status,ai_error FROM articles WHERE id=1").Single();
        Assert.Equal("failed", article["ai_status"]);
        Assert.Contains("declined this request (stop reason: refusal)", article["ai_error"]);
    }

    [Fact]
    public async Task Detection_on_anthropic_and_every_other_stage_on_openai_keeps_its_routing_on_retry()
    {
        // Given detection on Anthropic and every other stage on OpenAI
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("openai-model", "high", DetectionProvider: "anthropic", DetectionModel: "claude-opus-5-5"));
        InsertFixtureArticle(db);
        var (first, firstAnthropic) = Handler([new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("""{"type":"error","error":{"type":"api_error","message":"fixture"}}""") }],
            [NoResearch, Article]);

        // When an article is analysed
        Assert.False(await Service(db, config, first).AnalyzeOneAsync(1));

        // Then the detection request goes to Anthropic with its model, and every other stage goes to OpenAI
        var openAiFirst = first.Requests.Where(x => x.Uri.Host == "api.openai.com").ToList();
        Assert.Equal(2, openAiFirst.Count);
        Assert.All(openAiFirst, x => Assert.Equal("openai-model", x.Body!["model"]!.GetValue<string>()));
        Assert.Equal("claude-opus-5-5", Assert.Single(firstAnthropic)["model"]!.GetValue<string>());
        Assert.Contains("'anthropic'", AiError(db));
        Assert.DoesNotContain("api.anthropic.com", AiError(db));

        // After the settings change, a retry of the same article keeps that routing
        settings.Save(new AiModelSettings("openai-model", "high"));
        new AnalysisService(new HttpClient(new CapturingHandler(_ => throw new InvalidOperationException())), new SafePublicFetcher(new CapturingHandler(_ => throw new InvalidOperationException())), db, config, NullLogger<AnalysisService>.Instance, settings, AiTestWiring.Runner(first, db, config)).QueueAnalysis(1);
        var (retry, retryAnthropic) = Handler([Stream(CapturedStream("anthropic-stream-detection"))], []);
        Assert.True(await Service(db, config, retry).AnalyzeOneAsync(1), AiError(db));
        Assert.Equal("claude-opus-5-5", Assert.Single(retryAnthropic)["model"]!.GetValue<string>());
        Assert.DoesNotContain(retry.Requests, x => x.Uri.Host == "api.openai.com");
        Assert.Equal("anthropic", db.Query("SELECT provider FROM analysis_responses WHERE article_id=1 AND stage_key='detection-generation'").Single()["provider"]);
    }

    [Fact]
    public async Task An_unparseable_anthropic_article_reply_goes_to_validation_repair()
    {
        // derived from anthropic-stream-detection.json: the first text delta prefixed with "{ broken ".
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("openai-model", "high", ArticleProvider: "anthropic", ArticleModel: "claude-opus-5-5", RepairProvider: "openai", RepairModel: "openai-model"));
        InsertFixtureArticle(db);
        var (handler, anthropic) = Handler([Stream(Broken())], [NoResearch, Article, NoDetections]);

        Assert.True(await Service(db, config, handler).AnalyzeOneAsync(1), AiError(db));

        Assert.Single(anthropic);
        Assert.Equal("completed", db.Query("SELECT status FROM analysis_responses WHERE article_id=1 AND stage_key='article-analysis-validation-repair'").Single()["status"]);
    }

    [Fact]
    public async Task An_unparseable_anthropic_article_reply_is_never_replayed_from_cache_when_repair_fails()
    {
        // derived from anthropic-stream-detection.json: the first text delta prefixed with "{ broken ".
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("openai-model", "high", ArticleProvider: "anthropic", ArticleModel: "claude-opus-5-5", RepairProvider: "openai", RepairModel: "openai-model"));
        InsertFixtureArticle(db);
        var (first, firstAnthropic) = Handler([Stream(Broken())], [NoResearch]);
        Assert.False(await Service(db, config, first).AnalyzeOneAsync(1));
        Assert.Single(firstAnthropic);
        Assert.Equal("failed", db.Query("SELECT status FROM analysis_responses WHERE article_id=1 AND stage_key='article-analysis'").Single()["status"]);

        var (retry, retryAnthropic) = Handler([Stream(Broken())], []);
        db.Execute("UPDATE articles SET ai_status='pending' WHERE id=1");
        Assert.False(await Service(db, config, retry).AnalyzeOneAsync(1));
        Assert.Single(retryAnthropic); // the article stage was asked again, not replayed from the stored reply
    }

    [Theory]
    [InlineData("""{"foo":1}""")]
    [InlineData("I cannot repair this analysis.")]
    public async Task An_article_repair_reply_that_does_not_validate_is_asked_again_on_retry(string repairReply)
    {
        // Given an unparseable Anthropic article reply whose repair completes but does not validate
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("openai-model", "high", ArticleProvider: "anthropic", ArticleModel: "claude-opus-5-5", RepairProvider: "openai", RepairModel: "openai-model"));
        InsertFixtureArticle(db);
        var (first, _) = Handler([Stream(Broken())], [NoResearch, repairReply]);
        Assert.False(await Service(db, config, first).AnalyzeOneAsync(1));
        Assert.Equal("failed", db.Query("SELECT status FROM analysis_responses WHERE article_id=1 AND stage_key='article-analysis-validation-repair'").Single()["status"]);
        var error = AiError(db)!;
        Assert.DoesNotContain("invalid start of a value", error);

        // When the article is retried and the repair now returns a valid analysis
        var (retry, retryAnthropic) = Handler([Stream(Broken())], [Article, NoDetections]);
        db.Execute("UPDATE articles SET ai_status='pending' WHERE id=1");
        var analyzed = await Service(db, config, retry).AnalyzeOneAsync(1);

        // Then both the article stage and its repair were asked again, and the article is analyzed
        Assert.True(analyzed, AiError(db));
        Assert.Single(retryAnthropic);
        Assert.Equal(2, retry.Requests.Count(x => x.Uri.Host != "api.anthropic.com"));
    }

    [Fact]
    public async Task A_detection_repair_reply_that_does_not_validate_is_asked_again_on_retry()
    {
        // Given a detection reply outside the contract whose repair is outside it too
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("openai-model", "high"));
        InsertFixtureArticle(db);
        const string outsideContract = """{"schema_version":"1.1","outcome":"undecided","reason":"r","detections":[],"coverage":[]}""";
        var (first, _) = Handler([], [NoResearch, Article, outsideContract, outsideContract]);
        Assert.False(await Service(db, config, first).AnalyzeOneAsync(1));
        Assert.Equal("failed", db.Query("SELECT status FROM analysis_responses WHERE article_id=1 AND stage_key='detection-generation-validation-repair'").Single()["status"]);

        // When the article is retried
        var (retry, _) = Handler([], [outsideContract, NoDetections]);
        db.Execute("UPDATE articles SET ai_status='pending' WHERE id=1");
        var analyzed = await Service(db, config, retry).AnalyzeOneAsync(1);

        // Then the detection stage and its repair were asked again, not replayed
        Assert.True(analyzed, AiError(db));
        Assert.Equal(2, retry.Requests.Count);
    }

    [Fact]
    public async Task A_stream_that_ends_without_a_stop_reason_is_not_stored_as_a_reply()
    {
        // Given a research stream that ends cleanly halfway, before its stop reason arrives
        using var fixture = Fixture.Create(seedStageArticle: false);
        var events = CapturedStream(ResearchCapture).Split("\n\n", StringSplitOptions.RemoveEmptyEntries);
        var truncated = string.Join("\n\n", events.Take(events.Length / 2)) + "\n\n";
        Assert.DoesNotContain("message_delta", truncated);
        var (handler, _) = Handler([Stream(truncated)], []);

        // When the article is analysed
        await AnalyzeDeniedArticleOnAnthropicAsync(fixture.Database, handler);

        // Then the partial reply is not kept, so a retry asks again, and the error says why
        var row = fixture.Database.Query("SELECT status,result_text FROM analysis_responses WHERE article_id=1 AND stage_key='research'").Single();
        Assert.Equal("failed", row["status"]);
        Assert.Null(row["result_text"]);
        Assert.Contains("no stop reason was received", AiError(fixture.Database));
    }

    [Fact]
    public async Task A_stream_that_breaks_mid_body_records_a_composed_error_without_the_raw_message()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var stream = CapturedStream(ResearchCapture);
        var (handler, _) = Handler([new HttpResponseMessage(HttpStatusCode.OK) { Content = new BreakingContent(Encoding.UTF8.GetBytes(stream[..(stream.Length / 3)])) }], []);

        await AnalyzeDeniedArticleOnAnthropicAsync(fixture.Database, handler);

        var error = AiError(fixture.Database)!;
        Assert.Contains("AI provider 'anthropic' request for stage 'research' failed: the connection was interrupted while reading the response.", error);
        Assert.DoesNotContain("api.anthropic.com", error);
        Assert.DoesNotContain("Connection reset by peer", error);
        Assert.DoesNotContain("api.anthropic.com", fixture.Database.Query("SELECT error FROM analysis_diagnostics").Single()["error"]);
    }

    [Theory]
    [InlineData("none", "low")]
    [InlineData("medium", "medium")]
    [InlineData("high", "high")]
    [InlineData("xhigh", "xhigh")]
    [InlineData("max", "max")]
    [InlineData("", null)]
    public async Task Anthropic_requests_use_the_rewritten_schema_same_named_effort_and_no_thinking_field(string effort, string? expected)
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var (handler, anthropic) = Handler([Stream(CapturedStream("anthropic-stream-detection"))], []);
        var runner = AiTestWiring.Runner(handler, fixture.Database, BothProviders());
        var schema = (JsonObject)typeof(AnalysisService).GetMethod("ResearchSchema", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.Invoke(null, null)!;

        await runner.RunAsync(new AiStageRequest("detection-generation", "anthropic", "claude-opus-5-5", effort.Length == 0 ? null : effort, "Instructions.", "{}") { Schema = schema }, CancellationToken.None);

        var request = Assert.Single(anthropic);
        Assert.Null(request["thinking"]);
        Assert.Equal(expected, request["output_config"]?["effort"]?.GetValue<string>());
        var sent = request["output_config"]!["format"]!["schema"]!;
        Assert.True(JsonNode.DeepEquals(AiStageRunner.AnthropicSchema(schema), sent));
        // The research schema's single-element type list is sent as a plain type
        Assert.Equal("string", sent["properties"]!["related_sources"]!["items"]!["properties"]!["kind"]!["type"]!.GetValue<string>());
    }

    [Fact]
    public void The_anthropic_schema_form_keeps_the_accepted_values()
    {
        var nullableEnum = new JsonObject { ["type"] = new JsonArray("string", "null"), ["enum"] = new JsonArray("a", "b") };
        var rewritten = AiStageRunner.AnthropicSchema(nullableEnum);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse("""{"anyOf":[{"type":"string","enum":["a","b"]},{"type":"null"}]}"""), rewritten));
        var plainNullable = new JsonObject { ["type"] = new JsonArray("string", "null") };
        Assert.True(JsonNode.DeepEquals(plainNullable, AiStageRunner.AnthropicSchema(plainNullable)));
    }

    [Fact]
    public async Task Anthropic_article_stages_send_the_schema_in_the_instructions_without_an_enforced_format()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("openai-model", "high", ArticleProvider: "anthropic", ArticleModel: "claude-opus-5-5", RepairProvider: "anthropic", RepairModel: "claude-opus-5-5"));
        InsertFixtureArticle(db);
        // The detection capture is not a valid article, so the validation-repair stage also runs on Anthropic.
        var (handler, anthropic) = Handler([Stream(CapturedStream("anthropic-stream-detection")), Stream(CapturedStream("anthropic-stream-detection"))], [NoResearch]);

        await Service(db, config, handler).AnalyzeOneAsync(1);

        Assert.Equal(2, anthropic.Count);
        Assert.All(anthropic, request =>
        {
            Assert.Null(request["output_config"]?["format"]);
            Assert.Contains("matches this JSON schema exactly", request["system"]!.ToJsonString());
            Assert.Contains("detection_assessment", request["system"]!.ToJsonString());
        });
        Assert.Equal(["article-analysis", "article-analysis-validation-repair"], db.Query("SELECT stage_key FROM analysis_responses WHERE provider='anthropic' ORDER BY stage_key").Select(x => x["stage_key"]));
    }

    [Fact]
    public async Task A_synchronous_anthropic_stage_runs_under_the_30_minute_limit()
    {
        using var fixture = Fixture.Create();
        var handler = new CapturingHandler(_ => throw new TaskCanceledException("The request was canceled due to the configured timeout."));
        var runner = AiTestWiring.Runner(handler, fixture.Database, BothProviders());

        var error = await Assert.ThrowsAsync<AiProviderException>(() => runner.RunAsync(new AiStageRequest("research", "anthropic", "claude-opus-5-5", "low", "Instructions.", "{}")
        {
            Persistence = new AiStagePersistence(1, 1)
        }, CancellationToken.None));

        Assert.Contains("timed out after 1800 seconds", error.Message);
    }

    [Fact]
    public async Task A_briefing_on_anthropic_parses_the_streamed_reply()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("claude-opus-5-5", "low", Provider: "anthropic"));
        var (handler, anthropic) = Handler([Stream(CapturedStream("anthropic-stream-briefing"))], []);

        var draft = await new AiBriefingWriter(AiTestWiring.Runner(handler, db, config), config, settings, NullLogger<AiBriefingWriter>.Instance).WriteAsync("prompt", [], [], CancellationToken.None);

        Assert.Contains("CVE-2020-2883", draft.Title);
        Assert.False(string.IsNullOrWhiteSpace(draft.ExecutiveSummary));
        var request = Assert.Single(anthropic);
        Assert.Equal(4000, request["max_tokens"]!.GetValue<int>());
        Assert.Contains("executive_summary", request["output_config"]!["format"]!.ToJsonString());
    }

    [Fact]
    public async Task Group_naming_on_anthropic_saves_the_streamed_label()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("claude-opus-5-5", "high", Provider: "anthropic"));
        var now = DateTimeOffset.UtcNow.ToString("O");
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES('Fixture feed','CVE-2026-98765 Acme Gateway security update','https://example.test/a','Acme Gateway has a critical security update.',?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}')", now, now);
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES('Fixture feed','CVE-2026-98765 Acme Gateway mitigation','https://example.test/b','Install the Acme Gateway update to mitigate CVE-2026-98765.',?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}')", now, now);
        var grouping = new ArticleGroupingService(db);
        var candidates = grouping.Build(db.Query("SELECT id,title,url,summary,published_utc,first_seen_utc,is_read,feed_title,ai_status,analysis_json,evidence_verified FROM articles ORDER BY id"), "topics");
        var group = Assert.Single(candidates);
        // derived from anthropic-stream-group-naming.json: the group key "topic:fixture", streamed as "topic:fix" + "ture",
        // replaced with this test's group key.
        var reply = CapturedStream("anthropic-stream-group-naming")
            .Replace("topic:fix", group.Key, StringComparison.Ordinal)
            .Replace("\"text\":\"ture\\\"", "\"text\":\"\\\"", StringComparison.Ordinal);
        Assert.DoesNotContain("ture\\\",\\\"label", reply);
        var (handler, anthropic) = Handler([Stream(reply)], []);

        var named = await new AiArticleGroupNameGenerator(AiTestWiring.Runner(handler, db, config), settings, grouping, NullLogger<AiArticleGroupNameGenerator>.Instance).EnsureNamesAsync(candidates, CancellationToken.None);

        Assert.Equal("Acme Gateway security update and mitigation", Assert.Single(named).GeneratedLabel);
        Assert.Equal("claude-opus-5-5", Assert.Single(anthropic)["model"]!.GetValue<string>());
        // Naming keeps low effort under a high default, because its output cap is small.
        Assert.Equal("low", anthropic[0]["output_config"]?["effort"]?.GetValue<string>());
    }

    [Fact]
    public async Task Screenshot_extraction_on_anthropic_sends_the_image_and_stores_the_transcript()
    {
        using var fixture = Fixture.Create(seedStageArticle: false);
        var db = fixture.Database;
        var config = BothProviders();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("claude-opus-5-5", "low", Provider: "anthropic"));
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status,screenshot_data_url) VALUES('Ad hoc · Screenshot','Social post screenshot','https://screenshot.invalid/example','Submitted for one-off analysis.',?,'pending','data:image/png;base64,iVBORw0KGgo=')", DateTimeOffset.UtcNow.ToString("O"));
        var (handler, anthropic) = Handler([Stream(CapturedStream("anthropic-stream-screenshot-extraction"))], []);

        await Service(db, config, handler).AnalyzeOneAsync(1);

        var image = anthropic[0]["messages"]![0]!["content"]!.AsArray().Single(x => x!["type"]!.GetValue<string>() == "image")!;
        Assert.Equal("iVBORw0KGgo=", image["source"]!["data"]!.GetValue<string>());
        Assert.Equal("completed", db.Query("SELECT status FROM analysis_responses WHERE article_id=1 AND stage_key='screenshot-extraction'").Single()["status"]);
        var stored = db.Query("SELECT title,content_text FROM articles WHERE id=1").Single();
        Assert.StartsWith("DAILY THREAT BRIEFING", stored["content_text"]);
        Assert.Contains("MadApe", stored["title"]);
    }

    private static string Broken()
    {
        var stream = CapturedStream("anthropic-stream-detection");
        const string marker = "\"text\":\"";
        var at = stream.IndexOf("\"text_delta\"", StringComparison.Ordinal);
        var text = stream.IndexOf(marker, at, StringComparison.Ordinal) + marker.Length;
        return stream.Insert(text, "{ broken ");
    }

    /// <summary>Returns the given bytes, then fails as a reset connection would.</summary>
    private sealed class BreakingContent(byte[] prefix) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context)
        {
            await stream.WriteAsync(prefix);
            throw new IOException("Unable to read data from the transport connection (api.anthropic.com:443): Connection reset by peer.");
        }
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new BreakingStream(prefix));
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
    }

    private sealed class BreakingStream(byte[] prefix) : Stream
    {
        private int _position;
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_position >= prefix.Length) throw new IOException("Unable to read data from the transport connection (api.anthropic.com:443): Connection reset by peer.");
            var n = Math.Min(count, prefix.Length - _position);
            Array.Copy(prefix, _position, buffer, offset, n);
            _position += n;
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static void InsertFixtureArticle(AppDatabase db) =>
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,content_text,ai_status) VALUES('Fixture','Fixture','https://example.org/','',?,'Fixture article','pending')", DateTimeOffset.UtcNow.ToString("O"));

    private static string? AiError(AppDatabase db) => db.Query("SELECT ai_error FROM articles WHERE id=1").Single()["ai_error"];

    private static async Task AnalyzeDeniedArticleOnAnthropicAsync(AppDatabase db, CapturingHandler handler)
    {
        var config = BothProviders();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("claude-opus-5-5", "low", Provider: "anthropic"));
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status) VALUES('CISA','CISA Adds Known Exploited Vulnerabilities to Catalog','https://www.cisa.gov/news-events/alerts/2025/01/07/cisa-adds-one-known-exploited-vulnerability-catalog','CISA added one vulnerability.',?,'pending')", DateTimeOffset.UtcNow.ToString("O"));
        var service = new AnalysisService(new HttpClient(new CapturingHandler(_ => throw new InvalidOperationException())),
            new SafePublicFetcher(new CapturingHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden))), db, config,
            NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), AiTestWiring.Runner(handler, db, config));
        await service.AnalyzeOneAsync(1);
    }

    private static AnalysisService Service(AppDatabase db, IConfiguration config, CapturingHandler handler) =>
        new(new HttpClient(new CapturingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"valid":true}}}""") })),
            new SafePublicFetcher(new CapturingHandler(_ => throw new InvalidOperationException("No fetch expected."))),
            db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), AiTestWiring.Runner(handler, db, config));

    private static IConfiguration BothProviders() => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
    {
        ["OpenAI:ApiKey"] = "fixture-openai", ["AI:Providers:Anthropic:ApiKey"] = "fixture-anthropic"
    }).Build();

    /// <summary>Anthropic requests get the queued responses; OpenAI requests get the queued stage outputs; anything left over gets HTTP 500.</summary>
    private static (CapturingHandler Handler, List<JsonNode> AnthropicRequests) Handler(IEnumerable<HttpResponseMessage> anthropic, IEnumerable<string> openAiOutputs)
    {
        var anthropicQueue = new Queue<HttpResponseMessage>(anthropic);
        var openAiQueue = new Queue<string>(openAiOutputs);
        var anthropicRequests = new List<JsonNode>();
        var handler = new CapturingHandler(request =>
        {
            if (request.Uri.Host == "api.anthropic.com")
            {
                anthropicRequests.Add(request.Body!);
                return anthropicQueue.Count > 0 ? anthropicQueue.Dequeue() : Failure();
            }
            if (openAiQueue.Count == 0) return Failure();
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(new { id = "resp_fixture", status = "completed", model = "openai-model", output = new[] { new { type = "message", role = "assistant", content = new[] { new { type = "output_text", text = openAiQueue.Dequeue() } } } } }), Encoding.UTF8, "application/json") };
        });
        return (handler, anthropicRequests);
        static HttpResponseMessage Failure() => new(HttpStatusCode.InternalServerError) { Content = new StringContent("""{"error":{"message":"no fixture"}}""") };
    }

    private static string CapturedStream(string name)
    {
        using var capture = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "ProviderCaptures", name + ".json")));
        return capture.RootElement.GetProperty("body").GetString()!;
    }

    private static HttpResponseMessage Stream(string sse) => new(HttpStatusCode.OK) { Content = new StringContent(sse, Encoding.UTF8, "text/event-stream") };

    /// <summary>Drops the events of content blocks 0 and 1 (the search call and its results) and renumbers the remaining block.</summary>
    private static string WithoutSearchBlocks(string sse)
    {
        var kept = new List<string>();
        foreach (var block in sse.Split("\n\n", StringSplitOptions.RemoveEmptyEntries))
        {
            var data = block.Split('\n').FirstOrDefault(line => line.StartsWith("data: ", StringComparison.Ordinal));
            if (data is not null && JsonNode.Parse(data[6..]) is JsonObject evt && evt["index"] is JsonValue index)
            {
                var value = index.GetValue<int>();
                if (value < 2) continue;
                evt["index"] = value - 2;
                kept.Add(block.Replace(data, "data: " + evt.ToJsonString(), StringComparison.Ordinal));
                continue;
            }
            kept.Add(block);
        }
        var result = string.Join("\n\n", kept) + "\n\n";
        Assert.DoesNotContain("web_search_tool_result", result);
        return result;
    }
}
