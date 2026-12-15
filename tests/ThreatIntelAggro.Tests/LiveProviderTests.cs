using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace ThreatIntelAggro.Tests;

/// <summary>Runs only when the named environment variable points at a key file; otherwise the test is skipped. Live checks spend real credit, so they never run by default.</summary>
public sealed class LiveFactAttribute : FactAttribute
{
    public LiveFactAttribute(string keyFileVariable)
    {
        var path = Environment.GetEnvironmentVariable(keyFileVariable);
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) Skip = $"Live provider check: set {keyFileVariable} to a file holding the API key to run it.";
    }
}

[Collection("Database checks")]
public sealed class LiveProviderTests
{
    private const string Url = "https://www.cisa.gov/news-events/alerts/2025/01/07/cisa-adds-one-known-exploited-vulnerability-catalog";
    private const string Body = "CISA Adds One Known Exploited Vulnerability to Catalog. Release Date January 07, 2025. CISA has added one new vulnerability to its Known Exploited Vulnerabilities (KEV) Catalog, based on evidence of active exploitation. CVE-2020-2883 Oracle WebLogic Server Unspecified Vulnerability. These types of vulnerabilities are frequent attack vectors for malicious cyber actors and pose significant risks to the federal enterprise. Binding Operational Directive (BOD) 22-01: Reducing the Significant Risk of Known Exploited Vulnerabilities established the Known Exploited Vulnerabilities Catalog as a living list of known Common Vulnerabilities and Exposures (CVEs) that carry significant risk to the federal enterprise. BOD 22-01 requires Federal Civilian Executive Branch (FCEB) agencies to remediate identified vulnerabilities by the due date to protect FCEB networks against active threats.";

    [LiveFact("AGGRO_LIVE_OPENAI_KEY_FILE")]
    public async Task Live_openai_analysis_end_to_end_survives_a_discarded_instance_without_resubmitting()
    {
        // Given a real OpenAI key and an isolated local database holding one representative article
        var directory = Path.Combine(Path.GetTempPath(), "AggroLiveTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            using var db = new AppDatabase(environment, directory);
            db.Initialize();
            var key = File.ReadAllText(Environment.GetEnvironmentVariable("AGGRO_LIVE_OPENAI_KEY_FILE")!).Trim();
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = key }).Build();
            db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,content_text,ai_status) VALUES(?,?,?,?,?,?,'pending')",
                "CISA Alerts", "CISA Adds One Known Exploited Vulnerability to Catalog", Url, "CISA added one vulnerability to the KEV catalog.", DateTimeOffset.UtcNow.ToString("O"), Body);
            new AiModelSettingsService(db, config).Save(new AiModelSettings("gpt-6-luna", "low"));
            var posts = new List<string>();

            // When analysis runs, the instance is discarded during the first stage, and a new instance is started
            using var discard = new CancellationTokenSource();
            var firstRun = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Service(db, config, posts, () => discard.CancelAfter(TimeSpan.FromSeconds(1))).AnalyzeOneAsync(1, discard.Token));
            Assert.NotNull(firstRun);
            Assert.Single(posts);
            var interrupted = db.Query("SELECT stage_key,status,resume_handle FROM analysis_responses WHERE article_id=1").Single();
            Assert.False(string.IsNullOrWhiteSpace(interrupted["resume_handle"]));
            db.Initialize(); // a restart returns 'analyzing' articles to 'pending'
            var completed = await Service(db, config, posts, null).AnalyzeOneAsync(1);

            // Then the article is analyzed, research citations are stored, every stage row has a model and token counts,
            // and each stage was POSTed exactly once
            var article = db.Query("SELECT ai_status,ai_error FROM articles WHERE id=1").Single();
            Assert.True(completed, article["ai_error"]);
            Assert.Equal("analyzed", article["ai_status"]);
            var rows = db.Query("SELECT stage_key,status,actual_model,input_tokens,output_tokens,search_citations_json FROM analysis_responses WHERE article_id=1");
            Assert.NotEqual("[]", rows.Single(x => x["stage_key"] == "research")["search_citations_json"]);
            Assert.All(rows, row =>
            {
                Assert.Equal("completed", row["status"]);
                Assert.False(string.IsNullOrWhiteSpace(row["actual_model"]), row["stage_key"]);
                Assert.True(long.Parse(row["input_tokens"]!) > 0 && long.Parse(row["output_tokens"]!) > 0, row["stage_key"]);
            });
            Assert.Equal(rows.Count, posts.Count);
            Console.WriteLine($"OpenAI live: {rows.Count} stages, {posts.Count} POSTs: " + string.Join("; ", rows.Select(x => $"{x["stage_key"]} model={x["actual_model"]} in={x["input_tokens"]} out={x["output_tokens"]}")));
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, true);
        }
    }

    [LiveFact("AGGRO_LIVE_ANTHROPIC_KEY_FILE")]
    public async Task Live_anthropic_on_every_stage_analyzes_a_normally_fetched_article()
    {
        // Given a real Anthropic key with every stage on Anthropic, and an isolated local database
        var directory = Path.Combine(Path.GetTempPath(), "AggroLiveTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            using var db = new AppDatabase(environment, directory);
            db.Initialize();
            var key = File.ReadAllText(Environment.GetEnvironmentVariable("AGGRO_LIVE_ANTHROPIC_KEY_FILE")!).Trim();
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["AI:Providers:Anthropic:ApiKey"] = key }).Build();
            new AiModelSettingsService(db, config).Save(new AiModelSettings("claude-opus-5-5", "low", Provider: "anthropic"));
            db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status) VALUES(?,?,?,?,?,'pending')",
                "CISA Alerts", "CISA Adds One Vulnerability to the KEV Catalog", "https://www.cisa.gov/news-events/alerts/2025/01/08/cisa-adds-one-vulnerability-kev-catalog",
                "CISA added one vulnerability to its Known Exploited Vulnerabilities catalog.", DateTimeOffset.UtcNow.ToString("O"));
            var registry = new AiProviderRegistry(config, new CountingFactory([], null));
            var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(90) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("ThreatIntelAggro/0.1 (+self-hosted research console)");
            var service = new AnalysisService(http, new SafePublicFetcher(), db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), new AiStageRunner(registry, db, NullLogger<AiStageRunner>.Instance));

            // When the normally fetched article is analysed
            var analyzed = await service.AnalyzeOneAsync(1);

            // Then it reaches analyzed, with citations stored and evidence validation applied
            var article = db.Query("SELECT ai_status,ai_error,content_text,evidence_verified,analysis_json FROM articles WHERE id=1").Single();
            Assert.True(analyzed, article["ai_error"]);
            Assert.Equal("analyzed", article["ai_status"]);
            Assert.False(string.IsNullOrWhiteSpace(article["content_text"]));
            Assert.Equal("1", article["evidence_verified"]);
            var rows = db.Query("SELECT stage_key,status,provider,actual_model,input_tokens,output_tokens,search_citations_json FROM analysis_responses WHERE article_id=1");
            Assert.All(rows, row => Assert.Equal("anthropic", row["provider"]));
            Assert.NotEqual("[]", rows.Single(x => x["stage_key"] == "research")["search_citations_json"]);
            Assert.True(db.ScalarInt("SELECT COUNT(*) FROM source_snapshots WHERE article_id=1") > 0);
            Console.WriteLine("Anthropic live: " + string.Join("; ", rows.Select(x => $"{x["stage_key"]} {x["status"]} model={x["actual_model"]} in={x["input_tokens"]} out={x["output_tokens"]}")) + $"; research citations={rows.Single(x => x["stage_key"] == "research")["search_citations_json"]!.Length} chars");
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, true);
        }
    }

    [LiveFact("AGGRO_LIVE_ANTHROPIC_KEY_FILE")]
    public async Task Live_anthropic_accepts_the_evidence_repair_and_kql_repair_schemas()
    {
        var directory = Path.Combine(Path.GetTempPath(), "AggroLiveTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            using var db = new AppDatabase(environment, directory);
            db.Initialize();
            var key = File.ReadAllText(Environment.GetEnvironmentVariable("AGGRO_LIVE_ANTHROPIC_KEY_FILE")!).Trim();
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["AI:Providers:Anthropic:ApiKey"] = key }).Build();
            var runner = new AiStageRunner(new AiProviderRegistry(config, AiTestWiring.LiveClientFactory()), db, NullLogger<AiStageRunner>.Instance);
            var evidenceSchema = (JsonObject)typeof(AnalysisService).GetMethod("EvidenceRepairSchema", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.Invoke(null, null)!;
            // The KQL repair schema as AnalysisService builds it inline.
            var kqlSchema = JsonNode.Parse("""{"type":"object","additionalProperties":false,"required":["kql"],"properties":{"kql":{"type":"string"}}}""")!.AsObject();

            var evidence = await runner.RunAsync(new AiStageRequest("article-analysis-evidence-repair", "anthropic", "claude-opus-5-5", "low",
                "Correct only the evidence excerpt citations listed in mismatches. For each, copy an exact contiguous substring from the supplied source content. Keep the same source_id and path. Return only JSON matching the corrections schema.",
                """{"mismatches":[{"path":"summary.evidence[0]","source_id":"src_article","excerpt":"CISA adds two vulnerabilities"}],"sources":[{"id":"src_article","content":"CISA has added one new vulnerability to its Known Exploited Vulnerabilities Catalog, based on evidence of active exploitation."}]}""")
            { Schema = evidenceSchema, SchemaName = "evidence_corrections" }, CancellationToken.None);
            var kql = await runner.RunAsync(new AiStageRequest("kql-repair-0", "anthropic", "claude-opus-5-5", "low",
                "Repair this Microsoft Defender XDR / Sentinel unified KQL query using the static validation diagnostics. Keep the detection intent and only change what is needed for valid KQL. Return only the corrected query in the required JSON object.",
                """{"query":"DeviceProcessEvents | wher FileName == 'evil.exe'","diagnostics":[{"message":"Unknown operator 'wher'"}]}""")
            { Schema = kqlSchema, SchemaName = "kql_repair" }, CancellationToken.None);

            using var corrections = JsonDocument.Parse(evidence.Text);
            Assert.Equal(JsonValueKind.Array, corrections.RootElement.GetProperty("corrections").ValueKind);
            using var repaired = JsonDocument.Parse(kql.Text);
            Assert.Contains("where", repaired.RootElement.GetProperty("kql").GetString());
            Console.WriteLine($"Anthropic live repairs: evidence={evidence.Text} kql={kql.Text}");
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, true);
        }
    }

    private static AnalysisService Service(AppDatabase db, IConfiguration config, List<string> posts, Action? afterFirstPost)
    {
        var registry = new AiProviderRegistry(config, new CountingFactory(posts, afterFirstPost));
        var runner = new AiStageRunner(registry, db, NullLogger<AiStageRunner>.Instance);
        var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(90) };
        return new AnalysisService(http, new SafePublicFetcher(), db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), runner);
    }

    private sealed class CountingFactory(List<string> posts, Action? afterFirstPost) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new CountingHandler(posts, afterFirstPost) { InnerHandler = new SocketsHttpHandler() }) { Timeout = Timeout.InfiniteTimeSpan };
    }

    private sealed class CountingHandler(List<string> posts, Action? afterFirstPost) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = await base.SendAsync(request, cancellationToken);
            if (request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath.EndsWith("/responses", StringComparison.Ordinal))
            {
                lock (posts) posts.Add(request.RequestUri.AbsolutePath);
                if (posts.Count == 1) afterFirstPost?.Invoke();
            }
            return response;
        }
    }
}
