using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

public sealed class FeatureEnhancementsTests
{
    [Fact]
    public void Detections_filters_by_severity_status_validation_and_search_and_preserves_query_on_redirect()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow.ToString("O");
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status) VALUES(?,?,?,?,?,?,?)",
            "Unit 42", "Alpha Incident", "https://example.test/1", "S1", now, now, "analyzed");
        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,description,severity,kql,status,validation_state,guid,created_utc,updated_utc) VALUES(1,'k1','High Shell Hunt','Desc 1','high','DeviceProcessEvents | where FileName == \"sh\"','accepted','valid','g1',?,?)", now, now);
        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,description,severity,kql,status,validation_state,guid,created_utc,updated_utc) VALUES(1,'k2','Low DNS Hunt','Desc 2','low','DnsEvents | take 5','new','invalid','g2',?,?)", now, now);

        var page = new DetectionsModel(db) { Severity = "high", ReviewStatus = "accepted", ValidationState = "valid", Search = "DeviceProcessEvents" };
        page.OnGet();
        var item = Assert.Single(page.Items);
        Assert.Equal("High Shell Hunt", item["alert_title"]);

        var redirect = Assert.IsType<RedirectToPageResult>(page.OnPostArchive(1, "active"));
        Assert.Equal("high", redirect.RouteValues!["severity"]);
        Assert.Equal("accepted", redirect.RouteValues!["reviewStatus"]);
        Assert.Equal("valid", redirect.RouteValues!["validationState"]);
        Assert.Equal("DeviceProcessEvents", redirect.RouteValues!["search"]);
    }

    [Fact]
    public void Iocs_unapprove_exclude_and_defang_work_safely()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow.ToString("O");
        const string analysis = """
            {
              "iocs": [
                {"type":"url","value":"https://bad-c2.example.org/payload","role":"malicious","context":"C2 URL","confidence":"high","basis":"source_reported"},
                {"type":"sha256","value":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","role":"malicious","context":"Hash","confidence":"high","basis":"source_reported"},
                {"type":"file_name","value":"dropper.exe","role":"suspicious","context":"Dropper","confidence":"medium","basis":"source_reported"}
              ],
              "vendors":[],"industries":[],"mitre_mappings":[]
            }
            """;
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES(?,?,?,?,?,?,?,?)",
            "Unit 42", "IOC Article", "https://example.test/ioc", "S", now, now, "analyzed", analysis);
        IocIndex.Approve(db, 1, "url", "https://bad-c2.example.org/payload");

        var page = new IocsModel(db) { Days = 30 };
        page.OnGet();
        var urlRecord = Assert.Single(page.Records, r => r.Type == "url");
        var hashRecord = Assert.Single(page.Records, r => r.Type == "sha256");
        var fileRecord = Assert.Single(page.Records, r => r.Type == "file_name");

        Assert.True(urlRecord.Approved);
        Assert.Equal("hxxps://bad-c2[.]example[.]org/payload", page.DefangedValue(urlRecord));
        Assert.Equal("bad-c2.example.org", page.ExclusionCandidate(urlRecord));
        Assert.Null(page.ExclusionCandidate(hashRecord));
        Assert.Null(page.ExclusionCandidate(fileRecord));

        page.OnPostUnapprove(1, "url", "https://bad-c2.example.org/payload");
        Assert.Empty(db.Query("SELECT 1 FROM ioc_approvals WHERE article_id=1"));

        page.OnPostExclude("bad-c2.example.org");
        page.OnGet();
        Assert.DoesNotContain(page.Records, r => r.Type == "url");
        Assert.IsType<BadRequestObjectResult>(page.OnPostExclude("not valid!"));
    }

    [Fact]
    public void ArticleFacetCache_caches_facets_and_invalidates_when_articles_change()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var cache = new ArticleFacetCache(db);
        var now = DateTimeOffset.UtcNow.ToString("O");

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES(?,?,?,?,?,?,?,?)",
            "Feed", "One", "https://example.test/1", "S", now, now, "analyzed", """{"vendors":[{"name":"VendorOne"}],"industries":[],"products":[],"mitre_mappings":[],"threat_actors":[]}""");
        var first = cache.GetFacets();
        Assert.Equal(["VendorOne"], first["vendors"]);
        Assert.Same(first, cache.GetFacets());

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json) VALUES(?,?,?,?,?,?,?,?)",
            "Feed", "Two", "https://example.test/2", "S", now, now, "analyzed", """{"vendors":[{"name":"VendorTwo"}],"industries":[],"products":[],"mitre_mappings":[],"threat_actors":[]}""");
        var updated = cache.GetFacets();
        Assert.NotSame(first, updated);
        Assert.Equal(["VendorOne", "VendorTwo"], updated["vendors"]);
    }

    [Fact]
    public async Task Feeds_refresh_all_refreshes_enabled_feeds_only()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow.ToString("O");
        db.Execute("INSERT INTO feeds(title,url,enabled,created_utc) VALUES(?,?,1,?)", "Enabled Feed", "https://enabled.example/rss", now);
        db.Execute("INSERT INTO feeds(title,url,enabled,created_utc) VALUES(?,?,0,?)", "Paused Feed", "https://paused.example/rss", now);

        var requestedUrls = new List<string>();
        using var fetcher = new SafePublicFetcher(new StaticHttpHandler(req =>
        {
            requestedUrls.Add(req.RequestUri!.AbsoluteUri);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<rss><channel><title>Feed</title></channel></rss>") };
        }));
        var page = new FeedsModel(db, new FeedReader(fetcher, db, NullLogger<FeedReader>.Instance));
        await page.OnPostRefreshAllAsync(CancellationToken.None);

        var url = Assert.Single(requestedUrls);
        Assert.Equal("https://enabled.example/rss", url);
        Assert.Contains("Refreshed 1 feed", page.Notice);
    }

    [Fact]
    public void BackupManager_summary_and_Settings_CreateBackup_report_snapshots()
    {
        using var fixture = DatabaseFixture.Create();
        var settings = fixture.CreateSettingsModel();
        settings.OnGet();
        Assert.NotNull(settings.BackupInfo);
        Assert.Equal(0, settings.BackupInfo!.Count);

        settings.OnPostCreateBackup();
        Assert.Contains("Database backup created:", settings.Notice);
        settings.OnGet();
        Assert.Equal(1, settings.BackupInfo!.Count);
        Assert.NotNull(settings.BackupInfo.LatestUtc);
    }

    [Fact]
    public void Graph_view_and_Inbox_view_contain_drilldown_and_toolbar_enhancements()
    {
        var root = FindRepoRoot();
        var graph = File.ReadAllText(Path.Combine(root, "src/ThreatIntelAggro/Pages/Graph.cshtml"));
        Assert.Contains("data-inspector-actions", graph, StringComparison.Ordinal);
        Assert.Contains("data-jump-node", graph, StringComparison.Ordinal);

        var inbox = File.ReadAllText(Path.Combine(root, "src/ThreatIntelAggro/Pages/Inbox.cshtml"));
        Assert.Contains("data-clear-filters", inbox, StringComparison.Ordinal);
        Assert.Contains("data-groups-toggle=\"open\"", inbox, StringComparison.Ordinal);
        Assert.Contains("analysis-error-details", inbox, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "src/ThreatIntelAggro/ThreatIntelAggro.csproj")))
                return dir.FullName;
        throw new DirectoryNotFoundException("Could not locate repository root.");
    }

    private sealed class StaticHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    private sealed class EmptyWriter : IBriefingWriter
    {
        public Task<BriefingDraft> WriteAsync(string prompt, IReadOnlyList<BriefingArticle> articles, IReadOnlyList<Dictionary<string, string?>> detections, CancellationToken ct)
            => Task.FromResult(new BriefingDraft("", "", "", ""));
    }

    private sealed class DatabaseFixture : IDisposable
    {
        private readonly string _directory;
        public AppDatabase Database { get; }
        public BackupManager Backups { get; }
        private DatabaseFixture(string directory, AppDatabase database, BackupManager backups)
        {
            _directory = directory;
            Database = database;
            Backups = backups;
        }

        public static DatabaseFixture Create()
        {
            var directory = Path.Combine(Path.GetTempPath(), "AggroFeatureTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var prevDir = Environment.GetEnvironmentVariable("AGGRO_DATA_DIR");
            Environment.SetEnvironmentVariable("AGGRO_DATA_DIR", directory);
            try
            {
                var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
                var database = new AppDatabase(environment, directory);
                database.Initialize();
                var backups = new BackupManager(database, environment);
                return new DatabaseFixture(directory, database, backups);
            }
            finally
            {
                Environment.SetEnvironmentVariable("AGGRO_DATA_DIR", prevDir);
            }
        }

        public SettingsModel CreateSettingsModel()
        {
            using var services = new ServiceCollection().AddHttpClient().BuildServiceProvider();
            var configuration = new ConfigurationBuilder().Build();
            return new SettingsModel(Database, new AiModelSettingsService(Database, configuration),
                new AiProviderRegistry(configuration, services.GetRequiredService<IHttpClientFactory>()),
                new BriefingService(Database, new EmptyWriter()), null, Backups, services.GetRequiredService<IHttpClientFactory>(), configuration);
        }

        public void Dispose()
        {
            Database.Dispose();
            if (Directory.Exists(_directory)) Directory.Delete(_directory, true);
        }
    }
}
