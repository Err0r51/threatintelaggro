using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

public sealed class ReviewFixesTests
{
    [Fact]
    public async Task Inbox_groups_count_toward_ResultCount_preloads_detection_counts_and_escapes_like_wildcards()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow.ToString("O");

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json) VALUES(?,?,?,?,?,?,?,?,?)",
            "Feed A", "CVE-2026-99001 100%_literal exploit", "https://example.test/a", "Summary A", now, now, "analyzed", 1, "{}");
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json) VALUES(?,?,?,?,?,?,?,?,?)",
            "Feed B", "CVE-2026-99001 follow-up", "https://example.test/b", "Summary B", now, now, "analyzed", 1, "{}");
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json) VALUES(?,?,?,?,?,?,?,?,?)",
            "Feed C", "100abcXliteral unrelated", "https://example.test/c", "Summary C", now, now, "analyzed", 1, "{}");

        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,kql,guid,created_utc,updated_utc) VALUES(1,'k1','D1','DeviceEvents','g1',?,?)", now, now);
        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,kql,guid,created_utc,updated_utc) VALUES(1,'k2','D2','DeviceEvents','g2',?,?)", now, now);

        var grouping = new ArticleGroupingService(db);
        grouping.Reconcile();

        var groupedPage = new InboxModel(db, null!, grouping) { State = "all", GroupView = "topics", Search = "CVE-2026-99001" };
        await groupedPage.OnGetAsync();

        Assert.Empty(groupedPage.Articles);
        Assert.Single(groupedPage.ArticleGroups);
        Assert.Equal(1, groupedPage.ResultCount);
        Assert.Equal(2, groupedPage.DetectionCount("1"));
        Assert.Equal(0, groupedPage.DetectionCount("2"));

        var likePage = new InboxModel(db, null!, grouping) { State = "all", GroupView = "articles", Search = "100%_literal" };
        await likePage.OnGetAsync();

        var matched = Assert.Single(likePage.Articles);
        Assert.Equal("1", matched["id"]);
    }

    [Fact]
    public void ThreatGraphBuilder_excludes_archived_detections()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow.ToString("O");
        const string analysis = """
            {
              "schema_version":"1.2","language":"en","category":"Time-Critical Threat","category_rationale":"Active.",
              "summary":{"headline":"H","overview":"O","key_findings":[],"evidence":[]},
              "iocs":[],"references":[],"mitre_mappings":[],"industries":[],"threat_actors":[],"vendors":[],"products":[],
              "malware":[],"campaigns":[],"vulnerabilities":[],"targeted_countries":[],
              "detection_assessment":{"potential":"sufficient","reason":"OK","evidence":[]},
              "coverage":{"limitations":[],"uninspected_source_ids":[],"conflicting_claims":[]}
            }
            """;

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json,category) VALUES(?,?,?,?,?,?,?,?,?,?)",
            "Unit 42", "Active vs archived detection report", "https://example.test/det", "S", now, now, "analyzed", 1, analysis, ArticleCategories.TimeCritical);
        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,description,kql,mitre_json,playbook_json,archived,guid,created_utc,updated_utc) VALUES(1,'active','Active rule','Desc','DnsEvents',?,?,0,'g-active',?,?)",
            """[{"name":"T1190"}]""", """{"response_options":["Isolate host"]}""", now, now);
        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,description,kql,mitre_json,playbook_json,archived,guid,created_utc,updated_utc) VALUES(1,'archived','Archived rule','Desc','DnsEvents',?,?,1,'g-archived',?,?)",
            """[{"name":"T1059"}]""", """{"response_options":["Archived recommendation"]}""", now, now);

        var graph = ThreatGraphBuilder.Build(db, new ThreatGraphQuery("recent", null, null, null, null, 30, false, new HashSet<string>(), false));

        Assert.Contains(graph.Nodes, n => n.Type == "detection" && n.Label == "Active rule");
        Assert.DoesNotContain(graph.Nodes, n => n.Type == "detection" && n.Label == "Archived rule");
        Assert.DoesNotContain(graph.Nodes, n => n.Type == "recommendation" && n.Label == "Archived recommendation");
    }

    [Fact]
    public async Task Feeds_edit_preserves_last_checked_unless_url_or_route_changes_and_escapes_like_search()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var checkedAt = "2026-12-01T10:00:00Z";
        db.Execute("INSERT INTO feeds(title,url,interval_hours,enabled,ioc_auto_approve,fetch_route,last_checked_utc,created_utc) VALUES(?,?,?,?,?,?,?,?)",
            "Feed 50%_test", "https://feeds.example.test/50_pct.xml", 6, 1, 0, "default", checkedAt, checkedAt);
        db.Execute("INSERT INTO feeds(title,url,interval_hours,enabled,ioc_auto_approve,fetch_route,last_checked_utc,created_utc) VALUES(?,?,?,?,?,?,?,?)",
            "Feed 50abcXtest", "https://feeds.example.test/other.xml", 6, 1, 0, "default", checkedAt, checkedAt);

        using var fetcher = new SafePublicFetcher();
        var page = new FeedsModel(db, new FeedReader(fetcher, db, NullLogger<FeedReader>.Instance));

        await page.OnPostEditAsync(1, "Feed 50%_renamed", 12, "https://feeds.example.test/50_pct.xml", true, default, "default");
        Assert.Equal(checkedAt, db.Query("SELECT last_checked_utc FROM feeds WHERE id=1").Single()["last_checked_utc"]);

        await page.OnPostEditAsync(1, "Feed 50%_renamed", 12, "https://feeds.example.test/50_pct.xml", true, default, "direct");
        Assert.Null(db.Query("SELECT last_checked_utc FROM feeds WHERE id=1").Single()["last_checked_utc"]);

        page.Search = "50%_";
        page.OnGet();
        var found = Assert.Single(page.Feeds);
        Assert.Equal("1", found["id"]);
    }

    [Fact]
    public void Razor_pages_and_css_contain_reviewed_markup_and_responsive_fixes()
    {
        var root = FindRepoRoot();
        var iocs = File.ReadAllText(Path.Combine(root, "src/ThreatIntelAggro/Pages/Iocs.cshtml"));
        Assert.DoesNotContain("<><span>API:", iocs, StringComparison.Ordinal);
        Assert.DoesNotContain("</span></>", iocs, StringComparison.Ordinal);

        var settings = File.ReadAllText(Path.Combine(root, "src/ThreatIntelAggro/Pages/Settings.cshtml"));
        Assert.Contains("value=\"xhigh\"", settings, StringComparison.Ordinal);
        Assert.Contains("value=\"max\"", settings, StringComparison.Ordinal);

        var detections = File.ReadAllText(Path.Combine(root, "src/ThreatIntelAggro/Pages/Detections.cshtml"));
        Assert.Contains("rel=\"noopener noreferrer\"", detections, StringComparison.Ordinal);
        Assert.DoesNotContain("<span class=\"section-index\" aria-hidden=\"true\"></span>", detections, StringComparison.Ordinal);

        var detail = File.ReadAllText(Path.Combine(root, "src/ThreatIntelAggro/Pages/BriefingDetail.cshtml"));
        Assert.Contains("handler=Markdown", detail, StringComparison.Ordinal);
        Assert.Contains("handler=Pdf", detail, StringComparison.Ordinal);

        var graph = File.ReadAllText(Path.Combine(root, "src/ThreatIntelAggro/Pages/Graph.cshtml"));
        Assert.Contains("name=\"handler\" value=\"ExportData\"", graph, StringComparison.Ordinal);

        var css = File.ReadAllText(Path.Combine(root, "src/ThreatIntelAggro/wwwroot/css/site.css"));
        Assert.Contains("@media (max-width:650px) { .ioc-expiry-form", css, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "src/ThreatIntelAggro/ThreatIntelAggro.csproj")))
                return dir.FullName;
        throw new DirectoryNotFoundException("Could not locate repository root.");
    }

    private sealed class DatabaseFixture : IDisposable
    {
        private readonly string _directory;
        public AppDatabase Database { get; }
        private DatabaseFixture(string directory, AppDatabase database) { _directory = directory; Database = database; }

        public static DatabaseFixture Create()
        {
            var directory = Path.Combine(Path.GetTempPath(), "AggroReviewFixesTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            var database = new AppDatabase(environment, directory);
            database.Initialize();
            return new DatabaseFixture(directory, database);
        }

        public void Dispose()
        {
            Database.Dispose();
            if (Directory.Exists(_directory)) Directory.Delete(_directory, true);
        }
    }
}
