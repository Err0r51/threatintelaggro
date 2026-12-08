using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

public sealed class InboxGroupPresentationTests
{
    [Fact]
    public async Task Primary_placement_prevents_accidental_singletons_and_exposes_related_topic_links()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow;

        // Roundup covers CVE-2026-10001 and CVE-2026-20002.
        // CVE-2026-10001 has 3 members (stronger tie-breaker by size); CVE-2026-20002 has 2 members (roundup + standalone).
        var roundup = InsertArticle(db, "CVE-2026-10001 and CVE-2026-20002 weekly briefing", "Covers both CVEs.", "https://example.test/roundup", now);
        var cve1A = InsertArticle(db, "CVE-2026-10001 patch advisory", "Advisory for CVE-2026-10001.", "https://example.test/cve1-a", now.AddMinutes(-1));
        var cve1B = InsertArticle(db, "CVE-2026-10001 exploit analysis", "Analysis of CVE-2026-10001.", "https://example.test/cve1-b", now.AddMinutes(-2));
        var cve2Standalone = InsertArticle(db, "CVE-2026-20002 mitigation guide", "Mitigation for CVE-2026-20002.", "https://example.test/cve2-a", now.AddMinutes(-3));

        new ArticleGroupingService(db).Reconcile();
        var page = new InboxModel(db, null!, new ArticleGroupingService(db)) { State = "all", GroupView = "topics" };
        await page.OnGetAsync();

        // CVE-2026-10001 owns the roundup + cve1A + cve1B; CVE-2026-20002 must not render as an accidental 1-article card.
        var card = Assert.Single(page.ArticleGroups);
        Assert.Equal("topic:cve:CVE-2026-10001", card.Group.Key);
        Assert.Equal(3, card.MatchingMembers.Count);
        Assert.Equal(3, card.TotalMatchingCount);

        var ungrouped = Assert.Single(page.Articles);
        Assert.Equal(cve2Standalone.ToString(), ungrouped["id"]);

        var roundupLinks = Assert.Single(page.RelatedTopicsByArticleId[roundup.ToString()]);
        Assert.Equal("topic:cve:CVE-2026-20002", roundupLinks.GroupKey);
        Assert.Equal(2, roundupLinks.TotalMembers);
        Assert.False(roundupLinks.DisplayedOnPage);

        var standaloneLinks = Assert.Single(page.RelatedTopicsByArticleId[cve2Standalone.ToString()]);
        Assert.Equal("topic:cve:CVE-2026-20002", standaloneLinks.GroupKey);
        Assert.Equal(2, standaloneLinks.TotalMembers);
        Assert.False(standaloneLinks.DisplayedOnPage);
    }

    [Fact]
    public async Task Primary_placement_ranks_cve_over_campaign_and_keeps_stability_under_filters()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow;

        // Campaign has 3 articles; CVE-2026-30003 has 2 articles. CVE tier outranks campaign tier.
        var overlap = InsertVerifiedCampaignArticle(db, "CVE-2026-30003 active exploitation", "https://example.test/overlap", now, "Operation Amber");
        var cveOther = InsertArticle(db, "CVE-2026-30003 vendor bulletin", "Details on CVE-2026-30003.", "https://example.test/cve-other", now.AddMinutes(-1));
        var campA = InsertVerifiedCampaignArticle(db, "Operation Amber phase one", "https://example.test/camp-a", now.AddMinutes(-2), "Operation Amber");
        var campB = InsertVerifiedCampaignArticle(db, "Operation Amber phase two", "https://example.test/camp-b", now.AddMinutes(-3), "Operation Amber");

        new ArticleGroupingService(db).Reconcile();
        var page = new InboxModel(db, null!, new ArticleGroupingService(db)) { State = "all", GroupView = "topics" };
        await page.OnGetAsync();

        Assert.Equal(2, page.ArticleGroups.Count);
        var campaignCard = Assert.Single(page.ArticleGroups, g => g.Group.Key.StartsWith("topic:campaign:", StringComparison.Ordinal));
        var cveCard = Assert.Single(page.ArticleGroups, g => g.Group.Key == "topic:cve:CVE-2026-30003");
        Assert.Equal(2, cveCard.MatchingMembers.Count);
        Assert.Equal(2, campaignCard.MatchingMembers.Count);
        Assert.Equal(3, campaignCard.TotalMatchingCount);

        var overlapLink = Assert.Single(page.RelatedTopicsByArticleId[overlap.ToString()]);
        Assert.Equal(campaignCard.Group.Key, overlapLink.GroupKey);
        Assert.True(overlapLink.DisplayedOnPage);

        // Filtering out cveOther still keeps overlap assigned to CVE-2026-30003 rather than flipping it into Operation Amber.
        var filtered = new InboxModel(db, null!, new ArticleGroupingService(db)) { State = "all", GroupView = "topics", Search = "Operation" };
        await filtered.OnGetAsync();
        // When Search="Operation", overlap doesn't match "Operation" (title is CVE-2026-30003...), only campA & campB match.
        var filteredOnlyCamp = Assert.Single(filtered.ArticleGroups);
        Assert.Equal(campaignCard.Group.Key, filteredOnlyCamp.Group.Key);

        // Now mark cveOther read and filter unread: overlap stays in CVE-2026-30003 as a legitimate 1-of-2 filter singleton!
        db.SetArticleReadState(cveOther, true);
        var unreadPage = new InboxModel(db, null!, new ArticleGroupingService(db)) { State = "unread", GroupView = "topics" };
        await unreadPage.OnGetAsync();
        var unreadCve = Assert.Single(unreadPage.ArticleGroups, g => g.Group.Key == "topic:cve:CVE-2026-30003");
        Assert.Single(unreadCve.MatchingMembers);
        Assert.Equal(overlap.ToString(), unreadCve.MatchingMembers[0]["id"]);
        Assert.Equal(2, unreadCve.Group.Members.Count);
        _ = campA;
        _ = campB;
    }

    [Fact]
    public async Task Focused_group_key_shows_all_matching_members_of_selected_topic_and_preserves_route_state()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow;

        var roundup = InsertArticle(db, "CVE-2026-10001 and CVE-2026-20002 advisory", "Both.", "https://example.test/roundup", now);
        InsertArticle(db, "CVE-2026-10001 patch", "Patch.", "https://example.test/cve1-a", now.AddMinutes(-1));
        InsertArticle(db, "CVE-2026-10001 detection", "Detect.", "https://example.test/cve1-b", now.AddMinutes(-2));
        var standalone = InsertArticle(db, "CVE-2026-20002 workaround", "Workaround.", "https://example.test/cve2-a", now.AddMinutes(-3));

        var grouping = new ArticleGroupingService(db);
        grouping.Reconcile();

        var focusedPage = new InboxModel(db, null!, grouping)
        {
            State = "all",
            GroupView = "topics",
            GroupKey = "topic:cve:CVE-2026-20002"
        };
        await focusedPage.OnGetAsync();

        Assert.NotNull(focusedPage.FocusedGroup);
        Assert.Equal("topic:cve:CVE-2026-20002", focusedPage.FocusedGroup!.Key);
        Assert.True(focusedPage.HasActiveFilters);
        var groupDisplay = Assert.Single(focusedPage.ArticleGroups);
        Assert.Equal(2, groupDisplay.MatchingMembers.Count);
        Assert.Empty(focusedPage.Articles);
        Assert.Contains(focusedPage.RelatedTopicsByArticleId[roundup.ToString()], link => link.GroupKey == "topic:cve:CVE-2026-10001" && !link.DisplayedOnPage);

        focusedPage.SelectedIds = [roundup, standalone];
        var redirect = Assert.IsType<RedirectToPageResult>(focusedPage.OnPostBulk("read", "all", null, null, null, null, null, false, null, "recent", false, "topics", false, "topic:cve:CVE-2026-20002"));
        Assert.Equal("topic:cve:CVE-2026-20002", redirect.RouteValues!["groupKey"]);
        Assert.Equal(1, db.ScalarInt("SELECT is_read FROM articles WHERE id=?", roundup));
        Assert.Equal(1, db.ScalarInt("SELECT is_read FROM articles WHERE id=?", standalone));
    }

    private static long InsertArticle(AppDatabase db, string title, string summary, string url, DateTimeOffset published)
    {
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified) VALUES(?,?,?,?,?,?,'analyzed','{\"campaigns\":[],\"vulnerabilities\":[],\"references\":[]}',0)",
            "Fixture feed", title, url, summary, published.ToString("O"), published.ToString("O"));
        return db.ScalarInt("SELECT last_insert_rowid()");
    }

    private static long InsertVerifiedCampaignArticle(AppDatabase db, string title, string url, DateTimeOffset published, string campaign)
    {
        var analysis = System.Text.Json.JsonSerializer.Serialize(new
        {
            campaigns = new[]
            {
                new { name = campaign, basis = "source_reported", confidence = "high", evidence = new[] { new { source_id = "src_article" } } }
            },
            vulnerabilities = Array.Empty<object>(),
            references = new[]
            {
                new { url, title, source_id = "src_article", kind = "original", inspection_status = "fetched" }
            }
        });
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified) VALUES(?,?,?,?,?,?,'analyzed',?,1)",
            "Fixture feed", title, url, "Campaign report.", published.ToString("O"), published.ToString("O"), analysis);
        return db.ScalarInt("SELECT last_insert_rowid()");
    }

    private sealed class DatabaseFixture : IDisposable
    {
        private readonly string directory;
        public AppDatabase Database { get; }
        private DatabaseFixture(string directory, AppDatabase database) { this.directory = directory; Database = database; }
        public static DatabaseFixture Create()
        {
            var path = Path.Combine(Path.GetTempPath(), "AggroInboxGroupPresentationTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(path);
            var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = path }).Environment;
            var database = new AppDatabase(environment, path);
            database.Initialize();
            return new DatabaseFixture(path, database);
        }
        public void Dispose() { Database.Dispose(); Directory.Delete(directory, true); }
    }
}
