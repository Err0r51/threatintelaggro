using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using ThreatIntelAggro;
using Xunit;

namespace ThreatIntelAggro.Tests;

public sealed class AnchoredTopicGroupingTests
{
    [Fact]
    public void Roundups_can_join_multiple_anchors_without_merging_or_transitively_propagating_them()
    {
        using var f = new Fixture();
        var first = f.Article("CVE-2026-11111 advisory", "https://example.test/first");
        var second = f.Article("CVE-2026-22222 advisory", "https://example.test/second");
        var roundup = f.Article("Weekly coverage of CVE-2026-11111 and CVE-2026-22222", "https://example.test/roundup", refs: [Ref("https://example.test/first"), Ref("https://example.test/second")]);
        var follow = f.Article("Commentary on the weekly coverage", "https://example.test/comment", refs: [Ref("https://example.test/roundup")]);
        var groups = f.Groups();
        Assert.Equal(2, groups.Count);
        Assert.Equal(new[] { first, roundup }, Ids(groups.Single(g => g.Key.EndsWith("11111"))));
        Assert.Equal(new[] { second, roundup }, Ids(groups.Single(g => g.Key.EndsWith("22222"))));
        Assert.DoesNotContain(groups, g => Ids(g).Contains(follow));
        Assert.DoesNotContain(groups, g => Ids(g).Contains(first) && Ids(g).Contains(second));
    }

    [Fact]
    public void Explicitly_different_identifiers_and_multi_anchor_targets_do_not_propagate_membership()
    {
        using var f = new Fixture();
        f.Article("CVE-2026-11111 advisory", "https://example.test/first");
        f.Article("CVE-2026-22222 other advisory", "https://example.test/other", refs: [Ref("https://example.test/first")]);
        f.Article("CVE-2026-11111 and CVE-2026-22222 roundup", "https://example.test/both");
        var commentary = f.Article("General commentary", "https://example.test/comment", refs: [Ref("https://example.test/both")]);
        Assert.All(f.Groups(), g => Assert.DoesNotContain(commentary, Ids(g)));
    }

    [Fact]
    public void Context_only_vulnerabilities_and_inferred_campaign_names_do_not_create_exact_anchors()
    {
        using var f = new Fixture();
        var context = new { name = "CVE-2026-11111", basis = "source_reported", evidence = new[] { new { source_id = "src_related" } } };
        f.Article("First article", "https://example.test/first", vulnerabilities: [context], claims: [Claim("Descriptive incident label", "inferred")]);
        f.Article("Second article", "https://example.test/second", vulnerabilities: [context], claims: [Claim("Descriptive incident label", "inferred")]);
        Assert.Empty(f.Groups());
    }

    [Theory]
    [InlineData("Operation Blue Lantern")]
    [InlineData("Independent Harbor Intrusion")]
    public void Report_anchors_corroborate_original_claims_across_different_descriptions_without_topic_specific_rules(string name)
    {
        using var f = new Fixture();
        var first = f.Article("Original campaign reporting", "https://example.test/first", claims: [Claim(name)], refs: [Report()]);
        var second = f.Article("Follow-up reporting", "https://example.test/second", claims: [Claim("Descriptive supply-chain incident", "inferred")], refs: [Report()]);
        var background = f.Article("Background discussion", "https://example.test/background", refs: [Report()]);
        var group = Assert.Single(f.Groups());
        Assert.StartsWith("topic:report:", group.Key);
        Assert.Equal(new[] { first, second }, Ids(group)); Assert.DoesNotContain(background, Ids(group));
        var originalKey = group.Key;
        var third = f.Article("Another corroborating report", "https://example.test/third", claims: [Claim(name)], refs: [Report()]);
        Assert.Equal(3, Assert.Single(f.Groups(), g => g.Key == originalKey).Members.Count);
        f.Db.Execute("DELETE FROM articles WHERE id=?", first);
        Assert.Equal(new[] { second, third }, Ids(Assert.Single(f.Groups(), g => g.Key == originalKey)));
    }

    [Theory]
    [InlineData("Campaign overview", "https://source.test/report", "fetched")]
    [InlineData("Incident report", "https://source.test/category/incidents", "fetched")]
    [InlineData("Incident report", "https://source.test/report", "inaccessible")]
    public void Background_indexes_and_unread_sources_do_not_anchor_incidents(string title, string url, string status)
    {
        using var f = new Fixture();
        var report = new { url, title, source_id = "src_related", kind = "related_report", inspection_status = status };
        f.Article("Original reporting", "https://example.test/first", claims: [Claim("Operation Blue Lantern")], refs: [report]);
        f.Article("Follow-up reporting", "https://example.test/second", claims: [Claim("Descriptive incident", "inferred")], refs: [report]);
        Assert.Empty(f.Groups());
    }

    [Fact]
    public void Conflicting_campaign_identities_and_context_only_claims_do_not_merge_via_a_shared_source()
    {
        using var f = new Fixture();
        f.Article("First operation", "https://example.test/first", claims: [Claim("Operation Blue Lantern")], refs: [Report()]);
        f.Article("Different operation", "https://example.test/second", claims: [Claim("Operation Silver Bridge")], refs: [Report()]);
        f.Article("Related-only discussion", "https://example.test/context", claims: [Claim("Operation Blue Lantern", primary: false)], refs: [Report()]);
        Assert.Empty(f.Groups());
    }

    [Fact]
    public void Reviewed_legacy_groups_keep_their_keys_and_exclusions_block_replacement_anchors()
    {
        using var f = new Fixture();
        var left = f.Article("CVE-2026-11111 first report", "https://example.test/first");
        var right = f.Article("CVE-2026-11111 second report", "https://example.test/second");
        var legacy = $"topic:reference:{left}:{right}";
        f.Service.Rename(legacy, "Analyst reviewed incident"); f.Service.ExcludeMember(legacy, right);
        Assert.Empty(f.Groups()); // The replacement CVE anchor would reintroduce the removed member.
        var report = JsonSerializer.SerializeToElement(f.Service.CompareStoredGroups());
        Assert.Contains(report.GetProperty("reviewMigration").EnumerateArray(), x => x.GetProperty("action").GetString() == "blocked_reviewed_overlap");
        f.Db.Execute("DELETE FROM article_group_exclusions");
        var retained = Assert.Single(f.Groups());
        Assert.Equal(legacy, retained.Key); Assert.Equal("Analyst reviewed incident", retained.Label);
        f.Service.SetIgnored(legacy, true); Assert.Empty(f.Service.Build(f.Rows(), "topics"));
        Assert.True(Assert.Single(f.Groups()).Ignored);
    }

    [Fact]
    public void Conflicting_reviewed_names_remain_separate_instead_of_one_overwriting_the_other()
    {
        using var f = new Fixture();
        var ids = Enumerable.Range(1, 3).Select(i => f.Article("CVE-2026-11111 report " + i, "https://example.test/" + i)).ToArray();
        f.Service.Rename($"topic:reference:{ids[0]}:{ids[1]}", "First analyst decision");
        f.Service.Rename($"topic:reference:{ids[1]}:{ids[2]}", "Second analyst decision");
        var groups = f.Groups();
        Assert.Equal(2, groups.Count);
        Assert.Equal(new[] { "First analyst decision", "Second analyst decision" }, groups.Select(g => g.Label).Order());
    }

    [Fact]
    public void Restoring_an_ignored_legacy_group_remains_an_explicit_review_decision()
    {
        using var f = new Fixture();
        var left = f.Article("First report", "https://example.test/first");
        var right = f.Article("Second report", "https://example.test/second");
        var key = $"topic:reference:{left}:{right}";
        f.Service.SetIgnored(key, true); f.Service.Reconcile();
        Assert.True(Assert.Single(f.Groups()).Ignored);
        f.Service.SetIgnored(key, false);
        Assert.True(f.Db.ScalarInt("SELECT revision-completed_revision FROM article_group_state") > 0);
        f.Service.Reconcile(); f.Service.Reconcile();
        Assert.False(Assert.Single(f.Groups()).Ignored);
        Assert.Equal(key, Assert.Single(f.Groups()).Key);
        Assert.Equal(1, f.Db.ScalarInt("SELECT reviewed FROM article_group_overrides WHERE group_key=?", key));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Core_exclusions_cannot_be_bypassed_by_a_new_report_anchor(bool prepopulateCache)
    {
        using var f = new Fixture();
        f.Article("CVE-2026-11111 campaign report", "https://example.test/first", claims: [Claim("Operation Blue Lantern")], refs: [Report()]);
        var excluded = f.Article("CVE-2026-11111 follow-up", "https://example.test/second", claims: [Claim("Descriptive incident", "inferred")], refs: [Report()]);
        if (prepopulateCache) f.Service.Reconcile();
        f.Service.ExcludeMember("topic:cve:CVE-2026-11111", excluded);
        f.Service.Reconcile();
        Assert.DoesNotContain(f.Groups(), g => g.Key.StartsWith("topic:report:") && Ids(g).Contains(excluded));
    }

    [Fact]
    public void Exclusions_for_new_members_remain_effective_after_their_evidence_changes()
    {
        using var f = new Fixture();
        f.Article("CVE-2026-11111 first report", "https://example.test/first", claims: [Claim("Operation Blue Lantern")], refs: [Report()]);
        f.Article("CVE-2026-11111 second report", "https://example.test/second");
        f.Service.Reconcile();
        var third = f.Article("CVE-2026-11111 follow-up", "https://example.test/third", claims: [Claim("Descriptive incident", "inferred")], refs: [Report()]);
        f.Service.ExcludeMember("topic:cve:CVE-2026-11111", third);
        f.Service.Reconcile();
        Assert.DoesNotContain(f.Groups(), g => g.Key.StartsWith("topic:report:") && Ids(g).Contains(third));
        f.Db.Execute("UPDATE articles SET title='Independent follow-up' WHERE id=?", third);
        f.Service.Reconcile();
        Assert.DoesNotContain(f.Groups(), g => g.Key.StartsWith("topic:report:") && Ids(g).Contains(third));
    }

    [Fact]
    public void Reconciliation_is_order_independent_keeps_the_previous_cache_and_rolls_back_on_failure()
    {
        using var f = new Fixture();
        f.Article("CVE-2026-11111 first", "https://example.test/first");
        f.Article("CVE-2026-11111 second", "https://example.test/second");
        f.Service.Reconcile();
        f.Db.Execute("UPDATE article_group_state SET algorithm_version=2");
        f.Service.Reconcile();
        Assert.Equal(1, f.Db.ScalarInt("SELECT COUNT(*) FROM article_group_cache_history WHERE algorithm_version=2"));
        var original = Assert.Single(f.Groups());
        Assert.Equal(original.Key, Assert.Single(f.Service.Build(f.Rows().AsEnumerable().Reverse(), "topics", true)).Key);
        f.Service.Rename(original.Key, "Keep this name");
        f.Service.Reconcile();
        Assert.Equal(1, f.Db.ScalarInt("SELECT COUNT(*) FROM article_group_cache_history"));
        var revision = f.Db.ScalarInt("SELECT completed_revision FROM article_group_state");
        var history = JsonSerializer.Serialize(f.Db.Query("SELECT * FROM article_group_cache_history"));
        f.Article("CVE-2026-11111 third", "https://example.test/third");
        f.Db.Execute("UPDATE article_group_state SET algorithm_version=2");
        f.Db.Execute("CREATE TRIGGER fail_group_cache BEFORE INSERT ON article_group_cache BEGIN SELECT RAISE(ABORT,'fixture failure'); END");
        Assert.Throws<InvalidOperationException>(() => f.Service.Reconcile());
        Assert.Equal(revision, f.Db.ScalarInt("SELECT completed_revision FROM article_group_state"));
        Assert.Equal(2, f.Db.ScalarInt("SELECT algorithm_version FROM article_group_state"));
        Assert.Equal(history, JsonSerializer.Serialize(f.Db.Query("SELECT * FROM article_group_cache_history")));
        Assert.Equal(2, Assert.Single(f.Service.ReadStored(f.Rows(), "topics", true)).Members.Count);
        Assert.Equal("Keep this name", Assert.Single(f.Service.ReadStored(f.Rows(), "topics", true)).Label);
    }

    [Fact]
    public void Minimized_export_cases_preserve_distinct_incidents_and_independent_campaigns()
    {
        using var fixture = new Fixture();
        using var stream = typeof(AnchoredTopicGroupingTests).Assembly.GetManifestResourceStream("ThreatIntelAggro.Tests.Fixtures.GroupingExportSample.json")!;
        var rows = JsonSerializer.Deserialize<List<Dictionary<string, string?>>>(stream)!;
        var groups = fixture.Service.Build(rows, "topics", true);
        Assert.Equal(new long[] { 2944, 13778 }, Ids(Assert.Single(groups, g => g.Key.StartsWith("topic:report:"))));
        Assert.Equal(new long[] { 11528, 13610 }, Ids(Assert.Single(groups, g => g.Label == "ARTEX-Harvester")));
        Assert.Equal(new long[] { 4880, 4881 }, Ids(Assert.Single(groups, g => g.Label == "Operation ShadowCloud")));
        Assert.Contains(groups, g => g.Label == "OPTIMJACK" && new long[] { 5937, 7028 }.All(Ids(g).Contains));
        Assert.DoesNotContain(groups, g => g.Label == "OPTIMJACK" && Ids(g).Contains(7725)); // Its product and campaign mappings are contextual only.
        Assert.DoesNotContain(groups, g => Ids(g).Contains(13696) && Ids(g).Contains(17525));
        Assert.DoesNotContain(groups, g => Ids(g).Contains(4806) && Ids(g).Contains(4808));
    }

    [Fact]
    public void Java4Shell_and_nginx_distinct_advisories_preserve_exact_anchors_and_multilingual_titles_stay_separate()
    {
        using var fixture = new Fixture();

        // Java4Shell coverage consolidates around its CVE without absorbing unrelated roundup subjects.
        var j1 = fixture.Article("Java4Shell CVE-2026-44110 active exploitation", "https://example.test/java4shell-1");
        var j2 = fixture.Article("Weekly patch roundup: Java4Shell CVE-2026-44110 and OpenSSH CVE-2026-44111", "https://example.test/roundup-weekly");
        var other = fixture.Article("OpenSSH CVE-2026-44111 hardening advisory", "https://example.test/openssh-1");

        // NGINX advisories with distinct CVEs keep separate anchors even when sharing a general vendor reference.
        var n1 = fixture.Article("NGINX HTTP/3 vulnerability CVE-2026-55001", "https://example.test/nginx-1",
            refs: [new { url = "https://nginx.org/en/security_advisories.html", title = "nginx security advisories", source_id = "src_ref", kind = "related_report", inspection_status = "fetched" }]);
        var n2 = fixture.Article("NGINX HTTP/3 patch analysis CVE-2026-55001", "https://example.test/nginx-1b",
            refs: [new { url = "https://nginx.org/en/security_advisories.html", title = "nginx security advisories", source_id = "src_ref", kind = "related_report", inspection_status = "fetched" }]);
        var n3 = fixture.Article("NGINX stream module CVE-2026-55002", "https://example.test/nginx-2",
            refs: [new { url = "https://nginx.org/en/security_advisories.html", title = "nginx security advisories", source_id = "src_ref", kind = "related_report", inspection_status = "fetched" }]);

        // Short / multilingual titles without shared identifiers or verified evidence do not false-duplicate or merge.
        var m1 = fixture.Article("脆弱性情報まとめ", "https://example.test/jp-1");
        var m2 = fixture.Article("Schwachstellenbericht", "https://example.test/de-1");

        var groups = fixture.Groups();
        Assert.Equal([j1, j2], Ids(Assert.Single(groups, g => g.Key == "topic:cve:CVE-2026-44110")));
        Assert.Equal([j2, other], Ids(Assert.Single(groups, g => g.Key == "topic:cve:CVE-2026-44111")));
        Assert.Equal([n1, n2], Ids(Assert.Single(groups, g => g.Key == "topic:cve:CVE-2026-55001")));
        Assert.DoesNotContain(groups, g => Ids(g).Contains(n1) && Ids(g).Contains(n3));
        Assert.DoesNotContain(groups, g => Ids(g).Contains(m1) || Ids(g).Contains(m2));
        Assert.Empty(fixture.Service.Build(fixture.Rows(), "duplicates", true));
    }

    private static long[] Ids(ArticleGroup group) => group.Members.Select(m => long.Parse(m.Article["id"]!)).Order().ToArray();
    private static object Claim(string name, string basis = "source_reported", bool primary = true) => new {
        name, basis, confidence = "high", evidence = primary ? new[] { new { source_id = "src_article" }, new { source_id = "src_related" } } : [new { source_id = "src_related" }] };
    private static object Ref(string url) => new { url, inspection_status = "fetched" };
    private static object Report() => new { url = "https://source.test/specific-incident-report", title = "Investigation of the compromised cloud backup service", source_id = "src_related", kind = "related_report", inspection_status = "fetched" };

    private sealed class Fixture : IDisposable
    {
        private readonly string path = Path.Combine(Path.GetTempPath(), "AggroAnchoredGroupingTests", Guid.NewGuid().ToString("N"));
        public AppDatabase Db { get; }
        public ArticleGroupingService Service { get; }
        public Fixture()
        {
            Directory.CreateDirectory(path);
            var env = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = path }).Environment;
            Db = new AppDatabase(env, path); Db.Initialize(); Service = new(Db);
        }
        public long Article(string title, string url, object[]? claims = null, object[]? refs = null, object[]? vulnerabilities = null)
        {
            var json = JsonSerializer.Serialize(new { campaigns = claims ?? [], references = refs ?? [], vulnerabilities = vulnerabilities ?? [] });
            Db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status,evidence_verified,analysis_json) VALUES('Fixture',?,?,'Original report.','2026-11-20T00:00:00Z','analyzed',1,?)", title, url, json);
            return Db.ScalarInt("SELECT last_insert_rowid()");
        }
        public List<Dictionary<string, string?>> Rows() => Db.Query($"SELECT {ArticleGroupingService.ArticleColumns} FROM articles ORDER BY id");
        public IReadOnlyList<ArticleGroup> Groups() => Service.Build(Rows(), "topics", true);
        public void Dispose() { Db.Dispose(); Directory.Delete(path, true); }
    }
}
