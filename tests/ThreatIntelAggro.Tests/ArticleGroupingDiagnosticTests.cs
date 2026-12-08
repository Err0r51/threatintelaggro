using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using ThreatIntelAggro;
using Xunit;

namespace ThreatIntelAggro.Tests;

public sealed class ArticleGroupingDiagnosticTests
{
    [Fact]
    public void Summary_identifiers_preserve_punctuation_decode_entities_and_ignore_html_attributes_and_scripts()
    {
        var evidence = ArticleGroupingService.ExtractEvidence(Row("<p>CVE&#45;2026&#45;12345 and GHSA-abcd-1234-efgh</p><a href='https://test/CVE-2026-99999'>link</a><script>CVE-2026-88888</script><style>CVE-2026-77777</style>"));
        Assert.Equal(new[] { "CVE-2026-12345", "GHSA-ABCD-1234-EFGH" }, evidence.Signals.Select(x => x.Value));
        Assert.All(evidence.Signals, x => { Assert.True(x.UsedByCurrentRules); Assert.Equal("summary", x.Origin); });
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("broken")]
    public void Invalid_analysis_does_not_hide_original_article_identifiers(string analysis)
    {
        var row = Row("CVE-2026-12345"); row["analysis_json"] = analysis;
        var evidence = ArticleGroupingService.ExtractEvidence(row);
        Assert.Equal("invalid", evidence.AnalysisCondition);
        Assert.Single(evidence.Signals);
    }

    [Fact]
    public void Original_source_provenance_uses_the_matching_original_reference_not_only_a_fixed_source_id()
    {
        var row = Row("No identifiers in feed text."); row["evidence_verified"] = "1";
        row["analysis_json"] = """
            {"vulnerabilities":[{"name":"CVE-2026-12345","evidence":[{"source_id":"primary_custom_id"}]}],
             "references":[{"kind":"original","url":"https://example.test/one/","source_id":"primary_custom_id","inspection_status":"fetched"}]}
            """;
        var signal = Assert.Single(ArticleGroupingService.ExtractEvidence(row).Signals, s => s.Kind == "CVE");
        Assert.True(signal.UsedByCurrentRules); Assert.True(signal.SupportedByOriginalArticle);
    }

    [Fact]
    public void Analysis_signals_reject_context_only_mappings_and_inaccessible_references()
    {
        var row = Row("No identifiers.");
        row["analysis_json"] = """
            {"vulnerabilities":[{"name":"CVE-2026-12345","basis":"source_reported","confidence":"high","evidence":[{"source_id":"src_related_01"}]}],
             "campaigns":[{"name":"Operation Blue Lantern","basis":"source_reported","confidence":"high","evidence":[{"source_id":"src_article"}]}],
             "references":[{"url":"https://example.test/report?utm_source=feed&version=2","inspection_status":"inaccessible"},42]}
            """;
        var unverified = ArticleGroupingService.ExtractEvidence(row);
        Assert.Equal("unverified", unverified.AnalysisCondition);
        Assert.All(unverified.Signals, x => Assert.False(x.UsedByCurrentRules));
        row["evidence_verified"] = "1";
        var verified = ArticleGroupingService.ExtractEvidence(row);
        Assert.True(verified.Signals.Single(x => x.Kind == "campaign").UsedByCurrentRules);
        Assert.False(verified.Signals.Single(x => x.Kind == "CVE").UsedByCurrentRules);
        Assert.False(verified.Signals.Single(x => x.Kind == "reference").UsedByCurrentRules);
        Assert.Equal(new[] { "src_related_01" }, verified.Signals.Single(x => x.Kind == "CVE").SourceIds);
        var reference = verified.Signals.Single(x => x.Kind == "reference");
        Assert.Equal("https://example.test/report?version=2", reference.Key);
        Assert.Equal("inaccessible", reference.InspectionStatus);
    }

    [Fact]
    public void Summary_fix_rebuilds_stored_groups_and_preserves_manual_review_state()
    {
        using var fixture = new Fixture(); var db = fixture.Database;
        var first = fixture.Insert("First report", "CVE-2026-12345");
        fixture.Insert("Second report", "Independent reporting on CVE-2026-12345.");
        var third = fixture.Insert("Third report", "CVE-2026-12345 follow-up.");
        var service = new ArticleGroupingService(db); service.Reconcile();
        const string key = "topic:cve:CVE-2026-12345";
        service.Rename(key,"Reviewed topic"); service.ExcludeMember(key,third); service.SetIgnored(key,true);
        db.Execute("UPDATE article_group_state SET algorithm_version=1");
        service.Reconcile();
        Assert.Equal(ArticleGroupingService.AlgorithmVersion,db.ScalarInt("SELECT algorithm_version FROM article_group_state"));
        var group = Assert.Single(service.ReadStored(db.Query($"SELECT {ArticleGroupingService.ArticleColumns} FROM articles"),"topics",true));
        Assert.Equal("Reviewed topic",group.Label); Assert.True(group.Ignored);
        Assert.Equal(2,group.Members.Count); Assert.Contains(group.Members,m=>m.Article["id"]==first.ToString());
        var pair=JsonSerializer.SerializeToElement(service.ExplainPair(first,third));
        Assert.Contains("shared_candidates_removed_by_analyst_exclusions",pair.GetProperty("reasons").EnumerateArray().Select(x=>x.GetString()));
    }

    [Fact]
    public void Offline_command_compares_and_explains_without_modifying_input_database()
    {
        using var fixture = new Fixture();
        var first = fixture.Insert("Report one", "CVE-2026-12345");
        var second = fixture.Insert("Report two", "CVE-2026-12345");
        var path = Path.Combine(fixture.DirectoryPath,"export.db"); fixture.Database.BackupTo(path);
        var before = SHA256.HashData(File.ReadAllBytes(path));
        using var output = new StringWriter(); using var error = new StringWriter();
        Assert.Equal(0, ArticleGroupingDiagnosticCommand.Run(["compare","--database",path],output,error));
        using (var json = JsonDocument.Parse(output.ToString()))
        {
            Assert.Equal(1,json.RootElement.GetProperty("summary").GetProperty("changedGroups").GetInt32());
            Assert.Equal("added",json.RootElement.GetProperty("changes")[0].GetProperty("change").GetString());
        }
        output.GetStringBuilder().Clear();
        Assert.Equal(0,ArticleGroupingDiagnosticCommand.Run(["explain","pair",first.ToString(),second.ToString(),"--database",path],output,error));
        using (var json = JsonDocument.Parse(output.ToString())) Assert.Equal(1,json.RootElement.GetProperty("proposedGroups").GetArrayLength());
        output.GetStringBuilder().Clear();
        Assert.Equal(0,ArticleGroupingDiagnosticCommand.Run(["explain","article",first.ToString(),"--database",path],output,error));
        using (var json = JsonDocument.Parse(output.ToString())) Assert.Equal(first,json.RootElement.GetProperty("evidence").GetProperty("id").GetInt64());
        Assert.Equal(before,SHA256.HashData(File.ReadAllBytes(path))); Assert.Equal("",error.ToString());
        using var readOnly = AppDatabase.OpenReadOnly(path);
        Assert.Throws<InvalidOperationException>(()=>readOnly.Execute("DELETE FROM articles"));
        Assert.Equal(2,readOnly.ScalarInt("SELECT COUNT(*) FROM articles"));
    }

    [Fact]
    public void Shared_external_reports_are_explained_but_do_not_create_new_membership_rules()
    {
        using var fixture = new Fixture();
        var first=fixture.Insert("Independent report A","No vulnerability identifiers.");
        var second=fixture.Insert("Independent report B","No vulnerability identifiers.");
        fixture.Database.Execute("UPDATE articles SET evidence_verified=1,analysis_json=?", """{"references":[{"url":"https://source.test/report","inspection_status":"fetched"}]}""");
        var result=JsonSerializer.SerializeToElement(new ArticleGroupingService(fixture.Database).ExplainPair(first,second));
        Assert.Empty(result.GetProperty("proposedGroups").EnumerateArray());
        Assert.Single(result.GetProperty("rules").GetProperty("sharedReferences").EnumerateArray());
        Assert.Contains("shared_references_require_original_campaign_claims", result.GetProperty("reasons").EnumerateArray().Select(x=>x.GetString()));
    }

    [Theory]
    [InlineData("compare", "--algorithm", "999")]
    [InlineData("explain", "pair", "-1")]
    public void Invalid_command_returns_usage_error(string a,string b,string c)
    {
        using var output=new StringWriter(); using var error=new StringWriter();
        Assert.Equal(2,ArticleGroupingDiagnosticCommand.Run([a,b,c],output,error));
        Assert.NotEmpty(error.ToString()); Assert.Empty(output.ToString());
    }

    [Fact]
    public void Read_only_missing_database_does_not_create_a_file()
    {
        using var fixture = new Fixture();
        var missing = Path.Combine(fixture.DirectoryPath,"missing.db");
        using var db = AppDatabase.OpenReadOnly(missing);
        Assert.Throws<InvalidOperationException>(() => db.Query("SELECT 1"));
        Assert.False(File.Exists(missing));
    }

    [Fact]
    public void Pair_explanation_uses_the_same_duplicate_thresholds_as_grouping()
    {
        using var fixture = new Fixture();
        const string title="Researchers report gateway authentication bypass details";
        const string summary="Researchers describe a gateway authentication bypass. Attackers can exploit the flaw remotely and administrators should install the vendor security update immediately to protect exposed appliances.";
        var left=fixture.Insert(title,summary); var right=fixture.Insert(title,summary);
        var service=new ArticleGroupingService(fixture.Database);
        var passes=JsonSerializer.SerializeToElement(service.ExplainPair(left,right));
        Assert.True(passes.GetProperty("rules").GetProperty("titleDuplicate").GetProperty("pairPasses").GetBoolean());
        Assert.Single(passes.GetProperty("proposedGroups").EnumerateArray());
        fixture.Database.Execute("UPDATE articles SET first_seen_utc='2026-11-24T00:00:00Z' WHERE id=?",right);
        var fails=JsonSerializer.SerializeToElement(service.ExplainPair(left,right));
        Assert.False(fails.GetProperty("rules").GetProperty("titleDuplicate").GetProperty("pairPasses").GetBoolean());
        Assert.Empty(fails.GetProperty("proposedGroups").EnumerateArray());
    }

    private static Dictionary<string,string?> Row(string summary) => new() { ["id"]="1",["title"]="Report",["url"]="https://example.test/one",["summary"]=summary,["ai_status"]="analyzed",["evidence_verified"]="0" };

    private sealed class Fixture : IDisposable
    {
        public string DirectoryPath { get; } = Path.Combine(Path.GetTempPath(),"AggroGroupingDiagnosticsTests",Guid.NewGuid().ToString("N"));
        public AppDatabase Database { get; }
        public Fixture()
        {
            Directory.CreateDirectory(DirectoryPath);
            var environment=WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath=DirectoryPath }).Environment;
            Database=new AppDatabase(environment,DirectoryPath); Database.Initialize();
        }
        public long Insert(string title,string summary)
        {
            Database.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status) VALUES('Fixture feed',?,?,?,?,'analyzed')",title,"https://example.test/"+Guid.NewGuid().ToString("N"),summary,"2026-11-20T00:00:00Z");
            return Database.ScalarInt("SELECT last_insert_rowid()");
        }
        public void Dispose() { Database.Dispose(); Directory.Delete(DirectoryPath,true); }
    }
}
