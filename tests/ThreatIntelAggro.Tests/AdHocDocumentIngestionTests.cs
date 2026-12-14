using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro;
using ThreatIntelAggro.Pages;
using UglyToad.PdfPig.Content;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Fonts.Standard14Fonts;
using UglyToad.PdfPig.Writer;
using Xunit;

namespace ThreatIntelAggro.Tests;

[Collection("Database checks")]
public sealed class AdHocDocumentIngestionTests
{
    [Fact]
    public void ExtractPdf_ValidMultiPagePdf_ExtractsPageMarkersAndDeterministicUrl()
    {
        var pdfBytes = BuildPdf(
            ["Executive summary of campaign activity.", "Observed C2 domain: bad-actor[.]example"],
            title: "Campaign Whitepaper");

        var first = AdHocDocumentParser.ExtractPdf(pdfBytes, "ignored.pdf");
        var second = AdHocDocumentParser.ExtractPdf(pdfBytes, "other-name.pdf");

        Assert.True(first.Success);
        Assert.Equal("Campaign Whitepaper", first.Title);
        Assert.Equal(2, first.PageCount);
        Assert.False(first.WasTruncated);
        Assert.StartsWith("https://document.invalid/", first.SyntheticUrl, StringComparison.Ordinal);
        Assert.Equal(first.SyntheticUrl, second.SyntheticUrl);
        Assert.Contains("--- Page 1 ---\nExecutive summary of campaign activity.", first.ContentText, StringComparison.Ordinal);
        Assert.Contains("--- Page 2 ---\nObserved C2 domain: bad-actor[.]example", first.ContentText, StringComparison.Ordinal);
    }

    [Fact]
    public void ExtractPdf_EnforcesValidationLimits()
    {
        var invalid = AdHocDocumentParser.ExtractPdf(Encoding.UTF8.GetBytes("not a pdf"), "fake.pdf");
        Assert.False(invalid.Success);
        Assert.Contains("valid PDF", invalid.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        var oversized = new byte[AdHocDocumentParser.MaxPdfBytes + 1];
        oversized[0] = 0x25; oversized[1] = 0x50; oversized[2] = 0x44; oversized[3] = 0x46; oversized[4] = 0x2D;
        var tooLarge = AdHocDocumentParser.ExtractPdf(oversized, "huge.pdf");
        Assert.False(tooLarge.Success);
        Assert.Contains("20 MB", tooLarge.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        var blankPdf = BuildPdf(["   "]);
        var noText = AdHocDocumentParser.ExtractPdf(blankPdf, "scan.pdf");
        Assert.False(noText.Success);
        Assert.Contains("No selectable text", noText.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        var pages = Enumerable.Range(1, AdHocDocumentParser.MaxPdfPages + 1).Select(i => $"Page {i} text").ToArray();
        var tooManyPages = AdHocDocumentParser.ExtractPdf(BuildPdf(pages), "long.pdf");
        Assert.False(tooManyPages.Success);
        Assert.Contains($"{AdHocDocumentParser.MaxPdfPages} pages", tooManyPages.ErrorMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void NormalizeRawText_ValidatesLengthAndDerivesMetadata()
    {
        var result = AdHocDocumentParser.NormalizeRawText(null, "ISAC Bulletin", "# Cobalt Activity\r\nC2 IP: 198.51.100.42\r\n");
        Assert.True(result.Success);
        Assert.Equal("Cobalt Activity", result.Title);
        Assert.Equal("Ad hoc · ISAC Bulletin", result.FeedTitle);
        Assert.StartsWith("https://text.invalid/", result.SyntheticUrl, StringComparison.Ordinal);
        Assert.Equal("# Cobalt Activity\nC2 IP: 198.51.100.42", result.ContentText);

        var tooLong = AdHocDocumentParser.NormalizeRawText("Too long", null, new string('A', AdHocDocumentParser.MaxContentChars + 1));
        Assert.False(tooLong.Success);
        Assert.Contains("65,000", tooLong.ErrorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InboxHandler_PdfUpload_StoresContentTextAndDeduplicates()
    {
        using var fixture = TestDatabase.Create();
        var db = fixture.Database;
        var pdfBytes = BuildPdf(["Page one summary.", "Indicator: malicious[.]example"], title: "Advisory 2026-01");

        var inbox = CreateInboxModel(db);
        inbox.AdHocFile = CreateFormFile(pdfBytes, "advisory.pdf", "application/pdf");
        inbox.AdHocSourceLabel = "Vendor CSIRT";
        inbox.AdHocTlp = "TLP:AMBER";

        var firstResult = await inbox.OnPostAdHocAnalyze(CancellationToken.None);
        Assert.IsType<RedirectToPageResult>(firstResult);

        var rows = db.Query("SELECT id,feed_title,title,url,content_text,tlp,ai_status,ai_manual_override FROM articles");
        var row = Assert.Single(rows);
        Assert.Equal("Ad hoc · Vendor CSIRT", row["feed_title"]);
        Assert.Equal("Advisory 2026-01", row["title"]);
        Assert.StartsWith("https://document.invalid/", row["url"], StringComparison.Ordinal);
        Assert.Contains("--- Page 2 ---\nIndicator: malicious[.]example", row["content_text"], StringComparison.Ordinal);
        Assert.Equal("TLP:AMBER", row["tlp"]);
        Assert.Equal("pending", row["ai_status"]);
        Assert.Equal("1", row["ai_manual_override"]);

        var secondInbox = CreateInboxModel(db);
        secondInbox.AdHocFile = CreateFormFile(pdfBytes, "advisory-copy.pdf", "application/pdf");
        secondInbox.AdHocTlp = "TLP:AMBER";

        var secondResult = await secondInbox.OnPostAdHocAnalyze(CancellationToken.None);
        Assert.IsType<RedirectToPageResult>(secondResult);
        Assert.Single(db.Query("SELECT id FROM articles"));
        Assert.Contains("already", secondInbox.Notice, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task InboxHandler_PdfAndRawText_AnalyzeThroughEvidenceValidationWithoutExternalFetch()
    {
        using var fixture = TestDatabase.Create();
        var db = fixture.Database;

        var pdfBytes = BuildPdf(["Overview of intrusion.", "C2 domain: drop[.]bad-domain[.]example"], title: "PDF Intrusion Report");
        var pdfInbox = CreateInboxModel(db);
        pdfInbox.AdHocFile = CreateFormFile(pdfBytes, "report.pdf", "application/pdf");
        pdfInbox.AdHocTlp = "TLP:CLEAR";
        await pdfInbox.OnPostAdHocAnalyze(CancellationToken.None);

        var savedPdfUrl = db.Query("SELECT url FROM articles WHERE id=1")[0]["url"]!;
        const string research = """{"related_sources":[],"search_excerpts":[]}""";
        var pdfArticleJson = JsonSerializer.Serialize(new
        {
            schema_version = "1.2",
            language = "en",
            category = "Actionable IOCs",
            category_rationale = "The PDF reports a C2 domain.",
            summary = new
            {
                headline = "PDF Intrusion Report",
                overview = "The PDF documents a C2 domain on page 2.",
                key_findings = Array.Empty<object>(),
                evidence = new[] { new { source_id = "src_article", locator = "Page 1", excerpt = "Overview of intrusion." } }
            },
            iocs = new[]
            {
                new
                {
                    type = "domain",
                    value = "drop[.]bad-domain[.]example",
                    normalized_value = "drop.bad-domain.example",
                    role = "malicious",
                    context = "C2 domain listed in PDF report.",
                    confidence = "high",
                    basis = "source_reported",
                    evidence = new[] { new { source_id = "src_article", locator = "Page 2", excerpt = "C2 domain: drop[.]bad-domain[.]example" } }
                }
            },
            references = new[]
            {
                new { source_id = "src_article", url = savedPdfUrl, title = "PDF Intrusion Report", kind = "document", inspection_status = "fetched", relevance = "uploaded PDF report" }
            },
            mitre_mappings = Array.Empty<object>(),
            industries = Array.Empty<object>(),
            threat_actors = Array.Empty<object>(),
            vendors = Array.Empty<object>(),
            products = Array.Empty<object>(),
            malware = Array.Empty<object>(),
            campaigns = Array.Empty<object>(),
            vulnerabilities = Array.Empty<object>(),
            targeted_countries = Array.Empty<object>(),
            detection_assessment = new { potential = "insufficient", reason = "No host telemetry.", evidence = Array.Empty<object>() },
            coverage = new { limitations = Array.Empty<string>(), uninspected_source_ids = Array.Empty<string>(), conflicting_claims = Array.Empty<string>() }
        });
        const string detections = """{"schema_version":"1.1","outcome":"no_supported_detection","reason":"Insufficient telemetry.","detections":[],"coverage":[]}""";

        var handler = new MockModelHandler([research, pdfArticleJson, detections]);
        using var http = new HttpClient(handler);
        var failingWebHandler = new ThrowingHttpHandler();
        using var fetcher = new SafePublicFetcher(failingWebHandler);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "fixture" }).Build();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("gpt-6-luna", "high"));
        var service = new AnalysisService(http, fetcher, db, config, NullLogger<AnalysisService>.Instance, settings, AiTestWiring.Runner(handler, db, config));

        Assert.True(await service.AnalyzeOneAsync(1));
        Assert.Equal(0, failingWebHandler.CallCount);

        var snapshot = db.Query("SELECT content FROM source_snapshots WHERE article_id=1 AND source_id='src_article'")[0]["content"];
        Assert.Contains("--- Page 2 ---", snapshot, StringComparison.Ordinal);

        using var ledger = JsonDocument.Parse(db.Query("SELECT source_ledger_json FROM articles WHERE id=1")[0]["source_ledger_json"]!);
        Assert.Equal("document", ledger.RootElement[0].GetProperty("kind").GetString());
    }

    [Fact]
    public async Task InboxHandler_RawText_StoresContentTextAndDeduplicates()
    {
        using var fixture = TestDatabase.Create();
        var db = fixture.Database;

        var inbox = CreateInboxModel(db);
        inbox.AdHocTitle = "ISAC Email Advisory";
        inbox.AdHocSourceLabel = "FS-ISAC";
        inbox.AdHocRawText = "Observed phishing URL: https://login[.]example[.]com/auth";
        inbox.AdHocTlp = "TLP:AMBER+STRICT";

        var result = await inbox.OnPostAdHocAnalyze(CancellationToken.None);
        Assert.IsType<RedirectToPageResult>(result);

        var row = Assert.Single(db.Query("SELECT feed_title,title,url,content_text,tlp FROM articles"));
        Assert.Equal("Ad hoc · FS-ISAC", row["feed_title"]);
        Assert.Equal("ISAC Email Advisory", row["title"]);
        Assert.StartsWith("https://text.invalid/", row["url"], StringComparison.Ordinal);
        Assert.Equal("Observed phishing URL: https://login[.]example[.]com/auth", row["content_text"]);
        Assert.Equal("TLP:AMBER+STRICT", row["tlp"]);

        var duplicate = CreateInboxModel(db);
        duplicate.AdHocRawText = "Observed phishing URL: https://login[.]example[.]com/auth";
        await duplicate.OnPostAdHocAnalyze(CancellationToken.None);
        Assert.Single(db.Query("SELECT id FROM articles"));
    }

    [Fact]
    public async Task InboxHandler_RejectsMultipleAdHocModes()
    {
        using var fixture = TestDatabase.Create();
        var inbox = CreateInboxModel(fixture.Database);
        inbox.AdHocUrl = "https://example.com/post";
        inbox.AdHocRawText = "Some pasted text";

        var result = await inbox.OnPostAdHocAnalyze(CancellationToken.None);
        Assert.IsType<PageResult>(result);
        Assert.False(inbox.ModelState.IsValid);
        Assert.Empty(fixture.Database.Query("SELECT id FROM articles"));
    }

    [Fact]
    public void IsSyntheticUrl_IdentifiesAllSyntheticHosts()
    {
        Assert.True(AdHocDocumentParser.IsSyntheticUrl("https://screenshot.invalid/abc"));
        Assert.True(AdHocDocumentParser.IsSyntheticUrl("https://document.invalid/abc"));
        Assert.True(AdHocDocumentParser.IsSyntheticUrl("https://text.invalid/abc"));
        Assert.False(AdHocDocumentParser.IsSyntheticUrl("https://example.com/advisory"));
        Assert.False(AdHocDocumentParser.IsSyntheticUrl(null));

        Assert.Null(BriefingExport.PublicLink("https://document.invalid/abc"));
        Assert.Null(BriefingExport.PublicLink("https://text.invalid/abc"));
        Assert.Null(BriefingExport.PublicLink("https://screenshot.invalid/abc"));
        Assert.NotNull(BriefingExport.PublicLink("https://example.com/advisory"));
    }

    [Fact]
    public void ExtractPdf_HandlesCorruptedPdf_FilenameFallback_AndTruncation()
    {
        var corrupted = AdHocDocumentParser.ExtractPdf(Encoding.UTF8.GetBytes("%PDF-1.7\ncorrupted-body"), "corrupt.pdf");
        Assert.False(corrupted.Success);
        Assert.Contains("could not be read", corrupted.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        var untitled = AdHocDocumentParser.ExtractPdf(BuildPdf(["Some report content."]), "q4-threat-report.pdf");
        Assert.True(untitled.Success);
        Assert.Equal("q4-threat-report", untitled.Title);

        var longLine = new string('X', 2_000);
        var pages = Enumerable.Range(1, 36).Select(_ => longLine).ToArray();
        var truncated = AdHocDocumentParser.ExtractPdf(BuildPdf(pages), "long-report.pdf");
        Assert.True(truncated.Success);
        Assert.True(truncated.WasTruncated);
        Assert.Equal(AdHocDocumentParser.MaxContentChars, truncated.ContentText!.Length);
    }

    [Fact]
    public async Task InboxHandler_EmptyFileUpload_ReportsErrorOnAdHocFile_AndFormLimitsAllowMaxPdf()
    {
        using var fixture = TestDatabase.Create();
        var inbox = CreateInboxModel(fixture.Database);
        inbox.ModelState.SetModelValue(nameof(InboxModel.AdHocRawText), "", "");
        inbox.ModelState.SetModelValue(nameof(InboxModel.AdHocTitle), "", "");
        inbox.ModelState.SetModelValue(nameof(InboxModel.AdHocSourceLabel), "", "");
        inbox.AdHocFile = CreateFormFile([], "empty.pdf", "application/pdf");

        var result = await inbox.OnPostAdHocAnalyze(CancellationToken.None);
        Assert.IsType<PageResult>(result);
        Assert.True(inbox.ModelState.ContainsKey(nameof(InboxModel.AdHocFile)));
        Assert.False(inbox.AdHocPasteOpen);
        Assert.False(inbox.AdHocMetadataOpen);

        var sizeLimit = Assert.IsType<RequestSizeLimitAttribute>(Attribute.GetCustomAttribute(typeof(InboxModel), typeof(RequestSizeLimitAttribute)));
        var formLimits = Assert.IsType<RequestFormLimitsAttribute>(Attribute.GetCustomAttribute(typeof(InboxModel), typeof(RequestFormLimitsAttribute)));
        Assert.NotNull(sizeLimit);
        Assert.True(formLimits.MultipartBodyLengthLimit > AdHocDocumentParser.MaxPdfBytes);
    }

    [Fact]
    public async Task InboxHandler_MarkdownAndTextFileUploads_IngestAndRejectUrlCombination()
    {
        using var fixture = TestDatabase.Create();
        var db = fixture.Database;

        var mdInbox = CreateInboxModel(db);
        mdInbox.AdHocFile = CreateFormFile(Encoding.UTF8.GetBytes("# Campaign Brief\nObserved domain: bad[.]example"), "brief.md", "text/markdown");
        mdInbox.AdHocTlp = "TLP:GREEN";
        Assert.IsType<RedirectToPageResult>(await mdInbox.OnPostAdHocAnalyze(CancellationToken.None));

        var mdRow = Assert.Single(db.Query("SELECT feed_title,title,url,content_text,tlp FROM articles"));
        Assert.Equal("Ad hoc · Markdown report", mdRow["feed_title"]);
        Assert.Equal("Campaign Brief", mdRow["title"]);
        Assert.StartsWith("https://text.invalid/", mdRow["url"], StringComparison.Ordinal);
        Assert.Equal("TLP:GREEN", mdRow["tlp"]);

        var combinedInbox = CreateInboxModel(db);
        combinedInbox.AdHocUrl = "https://example.com/post";
        combinedInbox.AdHocFile = CreateFormFile(Encoding.UTF8.GetBytes("Plain text advisory"), "advisory.txt", "text/plain");
        Assert.IsType<PageResult>(await combinedInbox.OnPostAdHocAnalyze(CancellationToken.None));
        Assert.True(combinedInbox.ModelState.ContainsKey(nameof(InboxModel.AdHocUrl)));
    }

    private static InboxModel CreateInboxModel(AppDatabase db)
    {
        var inbox = new InboxModel(db, null!);
        inbox.PageContext = new PageContext(new ActionContext(new DefaultHttpContext(), new RouteData(), new PageActionDescriptor(), new ModelStateDictionary()));
        return inbox;
    }

    private static IFormFile CreateFormFile(byte[] bytes, string fileName, string contentType)
    {
        var stream = new MemoryStream(bytes);
        return new FormFile(stream, 0, bytes.Length, "AdHocPdf", fileName)
        {
            Headers = new HeaderDictionary(),
            ContentType = contentType
        };
    }

    private static byte[] BuildPdf(string[] pageTexts, string? title = null)
    {
        var builder = new PdfDocumentBuilder();
        if (!string.IsNullOrWhiteSpace(title))
        {
            builder.DocumentInformation.Title = title;
        }
        var font = builder.AddStandard14Font(Standard14Font.Helvetica);
        foreach (var text in pageTexts)
        {
            var page = builder.AddPage(PageSize.A4);
            if (!string.IsNullOrWhiteSpace(text))
            {
                page.AddText(text, 12, new PdfPoint(40, 750), font);
            }
        }
        return builder.Build();
    }

    private sealed class MockModelHandler(string[] responses) : HttpMessageHandler
    {
        private int _index;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var result = responses[_index++];
            var response = JsonSerializer.Serialize(new
            {
                id = $"resp_doc_{_index}",
                status = "completed",
                model = "gpt-6-luna",
                output = new[] { new { type = "message", role = "assistant", content = new[] { new { type = "output_text", text = result } } } }
            });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(response, Encoding.UTF8, "application/json") });
        }
    }

    private sealed class ThrowingHttpHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            throw new InvalidOperationException("External HTTP fetch should not be called for pre-populated document content.");
        }
    }

    private sealed class TestDatabase(string path, AppDatabase database) : IDisposable
    {
        public AppDatabase Database => database;
        public static TestDatabase Create()
        {
            var path = Path.Combine(Path.GetTempPath(), "AggroAdHocDocumentTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(path);
            var prior = Environment.GetEnvironmentVariable("AGGRO_DATA_DIR");
            try
            {
                Environment.SetEnvironmentVariable("AGGRO_DATA_DIR", path);
                var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = path }).Environment;
                var db = new AppDatabase(environment);
                db.Initialize();
                return new TestDatabase(path, db);
            }
            finally { Environment.SetEnvironmentVariable("AGGRO_DATA_DIR", prior); }
        }
        public void Dispose() { database.Dispose(); Directory.Delete(path, true); }
    }
}
