using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using UglyToad.PdfPig;
using UglyToad.PdfPig.DocumentLayoutAnalysis.TextExtractor;
using UglyToad.PdfPig.Exceptions;

namespace ThreatIntelAggro;

public static class AdHocDocumentParser
{
    public const int MaxPdfBytes = 20_000_000;
    public const int MaxPdfPages = 100;
    public const int MaxContentChars = 65_000;
    public const int MaxTitleChars = 400;
    public const int MaxSourceLabelChars = 120;

    private static readonly string[] TextExtensions = [".md", ".markdown", ".txt"];

    private static readonly string[] SyntheticHosts =
    [
        "screenshot.invalid",
        "document.invalid",
        "text.invalid"
    ];

    public static bool IsTextDocumentFileName(string? fileName)
    {
        var ext = Path.GetExtension(fileName ?? "");
        return !string.IsNullOrEmpty(ext) && TextExtensions.Any(x => string.Equals(ext, x, StringComparison.OrdinalIgnoreCase));
    }

    public sealed record PdfExtractionResult(
        bool Success,
        string? Title,
        string? ContentText,
        string? SyntheticUrl,
        int PageCount,
        bool WasTruncated,
        string? ErrorMessage);

    public sealed record RawTextResult(
        bool Success,
        string? Title,
        string? FeedTitle,
        string? ContentText,
        string? SyntheticUrl,
        string? ErrorMessage);

    public static bool IsSyntheticUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return false;
        }

        return SyntheticHosts.Any(host => string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase));
    }

    public static bool HasPdfMagicBytes(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 5 &&
        bytes[0] == 0x25 && // %
        bytes[1] == 0x50 && // P
        bytes[2] == 0x44 && // D
        bytes[3] == 0x46 && // F
        bytes[4] == 0x2D;   // -

    public static string BuildFeedTitle(string? sourceLabel, string defaultLabel)
    {
        var cleaned = string.IsNullOrWhiteSpace(sourceLabel) ? "" : sourceLabel.Trim();
        if (cleaned.Length > MaxSourceLabelChars)
        {
            cleaned = cleaned[..MaxSourceLabelChars];
        }

        return string.IsNullOrWhiteSpace(cleaned) ? $"Ad hoc · {defaultLabel}" : $"Ad hoc · {cleaned}";
    }

    public static string CleanTitle(string? value, string fallback)
    {
        var trimmed = string.IsNullOrWhiteSpace(value) ? fallback : value.Trim();
        return trimmed.Length <= MaxTitleChars ? trimmed : trimmed[..MaxTitleChars];
    }

    public static PdfExtractionResult ExtractPdf(byte[] bytes, string? fileName = null)
    {
        if (bytes.Length == 0)
        {
            return new PdfExtractionResult(false, null, null, null, 0, false, "The uploaded PDF file is empty.");
        }

        if (bytes.Length > MaxPdfBytes)
        {
            return new PdfExtractionResult(false, null, null, null, 0, false, "Choose a PDF smaller than 20 MB.");
        }

        if (!HasPdfMagicBytes(bytes))
        {
            return new PdfExtractionResult(false, null, null, null, 0, false, "Choose a valid PDF file.");
        }

        try
        {
            using var document = PdfDocument.Open(bytes, new ParsingOptions { ClipPaths = false });
            if (document.NumberOfPages == 0)
            {
                return new PdfExtractionResult(false, null, null, null, 0, false, "The uploaded PDF has no pages.");
            }

            if (document.NumberOfPages > MaxPdfPages)
            {
                return new PdfExtractionResult(false, null, null, null, document.NumberOfPages, false,
                    $"Choose a PDF with {MaxPdfPages} pages or fewer (uploaded file has {document.NumberOfPages} pages).");
            }

            var pages = new List<string>();
            var accumulatedLength = 0;
            var wasTruncated = false;
            foreach (var page in document.GetPages())
            {
                var rawPageText = ContentOrderTextExtractor.GetText(page);
                if (string.IsNullOrWhiteSpace(rawPageText))
                {
                    rawPageText = page.Text;
                }

                var normalized = NormalizeLineEndings(rawPageText).Trim();
                if (string.IsNullOrWhiteSpace(normalized))
                {
                    continue;
                }

                var pageBlock = $"--- Page {page.Number} ---\n{normalized}";
                if (pages.Count > 0)
                {
                    accumulatedLength += 2; // "\n\n"
                }
                accumulatedLength += pageBlock.Length;
                pages.Add(pageBlock);

                if (accumulatedLength >= MaxContentChars)
                {
                    wasTruncated = accumulatedLength > MaxContentChars || page.Number < document.NumberOfPages;
                    break;
                }
            }

            if (pages.Count == 0)
            {
                return new PdfExtractionResult(false, null, null, null, document.NumberOfPages, false,
                    "No selectable text was found in this PDF. If it is a scanned document, upload a screenshot or paste the text instead.");
            }

            var combined = string.Join("\n\n", pages);
            if (combined.Length > MaxContentChars)
            {
                var cut = char.IsHighSurrogate(combined[MaxContentChars - 1]) ? MaxContentChars - 1 : MaxContentChars;
                combined = combined[..cut];
                wasTruncated = true;
            }

            var metadataTitle = document.Information?.Title;
            var fallbackTitle = string.IsNullOrWhiteSpace(fileName)
                ? "Uploaded PDF report"
                : Path.GetFileNameWithoutExtension(fileName);
            var resolvedTitle = CleanTitle(metadataTitle, CleanTitle(fallbackTitle, "Uploaded PDF report"));
            var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

            return new PdfExtractionResult(
                true,
                resolvedTitle,
                combined,
                $"https://document.invalid/{hash}",
                document.NumberOfPages,
                wasTruncated,
                null);
        }
        catch (PdfDocumentEncryptedException)
        {
            return new PdfExtractionResult(false, null, null, null, 0, false,
                "Password-protected or encrypted PDFs are not supported. Upload an unlocked PDF or paste the text instead.");
        }
        catch (Exception)
        {
            return new PdfExtractionResult(false, null, null, null, 0, false,
                "The uploaded PDF could not be read. Check that the file is a valid, uncorrupted PDF.");
        }
    }

    public static RawTextResult ExtractTextFile(byte[] bytes, string? fileName, string? title = null, string? sourceLabel = null)
    {
        if (bytes.Length == 0)
        {
            return new RawTextResult(false, null, null, null, null, "The uploaded file is empty.");
        }

        if (bytes.AsSpan().IndexOf((byte)0) >= 0)
        {
            return new RawTextResult(false, null, null, null, null, "Choose a valid UTF-8 Markdown or plain text file.");
        }

        var span = bytes.AsSpan();
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            span = span[3..];
        }

        string decoded;
        try
        {
            var utf8Strict = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            decoded = utf8Strict.GetString(span);
        }
        catch (DecoderFallbackException)
        {
            return new RawTextResult(false, null, null, null, null, "Choose a valid UTF-8 Markdown or plain text file.");
        }

        var isMarkdown = string.Equals(Path.GetExtension(fileName ?? ""), ".md", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(Path.GetExtension(fileName ?? ""), ".markdown", StringComparison.OrdinalIgnoreCase);
        var defaultLabel = isMarkdown ? "Markdown report" : "Text report";
        var fallbackTitle = string.IsNullOrWhiteSpace(fileName) ? null : Path.GetFileNameWithoutExtension(fileName);
        var markdownHeading = isMarkdown ? ExtractMarkdownHeading(decoded) : null;
        var effectiveTitle = !string.IsNullOrWhiteSpace(title)
            ? title
            : (!string.IsNullOrWhiteSpace(markdownHeading) ? markdownHeading : fallbackTitle);
        return NormalizeRawText(effectiveTitle, sourceLabel, decoded, defaultLabel, isFileUpload: true);
    }

    public static RawTextResult NormalizeRawText(string? title, string? sourceLabel, string? rawText, string defaultSourceLabel = "Text report", bool isFileUpload = false)
    {
        var normalized = NormalizeLineEndings(rawText ?? "").Trim();
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return new RawTextResult(false, null, null, null, null,
                isFileUpload ? "The uploaded text file contains no readable text." : "Paste the report or advisory text to analyze.");
        }

        if (normalized.Length > MaxContentChars)
        {
            return new RawTextResult(false, null, null, null, null,
                string.Format(CultureInfo.InvariantCulture, "Report text exceeds the {0:N0}-character limit ({1:N0} characters).", MaxContentChars, normalized.Length));
        }

        var firstLine = normalized.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault()?.TrimStart('#', ' ', '\t');
        var resolvedTitle = CleanTitle(title, CleanTitle(firstLine, "Pasted threat report"));

        var feedTitle = BuildFeedTitle(sourceLabel, defaultSourceLabel);

        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized))).ToLowerInvariant();
        return new RawTextResult(true, resolvedTitle, feedTitle, normalized, $"https://text.invalid/{hash}", null);
    }

    private static string? ExtractMarkdownHeading(string value)
    {
        foreach (var line in NormalizeLineEndings(value).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (line.StartsWith('#'))
            {
                var heading = line.TrimStart('#', ' ', '\t').Trim();
                if (!string.IsNullOrWhiteSpace(heading)) return heading;
            }
            break;
        }
        return null;
    }

    private static string NormalizeLineEndings(string value) =>
        value.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\r", "\n", StringComparison.Ordinal);
}
