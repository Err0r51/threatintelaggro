using System.Globalization;
using System.Net;
using System.Net.Mail;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace ThreatIntelAggro;

public interface ISmtpNotificationTransport
{
    Task SendAsync(SmtpNotificationMessage message, TimeSpan timeout, CancellationToken cancellationToken);
}

public sealed class SystemSmtpNotificationTransport : ISmtpNotificationTransport
{
    public async Task SendAsync(SmtpNotificationMessage message, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var mail = new MailMessage
        {
            From = new MailAddress(message.From),
            Subject = message.Subject,
            SubjectEncoding = Encoding.UTF8,
            Body = message.TextBody,
            BodyEncoding = Encoding.UTF8,
            IsBodyHtml = false
        };
        foreach (var recipient in message.To)
            mail.To.Add(new MailAddress(recipient));

        using var client = new SmtpClient(message.Host, message.Port)
        {
            DeliveryMethod = SmtpDeliveryMethod.Network,
            UseDefaultCredentials = false,
            EnableSsl = message.UseTls,
            Timeout = Math.Clamp((int)timeout.TotalMilliseconds, 1000, 120_000)
        };
        if (!string.IsNullOrWhiteSpace(message.Username))
            client.Credentials = new NetworkCredential(message.Username, message.Password);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            await client.SendMailAsync(mail, deadline.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("SMTP notification delivery exceeded its deadline.");
        }
    }
}

public sealed record NotificationSendResult(bool Success, string Message);

public sealed class NotificationService(
    AppDatabase database,
    NotificationSettingsService settings,
    SafePublicFetcher fetcher,
    ILogger<NotificationService> logger,
    ISmtpNotificationTransport? smtpTransport = null,
    HttpMessageHandler? privateWebhookHandler = null,
    TlpPolicyService? tlpPolicy = null) : IDisposable
{
    private static readonly TimeSpan DeliveryTimeout = TimeSpan.FromSeconds(15);
    private const int RetainedTestRows = 50;

    private readonly ISmtpNotificationTransport _smtp = smtpTransport ?? new SystemSmtpNotificationTransport();
    private readonly HttpClient _privateHttpClient = new(privateWebhookHandler ?? new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5)
    })
    {
        Timeout = Timeout.InfiniteTimeSpan
    };
    private readonly Channel<byte> _wakeups = Channel.CreateBounded<byte>(new BoundedChannelOptions(1)
    {
        FullMode = BoundedChannelFullMode.DropWrite
    });

    internal ChannelReader<byte> Wakeups => _wakeups.Reader;

    public void NotifyPending() => _wakeups.Writer.TryWrite(1);

    public int EvaluateArticle(long articleId)
    {
        if (!settings.IsGloballyEnabled) return 0;
        var activeChannels = settings.ReadChannels().Where(c => c.IsActive).ToArray();
        if (activeChannels.Length == 0) return 0;

        var row = database.Query(
            "SELECT id,title,feed_title,ai_status,category,analysis_json,COALESCE(tlp,'TLP:CLEAR') AS tlp FROM articles WHERE id=?",
            articleId).FirstOrDefault();
        if (row is null || !string.Equals(row["ai_status"], "analyzed", StringComparison.Ordinal))
            return 0;

        var policy = (tlpPolicy ?? new TlpPolicyService(database)).Read();
        if (policy.BlocksOutboundNotification(row.GetValueOrDefault("tlp")))
            return 0;

        var isTimeCritical = string.Equals(
            ArticleCategories.Normalize(row["category"]),
            ArticleCategories.TimeCritical,
            StringComparison.Ordinal);

        var followMatches = MatchArticleFollows(row["analysis_json"]);
        var hasFollowMatch = followMatches.Reasons.Length > 0;
        if (!isTimeCritical && !hasFollowMatch)
            return 0;

        var summary = NotificationFormatter.SingleLine(row["title"], 180);
        var now = DateTimeOffset.UtcNow.ToString("O");
        var queued = 0;

        foreach (var channel in activeChannels)
        {
            var matchedTriggers = new List<string>();
            if (isTimeCritical && channel.SupportsTrigger(NotificationTriggers.TimeCritical))
                matchedTriggers.Add(NotificationTriggers.TimeCritical);
            if (hasFollowMatch && channel.SupportsTrigger(NotificationTriggers.FollowedMatch))
                matchedTriggers.Add(NotificationTriggers.FollowedMatch);
            if (matchedTriggers.Count == 0) continue;

            var inserted = database.Execute("""
                INSERT OR IGNORE INTO notification_deliveries(
                    target_type,target_id,channel_id,channel_name,transport,triggers_json,payload_summary,status,attempt_count,created_utc,updated_utc
                ) VALUES('article',?,?,?,?,?,?,'pending',0,?,?)
                """,
                articleId,
                channel.Id,
                channel.Name,
                channel.Transport,
                JsonSerializer.Serialize(matchedTriggers),
                summary,
                now,
                now);
            queued += inserted;
        }

        if (queued > 0) NotifyPending();
        return queued;
    }

    public int EvaluateBriefing(long briefingId)
    {
        if (!settings.IsGloballyEnabled) return 0;
        var activeChannels = settings.ReadChannels()
            .Where(c => c.IsActive && c.SupportsTrigger(NotificationTriggers.Briefing))
            .ToArray();
        if (activeChannels.Length == 0) return 0;

        var row = database.Query("SELECT id,title,article_ids_json,article_snapshot_json FROM briefings WHERE id=?", briefingId).FirstOrDefault();
        if (row is null) return 0;

        var policy = (tlpPolicy ?? new TlpPolicyService(database)).Read();
        if (IsBriefingBlockedByTlp(row, policy))
            return 0;

        var summary = NotificationFormatter.SingleLine(row["title"], 180);
        var triggersJson = JsonSerializer.Serialize(new[] { NotificationTriggers.Briefing });
        var now = DateTimeOffset.UtcNow.ToString("O");
        var queued = 0;

        foreach (var channel in activeChannels)
        {
            var inserted = database.Execute("""
                INSERT OR IGNORE INTO notification_deliveries(
                    target_type,target_id,channel_id,channel_name,transport,triggers_json,payload_summary,status,attempt_count,created_utc,updated_utc
                ) VALUES('briefing',?,?,?,?,?,?,'pending',0,?,?)
                """,
                briefingId,
                channel.Id,
                channel.Name,
                channel.Transport,
                triggersJson,
                summary,
                now,
                now);
            queued += inserted;
        }

        if (queued > 0) NotifyPending();
        return queued;
    }

    public bool RetryDelivery(long deliveryId)
    {
        var changed = database.Execute(
            "UPDATE notification_deliveries SET status='pending',last_error=NULL,updated_utc=? WHERE id=? AND status='failed'",
            DateTimeOffset.UtcNow.ToString("O"),
            deliveryId);
        if (changed > 0) NotifyPending();
        return changed > 0;
    }

    public async Task<int> ProcessPendingAsync(CancellationToken cancellationToken)
    {
        var pending = database.Query("SELECT * FROM notification_deliveries WHERE status='pending' ORDER BY id ASC LIMIT 50");
        if (pending.Count == 0) return 0;

        var channelsById = settings.ReadChannels().ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var processed = 0;

        foreach (var row in pending)
        {
            if (cancellationToken.IsCancellationRequested) break;
            var id = long.Parse(row["id"]!, CultureInfo.InvariantCulture);
            var channelId = row["channel_id"] ?? "";
            if (!channelsById.TryGetValue(channelId, out var channel) || !channel.ConfigEnabled || !channel.IsValid)
            {
                MarkFailed(id, channel?.ValidationError ?? "Notification channel is no longer configured or enabled in deployment configuration.");
                processed++;
                continue;
            }

            if (row["target_type"] != "test" && (!settings.IsGloballyEnabled || !channel.EffectiveEnabled))
            {
                MarkFailed(id, "Notification channel was paused before delivery.");
                processed++;
                continue;
            }

            var targetType = row["target_type"] ?? "";
            var targetId = long.TryParse(row["target_id"], out var parsedTargetId) ? parsedTargetId : 0;
            var triggers = ReadTriggers(row["triggers_json"]);
            var result = await DeliverRowAsync(id, targetType, targetId, triggers, channel, requestBaseUrl: null, cancellationToken);
            if (!result.Success)
                logger.LogWarning("Outbound notification delivery {DeliveryId} for {TargetType}#{TargetId} on channel {ChannelId} failed: {Error}",
                    id, targetType, targetId, channel.Id, result.Message);
            processed++;
        }

        return processed;
    }

    public async Task<NotificationSendResult> SendTestAsync(string channelId, string? requestBaseUrl, CancellationToken cancellationToken)
    {
        var channel = settings.GetChannel(channelId);
        if (channel is null)
            return new NotificationSendResult(false, $"Notification channel '{channelId}' was not found.");
        if (!channel.ConfigEnabled)
            return new NotificationSendResult(false, $"Notification channel '{channel.Name}' is disabled in deployment configuration.");
        if (!channel.IsValid)
            return new NotificationSendResult(false, $"Notification channel '{channel.Name}' has a configuration error: {channel.ValidationError}");

        var now = DateTimeOffset.UtcNow.ToString("O");
        long deliveryId = 0;
        database.Transaction(() =>
        {
            database.Execute("""
                INSERT INTO notification_deliveries(
                    target_type,target_id,channel_id,channel_name,transport,triggers_json,payload_summary,status,attempt_count,created_utc,updated_utc
                ) VALUES('test',0,?,?,?,?,?,'pending',0,?,?)
                """,
                channel.Id,
                channel.Name,
                channel.Transport,
                JsonSerializer.Serialize(new[] { NotificationTriggers.Test }),
                $"Test probe ({channel.Name})",
                now,
                now);
            deliveryId = long.Parse(database.Query("SELECT last_insert_rowid() AS id").Single()["id"]!, CultureInfo.InvariantCulture);
            database.Execute("""
                DELETE FROM notification_deliveries
                WHERE target_type='test'
                  AND id NOT IN (SELECT id FROM notification_deliveries WHERE target_type='test' ORDER BY id DESC LIMIT ?)
                """, RetainedTestRows);
        });

        return await DeliverRowAsync(deliveryId, "test", 0, [NotificationTriggers.Test], channel, requestBaseUrl, cancellationToken);
    }

    public IReadOnlyDictionary<string, NotificationDeliverySummary> ReadLatestByChannel()
    {
        var rows = database.Query("""
            SELECT d.*
            FROM notification_deliveries d
            INNER JOIN (
                SELECT channel_id, MAX(id) AS max_id
                FROM notification_deliveries
                GROUP BY channel_id
            ) latest ON latest.max_id = d.id
            """);
        return rows.Select(MapSummary).ToDictionary(x => x.ChannelId, StringComparer.OrdinalIgnoreCase);
    }

    public IReadOnlyList<NotificationDeliverySummary> ReadRecentDeliveries(int limit = 20)
    {
        var clamped = Math.Clamp(limit, 1, 100);
        return database.Query("SELECT * FROM notification_deliveries ORDER BY id DESC LIMIT ?", clamped)
            .Select(MapSummary)
            .ToArray();
    }

    internal NotificationPayload? BuildPayload(string targetType, long targetId, string[] triggers, NotificationChannelConfig channel, string? requestBaseUrl = null)
    {
        var baseUrl = settings.ResolveAppBaseUrl(requestBaseUrl);
        return targetType switch
        {
            "article" => BuildArticlePayload(targetId, triggers, baseUrl),
            "briefing" => BuildBriefingPayload(targetId, baseUrl),
            "test" => NotificationFormatter.CreateTestPayload(channel, baseUrl),
            _ => null
        };
    }

    private async Task<NotificationSendResult> DeliverRowAsync(
        long deliveryId,
        string targetType,
        long targetId,
        string[] triggers,
        NotificationChannelConfig channel,
        string? requestBaseUrl,
        CancellationToken cancellationToken)
    {
        try
        {
            var policy = (tlpPolicy ?? new TlpPolicyService(database)).Read();
            if (targetType == "article")
            {
                var articleTlp = database.Query("SELECT COALESCE(tlp,'TLP:CLEAR') AS tlp FROM articles WHERE id=?", targetId).FirstOrDefault()?.GetValueOrDefault("tlp");
                if (articleTlp is not null && policy.BlocksOutboundNotification(articleTlp))
                {
                    var blocked = $"Blocked outbound notification by TLP policy ({TlpLevels.Normalize(articleTlp)} >= {policy.ExportBlockThreshold}).";
                    MarkFailed(deliveryId, blocked);
                    return new NotificationSendResult(false, blocked);
                }
            }
            else if (targetType == "briefing")
            {
                var briefingRow = database.Query("SELECT article_ids_json,article_snapshot_json FROM briefings WHERE id=?", targetId).FirstOrDefault();
                if (briefingRow is not null && IsBriefingBlockedByTlp(briefingRow, policy))
                {
                    var blocked = $"Blocked outbound briefing notification by TLP policy (>= {policy.ExportBlockThreshold}).";
                    MarkFailed(deliveryId, blocked);
                    return new NotificationSendResult(false, blocked);
                }
            }

            var payload = BuildPayload(targetType, targetId, triggers, channel, requestBaseUrl);
            if (payload is null)
            {
                const string missingError = "Target article or briefing no longer exists.";
                MarkFailed(deliveryId, missingError);
                return new NotificationSendResult(false, missingError);
            }

            if (channel.Transport == NotificationTransports.Smtp)
            {
                var mail = NotificationFormatter.FormatSmtp(channel.Smtp!, payload);
                await _smtp.SendAsync(mail, DeliveryTimeout, cancellationToken);
            }
            else
            {
                var body = NotificationFormatter.FormatHttpJson(channel.Transport, payload);
                if (channel.AllowPrivateDestinations)
                {
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    deadline.CancelAfter(DeliveryTimeout);
                    try
                    {
                        await SafePublicFetcher.SendWebhookPostAsync(_privateHttpClient, new Uri(channel.Url!), body, channel.Headers, deadline.Token);
                    }
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                    {
                        throw new TimeoutException("Webhook delivery exceeded its deadline.");
                    }
                }
                else
                {
                    await fetcher.PostJsonAsync(channel.Url!, body, channel.Headers, DeliveryTimeout, cancellationToken);
                }
            }

            var sentAt = DateTimeOffset.UtcNow.ToString("O");
            database.Execute(
                "UPDATE notification_deliveries SET status='sent',attempt_count=attempt_count+1,last_error=NULL,updated_utc=?,sent_utc=? WHERE id=?",
                sentAt,
                sentAt,
                deliveryId);
            return new NotificationSendResult(true, $"Notification delivered to {channel.Name} ({NotificationTransports.DisplayName(channel.Transport)}).");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            var sanitized = SanitizeError(ex, channel);
            MarkFailed(deliveryId, sanitized);
            return new NotificationSendResult(false, sanitized);
        }
    }

    private bool IsBriefingBlockedByTlp(Dictionary<string, string?> briefingRow, TlpPolicySettings policy)
    {
        if (!policy.BlockRestrictedNotifications || !TlpLevels.IsValid(policy.ExportBlockThreshold)) return false;
        try
        {
            var snapshotArticles = JsonSerializer.Deserialize<BriefingArticle[]>(briefingRow.GetValueOrDefault("article_snapshot_json") ?? "[]") ?? [];
            if (snapshotArticles.Any(a => policy.BlocksOutboundNotification(a.Tlp))) return true;
        }
        catch (JsonException) { }
        try
        {
            var ids = (JsonSerializer.Deserialize<string[]>(briefingRow.GetValueOrDefault("article_ids_json") ?? "[]") ?? [])
                .Select(x => long.TryParse(x, out var id) ? id : 0).Where(x => x > 0).ToArray();
            if (ids.Length > 0)
            {
                var rows = database.Query($"SELECT COALESCE(tlp,'TLP:CLEAR') AS tlp FROM articles WHERE id IN ({string.Join(',', ids.Select(_ => "?"))})", ids.Cast<object?>().ToArray());
                if (rows.Any(r => policy.BlocksOutboundNotification(r.GetValueOrDefault("tlp")))) return true;
            }
        }
        catch (JsonException) { }
        return false;
    }

    private void MarkFailed(long deliveryId, string error)
    {
        var truncated = NotificationFormatter.SingleLine(error, 600);
        database.Execute(
            "UPDATE notification_deliveries SET status='failed',attempt_count=attempt_count+1,last_error=?,updated_utc=? WHERE id=?",
            truncated,
            DateTimeOffset.UtcNow.ToString("O"),
            deliveryId);
    }

    private NotificationPayload? BuildArticlePayload(long articleId, string[] triggers, string? baseUrl)
    {
        var row = database.Query(
            "SELECT id,title,url,summary,published_utc,first_seen_utc,feed_title,category,analysis_json FROM articles WHERE id=?",
            articleId).FirstOrDefault();
        if (row is null) return null;

        var title = NotificationFormatter.SingleLine(row["title"], NotificationPayload.MaxTitleLength);
        if (title.Length == 0) title = $"Article #{articleId}";
        var category = ArticleCategories.Normalize(row["category"]);
        var analysisJson = row["analysis_json"];
        var rawSummary = row["summary"] ?? "";

        JsonDocument? doc = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(analysisJson))
                doc = JsonDocument.Parse(analysisJson);

            var overview = doc?.RootElement.TryGetProperty("summary", out var sumNode) == true &&
                           sumNode.TryGetProperty("overview", out var overviewNode) &&
                           overviewNode.ValueKind == JsonValueKind.String
                ? overviewNode.GetString() ?? rawSummary
                : rawSummary;

            if (doc is not null)
                overview = BriefingIndicators.DefangText(overview, [doc.RootElement]);

            var followMatches = MatchArticleFollows(analysisJson);
            var detectionCount = database.ScalarInt("SELECT COUNT(*) FROM detections WHERE article_id=? AND archived=0", articleId);

            var cveEnrichments = VulnerabilityEnrichmentStore.ReadAllEnriched(database);
            var vulnSummary = VulnerabilityEnrichmentStore.SummarizeArticle(analysisJson, cveEnrichments);
            var vulns = vulnSummary.Cves
                .OrderByDescending(c => c.InKev)
                .ThenByDescending(c => c.KnownRansomware)
                .ThenByDescending(c => c.EpssScore ?? -1)
                .Take(NotificationPayload.MaxCves)
                .Select(c =>
                {
                    var detail = c.SummaryTooltip();
                    return detail is null ? c.CveId : $"{c.CveId} ({detail})";
                })
                .ToArray();

            var (allIocs, iocOverview) = ReadArticleIocs(articleId, doc);
            var cappedIocs = PrioritizeIocs(allIocs).Take(NotificationPayload.MaxIocs).ToArray();

            var sourceUrl = BriefingExport.PublicLink(row["url"]) is { } parsedSource
                ? parsedSource.AbsoluteUri
                : null;
            var appUrl = baseUrl is null
                ? null
                : $"{baseUrl}/Inbox?state=all&search={Uri.EscapeDataString(NotificationFormatter.Truncate(row["title"], 120))}&groupView=articles#article-{articleId}";

            var eventName = triggers.Contains(NotificationTriggers.TimeCritical, StringComparer.Ordinal)
                ? "time_critical_article"
                : "followed_entity_article";

            var publishedUtc = row["published_utc"] ?? row["first_seen_utc"] ?? "";
            var subheadlineParts = new List<string> { category };
            if (!string.IsNullOrWhiteSpace(row["feed_title"])) subheadlineParts.Add(row["feed_title"]!);
            if (DateTimeOffset.TryParse(publishedUtc, out var dt))
                subheadlineParts.Add(dt.ToUniversalTime().ToString("dd MMM yyyy · HH:mm 'UTC'", CultureInfo.InvariantCulture));

            return new NotificationPayload(
                Kind: "article",
                EventName: eventName,
                GeneratedUtc: DateTimeOffset.UtcNow,
                Headline: title,
                Subheadline: string.Join(" · ", subheadlineParts),
                Summary: NotificationFormatter.Truncate(overview, NotificationPayload.MaxSummaryLength),
                Triggers: triggers,
                AppUrl: appUrl,
                SourceUrl: sourceUrl,
                ArticleId: articleId,
                FeedTitle: row["feed_title"],
                PublishedUtc: publishedUtc,
                Category: category,
                MatchedVendors: followMatches.Vendors,
                MatchedIndustries: followMatches.Industries,
                MatchedProducts: followMatches.Products,
                MatchReasons: followMatches.Reasons.Take(NotificationPayload.MaxMatchReasons).ToArray(),
                DetectionCount: detectionCount,
                Vulnerabilities: vulns,
                TotalIocCount: allIocs.Length,
                IocOverview: iocOverview,
                DefangedIocs: cappedIocs);
        }
        finally
        {
            doc?.Dispose();
        }
    }

    private NotificationPayload? BuildBriefingPayload(long briefingId, string? baseUrl)
    {
        var briefing = database.Query("SELECT * FROM briefings WHERE id=?", briefingId).FirstOrDefault();
        if (briefing is null) return null;

        var title = NotificationFormatter.SingleLine(briefing["title"], NotificationPayload.MaxTitleLength);
        if (title.Length == 0) title = $"Daily threat briefing #{briefingId}";

        BriefingArticle[] articles = [];
        try { articles = JsonSerializer.Deserialize<BriefingArticle[]>(briefing.GetValueOrDefault("article_snapshot_json") ?? "[]") ?? []; }
        catch (JsonException) { articles = []; }

        var detections = briefing.GetValueOrDefault("detections_snapshot_json") is { } detJson
            ? BriefingView.ReadDetections(detJson)
            : [];
        var iocs = briefing.GetValueOrDefault("iocs_snapshot_json") is { } iocJson
            ? BriefingView.ReadIocs(iocJson)
            : [];

        var mappedIocs = iocs
            .Select(i => new NotificationIocItem(i.Type, BriefingIndicators.Defang(i.Type, i.Value), i.Role))
            .ToArray();
        var cappedIocs = PrioritizeIocs(mappedIocs).Take(NotificationPayload.MaxIocs).ToArray();

        var articleItems = articles
            .Take(NotificationPayload.MaxBriefingArticles)
            .Select(a =>
            {
                var matchedParts = new List<string>();
                if (!string.IsNullOrWhiteSpace(a.VendorMatches)) matchedParts.Add($"Vendors: {a.VendorMatches}");
                if (!string.IsNullOrWhiteSpace(a.IndustryMatches)) matchedParts.Add($"Industries: {a.IndustryMatches}");
                if (!string.IsNullOrWhiteSpace(a.ProductMatches)) matchedParts.Add($"Products: {a.ProductMatches}");
                var link = BriefingExport.PublicLink(a.Url)?.AbsoluteUri;
                return new NotificationBriefingArticleItem(
                    a.Id,
                    NotificationFormatter.SingleLine(a.Title, 140),
                    link,
                    NotificationFormatter.Truncate(string.Join(" · ", matchedParts), 120));
            })
            .ToArray();

        var iocOverview = string.IsNullOrWhiteSpace(briefing["ioc_summary"])
            ? SummarizeIocs(mappedIocs)
            : NotificationFormatter.Truncate(briefing["ioc_summary"], 250);

        return new NotificationPayload(
            Kind: "briefing",
            EventName: "daily_briefing",
            GeneratedUtc: DateTimeOffset.UtcNow,
            Headline: title,
            Subheadline: $"Daily briefing · {articles.Length} article(s) · {detections.Length} detection draft(s) · {mappedIocs.Length} indicator(s)",
            Summary: NotificationFormatter.Truncate(briefing["executive_summary"], NotificationPayload.MaxSummaryLength),
            Triggers: [NotificationTriggers.Briefing],
            AppUrl: baseUrl is null ? null : $"{baseUrl}/briefings/{briefingId}",
            SourceUrl: null,
            DetectionCount: detections.Length,
            DetectionTitles: detections.Take(NotificationPayload.MaxDetections).Select(d => NotificationFormatter.SingleLine(d.Title, 100)).ToArray(),
            TotalArticleCount: articles.Length,
            BriefingArticles: articleItems,
            TotalIocCount: mappedIocs.Length,
            IocOverview: iocOverview,
            DefangedIocs: cappedIocs,
            BriefingId: briefingId,
            WindowStartUtc: briefing["window_start_utc"],
            WindowEndUtc: briefing["window_end_utc"]);
    }

    private (string[] Vendors, string[] Industries, string[] Products, string[] Reasons) MatchArticleFollows(string? analysisJson)
    {
        if (string.IsNullOrWhiteSpace(analysisJson))
            return ([], [], [], []);

        var follows = database.Query("SELECT kind,name FROM briefing_follows WHERE is_enabled=1");
        if (follows.Count == 0)
            return ([], [], [], []);

        try
        {
            using var doc = JsonDocument.Parse(analysisJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return ([], [], [], []);

            var vendors = MatchKind(follows, "vendor", IocIndex.Values(root, "vendors"));
            var industries = MatchKind(follows, "industry", IocIndex.Values(root, "industries"));
            var products = MatchKind(follows, "product", IocIndex.Values(root, "products"));

            var reasons = new List<string>();
            reasons.AddRange(vendors.Select(v => $"Vendor: {v}"));
            reasons.AddRange(industries.Select(i => $"Industry: {i}"));
            reasons.AddRange(products.Select(p => $"Product: {p}"));

            return (vendors, industries, products, reasons.ToArray());
        }
        catch (JsonException)
        {
            return ([], [], [], []);
        }
    }

    private static string[] MatchKind(IReadOnlyList<Dictionary<string, string?>> follows, string kind, string[] candidates)
    {
        var matched = new List<string>();
        foreach (var follow in follows.Where(x => x["kind"] == kind))
        {
            var followName = follow["name"];
            if (string.IsNullOrWhiteSpace(followName)) continue;
            if (candidates.Any(c => BriefingMatcher.MatchReason(followName, c) is not null))
                matched.Add(followName);
        }
        return matched.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private (NotificationIocItem[] Items, string Overview) ReadArticleIocs(long articleId, JsonDocument? doc)
    {
        if (doc is null || !doc.RootElement.TryGetProperty("iocs", out var iocs) || iocs.ValueKind != JsonValueKind.Array)
            return ([], "No indicators extracted.");

        var exclusions = IocExclusionMatcher.Load(database);
        var idString = articleId.ToString(CultureInfo.InvariantCulture);
        var dismissed = database.Query("SELECT ioc_type,ioc_value FROM ioc_dismissals WHERE article_id=?", articleId)
            .Select(row => IocIndex.DismissalKey(idString, row["ioc_type"] ?? "", row["ioc_value"] ?? ""))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var roleOverrides = database.Query("SELECT ioc_type,ioc_value,role FROM ioc_role_overrides WHERE article_id=?", articleId)
            .ToDictionary(
                row => IocIndex.DismissalKey(idString, row["ioc_type"] ?? "", row["ioc_value"] ?? ""),
                row => row["role"] ?? "",
                StringComparer.OrdinalIgnoreCase);

        var items = new List<NotificationIocItem>();
        foreach (var ioc in iocs.EnumerateArray())
        {
            var type = ioc.TryGetProperty("type", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString()?.Trim() ?? "" : "";
            var value = ioc.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()?.Trim() ?? "" : "";
            if (type.Length == 0 || value.Length == 0) continue;

            var normalized = ioc.TryGetProperty("normalized_value", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString() : null;
            if (!IndicatorNormalization.Matches(type, value, normalized)) normalized = null;
            if (exclusions.Excludes(type, value, normalized)) continue;

            var key = IocIndex.DismissalKey(idString, type, value);
            if (dismissed.Contains(key)) continue;

            var originalRole = ioc.TryGetProperty("role", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString()?.Trim() ?? "unknown" : "unknown";
            var effectiveRole = roleOverrides.TryGetValue(key, out var overrideRole) && overrideRole.Length > 0 ? overrideRole : originalRole;
            items.Add(new NotificationIocItem(type, BriefingIndicators.Defang(type, value), effectiveRole));
        }

        var distinct = items
            .GroupBy(x => (Type: x.Type.ToLowerInvariant(), x.DefangedValue, Role: x.Role.ToLowerInvariant()))
            .Select(g => g.First())
            .ToArray();
        return (distinct, SummarizeIocs(distinct));
    }

    private static IEnumerable<NotificationIocItem> PrioritizeIocs(IEnumerable<NotificationIocItem> items) =>
        items.OrderBy(i => i.Role.ToLowerInvariant() switch
        {
            "malicious" => 0,
            "suspicious" => 1,
            "unknown" => 2,
            _ => 3
        })
        .ThenBy(i => i.Type, StringComparer.OrdinalIgnoreCase)
        .ThenBy(i => i.DefangedValue, StringComparer.Ordinal);

    private static string SummarizeIocs(IReadOnlyList<NotificationIocItem> items)
    {
        if (items.Count == 0) return "No indicators extracted.";
        var groups = items
            .GroupBy(x => (x.Role.ToLowerInvariant(), x.Type.ToLowerInvariant()))
            .OrderBy(g => g.Key.Item1 switch { "malicious" => 0, "suspicious" => 1, "unknown" => 2, _ => 3 })
            .ThenBy(g => g.Key.Item2, StringComparer.OrdinalIgnoreCase)
            .Select(g => $"{g.Count()} {g.Key.Item1} {g.Key.Item2}");
        return string.Join(", ", groups);
    }

    private static string SanitizeError(Exception ex, NotificationChannelConfig channel)
    {
        var message = ex.Message;
        if (!string.IsNullOrWhiteSpace(channel.Url))
            message = message.Replace(channel.Url, channel.MaskDestination(), StringComparison.OrdinalIgnoreCase);
        if (channel.Smtp is { Password.Length: > 0 } smtp)
            message = message.Replace(smtp.Password, "[redacted]", StringComparison.Ordinal);
        return string.IsNullOrWhiteSpace(message) ? ex.GetType().Name : message;
    }

    private static string[] ReadTriggers(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try { return JsonSerializer.Deserialize<string[]>(json) ?? []; }
        catch (JsonException) { return []; }
    }

    private static NotificationDeliverySummary MapSummary(Dictionary<string, string?> row) => new(
        long.Parse(row["id"]!, CultureInfo.InvariantCulture),
        row["target_type"] ?? "",
        long.TryParse(row["target_id"], out var tid) ? tid : 0,
        row["channel_id"] ?? "",
        row["channel_name"] ?? "",
        row["transport"] ?? "",
        ReadTriggers(row["triggers_json"]),
        row["payload_summary"] ?? "",
        row["status"] ?? "pending",
        int.TryParse(row["attempt_count"], out var attempts) ? attempts : 0,
        row["last_error"],
        row["created_utc"] ?? "",
        row["updated_utc"] ?? "",
        row["sent_utc"]);

    public void Dispose() => _privateHttpClient.Dispose();
}

public sealed class NotificationWorker(NotificationService notifications, ILogger<NotificationWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await notifications.ProcessPendingAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Outbound notification worker iteration failed");
            }

            using var delay = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            delay.CancelAfter(TimeSpan.FromSeconds(30));
            try
            {
                await notifications.Wakeups.WaitToReadAsync(delay.Token);
                while (notifications.Wakeups.TryRead(out _)) { }
            }
            catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
            {
                // Periodic sweep interval elapsed.
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }
}
