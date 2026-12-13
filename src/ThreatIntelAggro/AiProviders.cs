using System.ClientModel;
using System.ClientModel.Primitives;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;
using OpenAI;
using OpenAI.Responses;

#pragma warning disable OPENAI001 // The OpenAI Responses client and its M.E.AI adapter are marked experimental; the app depends on them deliberately.

namespace ThreatIntelAggro;

public static class AiProviderIds
{
    public const string OpenAI = "openai";
    public const string Local = "local";

    public static string DisplayName(string provider) => provider switch
    {
        OpenAI => "OpenAI",
        Local => "Local / Self-Hosted",
        _ => provider
    };
}

/// <summary>What a provider can do, declared by the app rather than discovered.</summary>
public sealed record AiProviderCapabilities(bool ForceSearch, bool Background, bool IsLocal = false, bool HostedSearch = true);

/// <summary>
/// An AI provider call failed. The message is composed by the app and names the provider ID,
/// never the endpoint or a key.
/// </summary>
public sealed class AiProviderException(string message, HttpStatusCode? statusCode, string? responseBody = null, bool retryable = true)
    : HttpRequestException(message, null, statusCode)
{
    public string? ResponseBody { get; } = responseBody;

    /// <summary>False when asking again cannot help, such as a response body that is not readable at all.</summary>
    public bool Retryable { get; } = retryable;
}

/// <summary>Provider ID → chat client, credential and model list, built from configuration only. Credentials and endpoints are never taken from the UI.</summary>
public sealed class AiProviderRegistry(IConfiguration configuration, IHttpClientFactory clients)
{
    public const string OpenAIHttpClientName = "AI.OpenAI";
    public const string LocalHttpClientName = "AI.Local";
    private readonly object _gate = new();
    private (string Key, OpenAIClient Client)? _openAi;
    private (string Endpoint, string Key, OpenAIClient Client)? _local;

    public string? OpenAIApiKey => First(configuration["AI:Providers:OpenAI:ApiKey"], configuration["OpenAI:ApiKey"], Environment.GetEnvironmentVariable("OPENAI_API_KEY"));
    public string? LocalEndpoint => First(configuration["AI:Providers:Local:Endpoint"], Environment.GetEnvironmentVariable("LOCAL_AI_ENDPOINT"));
    public string? LocalApiKey => First(configuration["AI:Providers:Local:ApiKey"], Environment.GetEnvironmentVariable("LOCAL_AI_API_KEY"));
    public string? LocalDefaultModel => First(configuration["AI:Providers:Local:Model"], Environment.GetEnvironmentVariable("LOCAL_AI_MODEL"));

    private bool HasValidLocalEndpoint =>
        Uri.TryCreate(LocalEndpoint, UriKind.Absolute, out var uri) &&
        uri.Scheme is "http" or "https" &&
        string.IsNullOrEmpty(uri.UserInfo);

    public bool IsConfigured(string provider) => provider switch
    {
        AiProviderIds.OpenAI => OpenAIApiKey is not null,
        AiProviderIds.Local => HasValidLocalEndpoint,
        _ => false
    };

    public bool AnyConfigured => AiModelSettings.KnownProviders.Any(IsConfigured);

    public IReadOnlyList<string> ConfiguredProviders => AiModelSettings.KnownProviders.Where(IsConfigured).ToArray();

    public AiProviderCapabilities Capabilities(string provider) => provider switch
    {
        AiProviderIds.OpenAI => new(ForceSearch: true, Background: true, IsLocal: false, HostedSearch: true),
        AiProviderIds.Local => new(ForceSearch: false, Background: false, IsLocal: true, HostedSearch: false),
        _ => throw new InvalidOperationException($"AI provider '{provider}' is not supported.")
    };

    /// <summary>What each provider retains, shown beside it in Settings.</summary>
    public static string RetentionNote(string provider) => provider switch
    {
        AiProviderIds.OpenAI => "Requests send store: false. Background analysis keeps a response briefly on OpenAI so it can be polled.",
        AiProviderIds.Local => "Requests stay on your configured local/self-hosted OpenAI-compatible endpoint (AI:Providers:Local:Endpoint). No hosted web search is sent.",
        _ => ""
    };

    /// <summary>The highest output cap the app accepts for a provider.</summary>
    public static int MaxOutputTokensLimit(string provider) => provider switch
    {
        AiProviderIds.OpenAI => 64000,
        AiProviderIds.Local => 64000,
        _ => 0
    };

    /// <summary>The configured output cap for a provider, or null when none is configured.</summary>
    public int? ConfiguredMaxOutputTokens(string provider)
    {
        var keys = provider switch
        {
            AiProviderIds.OpenAI => new[] { configuration["AI:Providers:OpenAI:MaxOutputTokens"], configuration["OpenAI:MaxOutputTokens"] },
            AiProviderIds.Local => new[] { configuration["AI:Providers:Local:MaxOutputTokens"] },
            _ => Array.Empty<string?>()
        };
        foreach (var value in keys)
            if (!string.IsNullOrWhiteSpace(value) && int.TryParse(value, out var cap)) return Math.Clamp(cap, 1000, MaxOutputTokensLimit(provider));
        return null;
    }

    public IChatClient GetChatClient(string provider, string? model = null) => provider switch
    {
        AiProviderIds.OpenAI => OpenAIClientFor().GetResponsesClient().AsIChatClient(),
        AiProviderIds.Local => OpenAIClientForLocal().GetChatClient(string.IsNullOrWhiteSpace(model) ? (LocalDefaultModel ?? "local-model") : model).AsIChatClient(),
        _ => throw new InvalidOperationException($"AI provider '{provider}' is not supported.")
    };

    /// <summary>The OpenAI Responses client itself, for fetching a stored response by ID (rows saved before resume handles existed).</summary>
    public ResponsesClient GetOpenAIResponsesClient() => OpenAIClientFor().GetResponsesClient();

    public async Task<IReadOnlyList<string>> ListModelsAsync(string provider, CancellationToken cancellationToken)
    {
        try
        {
            var ids = provider switch
            {
                AiProviderIds.OpenAI => await ListOpenAIModelsAsync(cancellationToken),
                AiProviderIds.Local => await ListLocalModelsAsync(cancellationToken),
                _ => throw new InvalidOperationException($"AI provider '{provider}' is not supported.")
            };
            return ids
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .OrderBy(id => id, StringComparer.Ordinal)
                .ToArray();
        }
        catch (Exception ex) when (AiStageRunner.MapProviderException(provider, "model-list", ex) is { } mapped)
        {
            throw mapped;
        }
    }

    private async Task<IEnumerable<string>> ListOpenAIModelsAsync(CancellationToken cancellationToken)
    {
        var models = await OpenAIClientFor().GetOpenAIModelClient().GetModelsAsync(cancellationToken);
        return models.Value.Select(model => model.Id);
    }

    private async Task<IEnumerable<string>> ListLocalModelsAsync(CancellationToken cancellationToken)
    {
        var models = await OpenAIClientForLocal().GetOpenAIModelClient().GetModelsAsync(cancellationToken);
        return models.Value.Select(model => model.Id);
    }

    private OpenAIClient OpenAIClientForLocal()
    {
        if (!HasValidLocalEndpoint)
            throw new InvalidOperationException("AI provider 'local' has no valid configured endpoint (AI:Providers:Local:Endpoint).");
        var endpoint = LocalEndpoint!.Trim();
        var key = LocalApiKey ?? "local";
        lock (_gate)
        {
            if (_local is { } cached && cached.Endpoint == endpoint && cached.Key == key) return cached.Client;
            var options = new OpenAIClientOptions
            {
                Endpoint = new Uri(endpoint, UriKind.Absolute),
                Transport = new HttpClientPipelineTransport(clients.CreateClient(LocalHttpClientName)),
                RetryPolicy = new ClientRetryPolicy(0),
                NetworkTimeout = TimeSpan.FromMinutes(30)
            };
            options.AddPolicy(new RawResponseCapture(), PipelinePosition.PerCall);
            var client = new OpenAIClient(new ApiKeyCredential(key), options);
            _local = (endpoint, key, client);
            return client;
        }
    }

    private OpenAIClient OpenAIClientFor()
    {
        var key = OpenAIApiKey ?? throw new InvalidOperationException("AI provider 'openai' has no configured credential.");
        lock (_gate)
        {
            if (_openAi is { } cached && cached.Key == key) return cached.Client;
            var options = new OpenAIClientOptions
            {
                // Our own HttpClient, so the app keeps control of the transport (and tests can intercept it), and
                // no SDK retries: the app keeps its own retry and polling policy, and tests intercept calls at the HTTP level.
                Transport = new HttpClientPipelineTransport(clients.CreateClient(OpenAIHttpClientName)),
                RetryPolicy = new ClientRetryPolicy(0),
                NetworkTimeout = TimeSpan.FromMinutes(30)
            };
            options.AddPolicy(new PollIncludesSearchSources(), PipelinePosition.PerCall);
            options.AddPolicy(new RawResponseCapture(), PipelinePosition.PerCall);
            var client = new OpenAIClient(new ApiKeyCredential(key), options);
            _openAi = (key, client);
            return client;
        }
    }

    private static string? First(params string?[] values) => values.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
}

/// <summary>
/// A background response polled with <c>GET /responses/{id}</c> returns web-search sources only when the poll itself
/// asks for them (captured 2026-11-30, <c>Fixtures/ProviderCaptures/openai-background-get-completed-with-sources.json</c>). The
/// adapter's continuation path cannot pass <c>include</c>, so it is added here.
/// </summary>
internal sealed class PollIncludesSearchSources : PipelinePolicy
{
    private const string Include = "include[]=web_search_call.action.sources";

    public override void Process(PipelineMessage message, IReadOnlyList<PipelinePolicy> pipeline, int currentIndex)
    {
        AddInclude(message);
        ProcessNext(message, pipeline, currentIndex);
    }

    public override ValueTask ProcessAsync(PipelineMessage message, IReadOnlyList<PipelinePolicy> pipeline, int currentIndex)
    {
        AddInclude(message);
        return ProcessNextAsync(message, pipeline, currentIndex);
    }

    private static void AddInclude(PipelineMessage message)
    {
        var request = message.Request;
        if (request.Method != "GET" || request.Uri is not { } uri) return;
        var segments = uri.AbsolutePath.TrimEnd('/').Split('/');
        if (segments.Length < 2 || segments[^2] != "responses" || uri.Query.Contains("include", StringComparison.Ordinal)) return;
        request.Uri = new Uri(uri.AbsoluteUri + (string.IsNullOrEmpty(uri.Query) ? "?" : "&") + Include);
    }
}

/// <summary>
/// Records the raw body of the provider response for the current call, so the runner can store a failed response's
/// error exactly as the provider sent it, as it did before the SDK was introduced.
/// </summary>
internal sealed class RawResponseCapture : PipelinePolicy
{
    public static readonly AsyncLocal<StrongBox<string?>?> Current = new();

    public override void Process(PipelineMessage message, IReadOnlyList<PipelinePolicy> pipeline, int currentIndex)
    {
        ProcessNext(message, pipeline, currentIndex);
        Record(message);
    }

    public override async ValueTask ProcessAsync(PipelineMessage message, IReadOnlyList<PipelinePolicy> pipeline, int currentIndex)
    {
        await ProcessNextAsync(message, pipeline, currentIndex).ConfigureAwait(false);
        Record(message);
    }

    private static void Record(PipelineMessage message)
    {
        if (Current.Value is not { } box || message.Response is not { } response || message.BufferResponse is false) return;
        response.BufferContent();
        box.Value = response.Content.ToString();
    }
}

public enum AiSearchMode { None, Allowed, Required }

public sealed record AiImageInput(string DataUrl, string? Detail = null);

/// <summary>Article and stage identity for stages whose responses are stored in <c>analysis_responses</c>.</summary>
public sealed record AiStagePersistence(long ArticleId, long ConfigRevision);

public sealed record AiStageRequest(string StageKey, string Provider, string Model, string? Effort, string Instructions, string Input)
{
    public IReadOnlyList<AiImageInput> Images { get; init; } = [];
    /// <summary>JSON schema for structured output, or null for plain text.</summary>
    public JsonObject? Schema { get; init; }
    public string SchemaName { get; init; } = "threat_intel_output";
    public AiSearchMode Search { get; init; }
    public AiStagePersistence? Persistence { get; init; }
    /// <summary>An explicit cap for this stage. When set, the 64,000-token retry is not used.</summary>
    public int? MaxOutputTokens { get; init; }
    /// <summary>Limit for each individual provider request.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(90);
    public string Tlp { get; init; } = TlpLevels.Clear;
    public AiUsageContext? UsageContext { get; init; }
    public bool BypassBudget { get; init; }
}

public sealed record AiStageResult(string Text, string CitationsJson, string? ActualModel, long? InputTokens, long? OutputTokens);

/// <summary>
/// Runs one pipeline stage on top of <see cref="IChatClient"/>: builds the request, applies provider-specific raw
/// options, handles background mode and resume, maps errors, and extracts text, citations, usage and the actual model
/// in one place. Stages with a persistence key are stored in <c>analysis_responses</c> exactly as before.
/// </summary>
public sealed class AiStageRunner(AiProviderRegistry providers, AppDatabase db, ILogger<AiStageRunner> log, TlpPolicyService? tlpPolicy = null, AiUsageService? usageService = null)
{
    private const int OutputLimitRetryTokens = 64000;
    private const int DefaultMaxOutputTokens = 32000;
    private sealed class MaxOutputTokensException(string message) : InvalidOperationException(message) { }


    private readonly TlpPolicyService _tlpPolicy = tlpPolicy ?? new TlpPolicyService(db);
    private readonly AiUsageService _usage = usageService ?? new AiUsageService(db);

    public AiProviderRegistry Providers => providers;
    public TlpPolicyService TlpPolicy => _tlpPolicy;
    public AiUsageService Usage => _usage;

    public Task<AiStageResult> RunAsync(AiStageRequest request, CancellationToken ct)
    {
        var policy = (tlpPolicy ?? new TlpPolicyService(db)).Read();
        var tlp = TlpLevels.Normalize(request.Tlp);
        if (policy.BlocksCloudAi(tlp))
        {
            if (!providers.Capabilities(request.Provider).IsLocal)
                throw new TlpPolicyBlockedException($"Blocked AI stage '{request.StageKey}' for {tlp} data: external cloud provider '{AiProviderIds.DisplayName(request.Provider)}' is not permitted at threshold {policy.AiBlockThreshold}.");
            request = request with { Search = AiSearchMode.None, Tlp = tlp };
        }
        return request.Persistence is null ? RunOnceAsync(request, ct) : RunPersistedAsync(request, null, ct);
    }

    private async Task<AiStageResult> RunOnceAsync(AiStageRequest request, CancellationToken ct)
    {
        EnsureWithinBudget(request);
        var client = providers.GetChatClient(request.Provider, request.Model);
        var cap = request.MaxOutputTokens ?? providers.ConfiguredMaxOutputTokens(request.Provider) ?? DefaultMaxOutputTokens;
        var (response, rawBody) = await SendAsync(request, token => client.GetResponseAsync(Messages(request), Options(request, cap, background: false), token), ct);
        var state = ResponseState.From(response, rawBody);
        if (state.Status is "failed" or "cancelled" or "incomplete")
        {
            if (HasRecordedUsage(response)) RecordUsage(request, response);
            throw new InvalidOperationException(FailureMessage(response, state, request));
        }
        RecordUsage(request, response);
        var text = response.Text;
        if (string.IsNullOrWhiteSpace(text))
            throw new AiProviderException($"AI provider '{request.Provider}' returned no output for stage '{request.StageKey}'.", null, string.IsNullOrEmpty(rawBody) ? null : rawBody);
        return new AiStageResult(text, ExtractCitations(response), response.ModelId, response.Usage?.InputTokenCount, response.Usage?.OutputTokenCount);
    }

    private async Task<AiStageResult> RunPersistedAsync(AiStageRequest request, int? maxOutputTokensOverride, CancellationToken ct)
    {
        var (articleId, stageKey) = (request.Persistence!.ArticleId, request.StageKey);
        if (articleId <= 0 || string.IsNullOrWhiteSpace(stageKey)) throw new ArgumentException("Background analysis stage identity is required.");
        var requireSearch = request.Search == AiSearchMode.Required;
        var existing = db.Query("SELECT response_id,status,result_text,search_citations_json,resume_handle,actual_model,input_tokens,output_tokens FROM analysis_responses WHERE article_id=? AND stage_key=?", articleId, stageKey).FirstOrDefault();
        var reusable = existing?["status"] == "completed" && !string.IsNullOrWhiteSpace(existing["result_text"]) &&
            (!requireSearch || !string.IsNullOrWhiteSpace(existing["search_citations_json"]) && existing["search_citations_json"] != "[]" ||
                stageKey == "research" || stageKey == "article-analysis" && ContainsSearchExcerpts(existing["result_text"]));
        if (reusable) return StoredResult(existing!);

        var client = providers.GetChatClient(request.Provider, request.Model);
        if (existing is not null && existing["status"] is not ("failed" or "completed"))
        {
            var resumeHandle = existing["resume_handle"];
            var savedResponseId = existing["response_id"];
            // Rows saved before resume handles existed carry only the response ID. That response may still be
            // running or already complete, so it is polled by ID instead of paying for a new one.
            var poll = !string.IsNullOrWhiteSpace(resumeHandle) ? ContinuationPoll(client, resumeHandle)
                : !string.IsNullOrWhiteSpace(savedResponseId) && request.Provider == AiProviderIds.OpenAI ? ResponseIdPoll(savedResponseId)
                : null;
            if (poll is not null)
            {
                var resumed = await PollAsync(request, poll, ct);
                if (resumed is not null) return resumed;
            }
        }

        EnsureWithinBudget(request);
        var configuredCap = providers.ConfiguredMaxOutputTokens(request.Provider);
        var cap = maxOutputTokensOverride ?? request.MaxOutputTokens ?? configuredCap ?? DefaultMaxOutputTokens;
        db.Execute("""
            INSERT INTO analysis_responses(
                article_id,stage_key,response_id,status,result_text,error,search_citations_json,updated_utc,
                requested_model,reasoning_effort,config_revision,resume_handle,input_tokens,output_tokens,provider
            ) VALUES(?,?,NULL,'submitting',NULL,NULL,'[]',?,?,?,?,NULL,NULL,NULL,?)
            ON CONFLICT(article_id,stage_key) DO UPDATE SET
                response_id=NULL,
                status='submitting',
                result_text=NULL,
                error=NULL,
                search_citations_json='[]',
                updated_utc=excluded.updated_utc,
                requested_model=excluded.requested_model,
                reasoning_effort=excluded.reasoning_effort,
                config_revision=excluded.config_revision,
                resume_handle=NULL,
                input_tokens=NULL,
                output_tokens=NULL,
                provider=excluded.provider
            """,
            articleId, stageKey, Now(), request.Model, request.Effort, request.Persistence.ConfigRevision, request.Provider);
        var background = providers.Capabilities(request.Provider).Background;
        var (submitted, submittedBody) = await SendAsync(request, token => client.GetResponseAsync(Messages(request), Options(request, cap, background), token), ct);
        var state = ResponseState.From(submitted, submittedBody);
        if (background && string.IsNullOrWhiteSpace(submitted.ResponseId)) throw new InvalidOperationException(NoResponseIdMessage(request.Provider));
        var responseId = string.IsNullOrWhiteSpace(submitted.ResponseId) ? $"sync-{Guid.NewGuid():N}" : submitted.ResponseId;
        var handle = submitted.ContinuationToken is { } token ? Convert.ToBase64String(token.ToBytes().Span) : null;
        db.Execute("UPDATE analysis_responses SET response_id=?,status=?,actual_model=?,resume_handle=?,updated_utc=? WHERE article_id=? AND stage_key=?", responseId, state.Status, submitted.ModelId, handle, Now(), articleId, stageKey);
        try
        {
            if (state.Status is "queued" or "in_progress")
            {
                if (handle is null) throw new InvalidOperationException(NoResponseIdMessage(request.Provider));
                var result = await PollAsync(request, ContinuationPoll(client, handle), ct);
                return result ?? await RunPersistedAsync(request, maxOutputTokensOverride, ct);
            }
            return HandleFinalState(submitted, state, request);
        }
        catch (MaxOutputTokensException) when (maxOutputTokensOverride is null && request.MaxOutputTokens is null && configuredCap is null)
        {
            return await RunPersistedAsync(request, OutputLimitRetryTokens, ct);
        }
    }


    private static Func<CancellationToken, Task<ChatResponse>> ContinuationPoll(IChatClient client, string resumeHandle)
    {
        var token = ResponseContinuationToken.FromBytes(Convert.FromBase64String(resumeHandle));
        return callToken => client.GetResponseAsync([], new ChatOptions { ContinuationToken = token }, callToken);
    }

    // GET /responses/{id} through the same pipeline, so the search-sources include and raw body capture still apply.
    private Func<CancellationToken, Task<ChatResponse>> ResponseIdPoll(string responseId)
    {
        var responses = providers.GetOpenAIResponsesClient();
        return async callToken => (await responses.GetResponseAsync(responseId, cancellationToken: callToken)).Value.AsChatResponse();
    }

    private async Task<AiStageResult?> PollAsync(AiStageRequest request, Func<CancellationToken, Task<ChatResponse>> poll, CancellationToken ct)
    {
        var (articleId, stageKey) = (request.Persistence!.ArticleId, request.StageKey);
        var delays = new[] { 2, 4, 8, 15, 30 };
        var started = DateTimeOffset.UtcNow;
        var attempt = 0;
        while (DateTimeOffset.UtcNow - started < TimeSpan.FromMinutes(30))
        {
            await Task.Delay(TimeSpan.FromSeconds(delays[Math.Min(attempt++, delays.Length - 1)]), ct);
            ChatResponse polled;
            string? polledBody;
            try { (polled, polledBody) = await SendAsync(request, poll, ct); }
            catch (AiProviderException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
            {
                db.Execute("UPDATE analysis_responses SET response_id=NULL,resume_handle=NULL,status='failed',error=?,updated_utc=? WHERE article_id=? AND stage_key=?", $"The saved {AiProviderIds.DisplayName(request.Provider)} background response expired before completion; a fresh response will be submitted.", Now(), articleId, stageKey);
                return null;
            }
            catch (AiProviderException ex) when (IsTransient(ex))
            {
                log.LogWarning("Transient error polling provider {Provider} for stage {Stage}: {Message}. Polling will resume.", request.Provider, stageKey, ex.Message);
                continue;
            }
            var state = ResponseState.From(polled, polledBody);
            var handle = polled.ContinuationToken is { } next ? Convert.ToBase64String(next.ToBytes().Span) : null;
            db.Execute("UPDATE analysis_responses SET status=?,actual_model=COALESCE(?,actual_model),resume_handle=COALESCE(?,resume_handle),updated_utc=? WHERE article_id=? AND stage_key=?", state.Status, polled.ModelId, handle, Now(), articleId, stageKey);
            if (state.Status is "queued" or "in_progress") continue;
            return HandleFinalState(polled, state, request);
        }
        throw new TimeoutException("The background AI response is still running after 30 minutes. Its response ID is saved; retrying will resume polling the same response.");
    }

    private AiStageResult HandleFinalState(ChatResponse response, ResponseState state, AiStageRequest request)
    {
        var (articleId, stageKey) = (request.Persistence!.ArticleId, request.StageKey);
        if (state.Status == "completed")
        {
            RecordUsage(request, response);
            var result = response.Text;
            if (string.IsNullOrEmpty(result))
                throw new InvalidOperationException(NoOutputMessage(request.Provider));
            var citations = ExtractCitations(response);
            var (input, output) = (response.Usage?.InputTokenCount, response.Usage?.OutputTokenCount);
            db.Execute("UPDATE analysis_responses SET status='completed',actual_model=COALESCE(?,actual_model),result_text=?,search_citations_json=?,error=NULL,input_tokens=?,output_tokens=?,updated_utc=? WHERE article_id=? AND stage_key=?", response.ModelId, result, citations, input, output, Now(), articleId, stageKey);
            return new AiStageResult(result, citations, response.ModelId, input, output);
        }
        if (HasRecordedUsage(response)) RecordUsage(request, response);
        var reachedOutputLimit = response.FinishReason == ChatFinishReason.Length;
        var error = FailureMessage(response, state, request);
        db.Execute("UPDATE analysis_responses SET status='failed',error=?,updated_utc=? WHERE article_id=? AND stage_key=?", error, Now(), articleId, stageKey);
        if (reachedOutputLimit) throw new MaxOutputTokensException(error);
        throw new InvalidOperationException(error);
    }

    private void EnsureWithinBudget(AiStageRequest request)
    {
        if (request.BypassBudget || AiBudgetOverrideScope.IsActive) return;
        var budget = _usage.GetBudgetStatus();
        if (budget.IsPaused)
            throw new AiBudgetPausedException($"Background AI paused: {budget.SummaryText}", budget);
    }

    private static bool HasRecordedUsage(ChatResponse response) =>
        (response.Usage?.InputTokenCount ?? 0) > 0 || (response.Usage?.OutputTokenCount ?? 0) > 0;

    private void RecordUsage(AiStageRequest request, ChatResponse response)
    {
        var context = request.UsageContext ?? (request.Persistence is { ArticleId: var articleId }
            ? new AiUsageContext(ArticleId: articleId, IsManualOverride: request.BypassBudget || AiBudgetOverrideScope.IsActive)
            : null);
        _usage.RecordEvent(
            request.StageKey,
            request.Provider,
            request.Model,
            response.ModelId,
            response.Usage?.InputTokenCount ?? 0,
            response.Usage?.OutputTokenCount ?? 0,
            context);
    }

    // Every message names the stage's provider; none carries the provider's endpoint or raw exception text.
    // Stored and unstored stages share the same wording for the same outcome.
    private static string FailureMessage(ChatResponse response, ResponseState state, AiStageRequest request)
    {
        var fallback = $"{AiProviderIds.DisplayName(request.Provider)} ended stage '{request.StageKey}' with status '{state.Status}'.";
        var error = state.ErrorJson ?? (response.FinishReason == ChatFinishReason.Length
            ? OutputLimitMessage(request.Provider, request.MaxOutputTokens)
            : state.IncompleteDetailsJson ?? fallback);
        return Clean(error, 700, fallback);
    }

    private static string NoOutputMessage(string provider) =>
        $"{AiProviderIds.DisplayName(provider)} marked the response complete but returned no output (possibly a refusal or incomplete response).";

    private static string NoResponseIdMessage(string provider) =>
        $"{AiProviderIds.DisplayName(provider)} accepted no background response ID; retry the analysis.";

    // A stage with its own fixed cap (briefing, group naming, grouping review) ignores the configured cap, so its
    // message does not point at that setting.
    private static string OutputLimitMessage(string provider, int? fixedCap) =>
        $"{AiProviderIds.DisplayName(provider)} ended this stage before returning complete output because it reached its output cap. " + (fixedCap is { } cap
            ? $"This stage's cap is fixed at {Tokens(cap)} tokens; lower the reasoning effort, then retry."
            : $"Raise AI:Providers:{AiProviderIds.DisplayName(provider)}:MaxOutputTokens (up to {Tokens(AiProviderRegistry.MaxOutputTokensLimit(provider))}) or lower the reasoning effort, then retry.");

    private static string Tokens(int count) => count.ToString("N0", System.Globalization.CultureInfo.InvariantCulture);

    private AiStageResult StoredResult(Dictionary<string, string?> row) => new(row["result_text"]!, row["search_citations_json"] ?? "[]", row["actual_model"],
        long.TryParse(row["input_tokens"], out var input) ? input : null, long.TryParse(row["output_tokens"], out var output) ? output : null);

    private static List<ChatMessage> Messages(AiStageRequest request)
    {
        var contents = new List<AIContent> { new TextContent(request.Input) };
        foreach (var image in request.Images)
        {
            var content = new DataContent(image.DataUrl);
            if (image.Detail is not null) content.AdditionalProperties = new AdditionalPropertiesDictionary { ["detail"] = image.Detail };
            contents.Add(content);
        }
        return [new ChatMessage(ChatRole.User, contents)];
    }

    private ChatOptions Options(AiStageRequest request, int maxOutputTokens, bool background)
    {
        var options = new ChatOptions
        {
            ModelId = request.Model,
            Instructions = request.Instructions,
            MaxOutputTokens = maxOutputTokens,
            Reasoning = ToReasoning(request.Effort),
            AllowBackgroundResponses = background ? true : null
        };
        if (request.Schema is not null)
            options.ResponseFormat = ChatResponseFormat.ForJsonSchema(JsonSerializer.SerializeToElement(request.Schema), request.SchemaName);
        if (request.Search != AiSearchMode.None && providers.Capabilities(request.Provider).HostedSearch)
        {
            options.Tools = [new HostedWebSearchTool()];
            if (request.Search == AiSearchMode.Required && providers.Capabilities(request.Provider).ForceSearch) options.ToolMode = ChatToolMode.RequireAny;
        }
        if (request.Provider == AiProviderIds.OpenAI) options.RawRepresentationFactory = _ => OpenAIRawOptions(request);
        return options;
    }

    // Provider-specific extension for OpenAI: no stored application state, search sources in the response, and the
    // app's strict schema sent as-is rather than through the adapter's schema transform.
    private static CreateResponseOptions OpenAIRawOptions(AiStageRequest request)
    {
        var raw = new CreateResponseOptions { StoredOutputEnabled = false };
        if (request.Schema is not null)
            raw.TextOptions = new ResponseTextOptions { TextFormat = ResponseTextFormat.CreateJsonSchemaFormat(request.SchemaName, BinaryData.FromString(request.Schema.ToJsonString()), null, true) };
        if (request.Search != AiSearchMode.None) raw.IncludedProperties.Add(IncludedResponseProperty.WebSearchCallActionSources);
        return raw;
    }

    /// <summary>Effort: same-named levels map directly; <c>xhigh</c> and <c>max</c> map to ExtraHigh; empty sends nothing.</summary>
    public static ReasoningOptions? ToReasoning(string? effort) => effort switch
    {
        null or "" => null,
        "none" => new ReasoningOptions { Effort = ReasoningEffort.None },
        "low" => new ReasoningOptions { Effort = ReasoningEffort.Low },
        "medium" => new ReasoningOptions { Effort = ReasoningEffort.Medium },
        "high" => new ReasoningOptions { Effort = ReasoningEffort.High },
        "xhigh" or "max" => new ReasoningOptions { Effort = ReasoningEffort.ExtraHigh },
        _ => throw new InvalidOperationException($"Unsupported reasoning effort '{effort}'.")
    };

    private static async Task<(ChatResponse Response, string? RawBody)> SendAsync(AiStageRequest request, Func<CancellationToken, Task<ChatResponse>> send, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(request.RequestTimeout);
        var capture = new StrongBox<string?>();
        RawResponseCapture.Current.Value = capture;
        try { var response = await send(timeout.Token); return (response, capture.Value); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new AiProviderException($"AI provider '{request.Provider}' request for stage '{request.StageKey}' timed out after {request.RequestTimeout.TotalSeconds:0} seconds.", null);
        }
        catch (Exception ex) when (MapProviderException(request.Provider, request.StageKey, ex) is { } mapped)
        {
            throw mapped;
        }
    }

    /// <summary>Maps any SDK or transport failure to an app-composed message that never chains raw exception text, so no endpoint or key reaches the article error.</summary>
    public static AiProviderException? MapProviderException(string provider, string stage, Exception ex)
    {
        var failed = $"AI provider '{provider}' request for stage '{stage}' failed";
        return ex switch
        {
            AiProviderException => null,
            ClientResultException clientResult => ToProviderException(provider, stage, clientResult),
            HttpRequestException http => new AiProviderException($"{failed}: {FailureKind(http)}.", http.StatusCode),
            // A response body that breaks off or cannot be read mid-stream: never pass the raw message on.
            IOException or ObjectDisposedException => new AiProviderException($"{failed}: the connection was interrupted while reading the response.", null),
            // An unreadable body is not a transient fault: polling it again returns the same page.
            JsonException => new AiProviderException($"{failed}: the response could not be read.", null, retryable: false),
            _ => null
        };
    }

    private static AiProviderException Compose(string provider, string stage, HttpStatusCode status, string? reason, string? requestId, string? body)
    {
        var snippet = CleanDiagnosticSnippet(body ?? "", 1200);
        var details = $"AI provider '{provider}' request for stage '{stage}' returned HTTP {(int)status} {reason ?? status.ToString()}.";
        if (!string.IsNullOrWhiteSpace(requestId)) details += $" Request ID: {Limit(requestId, 160)}.";
        if (!string.IsNullOrWhiteSpace(snippet)) details += $" Response body: {snippet}";
        // The original body goes to diagnostics, which apply their own retention limit; the message gets a cleaned snippet.
        return new AiProviderException(details, status, string.IsNullOrEmpty(body) ? null : body);
    }

    /// <summary>Composes the failure text itself: provider ID, stage, HTTP status or failure kind, request ID and a body snippet. Raw exception text, hosts and keys never reach the article error.</summary>
    public static AiProviderException ToProviderException(string provider, string stage, ClientResultException ex)
    {
        var response = ex.GetRawResponse();
        if (ex.Status == 0 || response is null)
            return new AiProviderException($"AI provider '{provider}' request for stage '{stage}' failed: {FailureKind(ex)}.", null);
        var requestId = response.Headers.TryGetValue("x-request-id", out var id) ? id : response.Headers.TryGetValue("request-id", out var otherId) ? otherId : null;
        string body;
        try { body = response.Content.ToString(); } catch (InvalidOperationException) { body = ""; }
        return Compose(provider, stage, (HttpStatusCode)ex.Status, response.ReasonPhrase, requestId, body);
    }

    private static string FailureKind(Exception ex)
    {
        for (var current = ex; current is not null; current = current.InnerException!)
        {
            if (current is System.Net.Sockets.SocketException socket)
                return socket.SocketErrorCode switch
                {
                    System.Net.Sockets.SocketError.ConnectionRefused => "connection refused",
                    System.Net.Sockets.SocketError.TimedOut => "connection timed out",
                    System.Net.Sockets.SocketError.HostNotFound or System.Net.Sockets.SocketError.NoData => "host not found",
                    _ => "connection failed"
                };
            if (current is TimeoutException or TaskCanceledException) return "timeout";
            if (current is System.Security.Authentication.AuthenticationException) return "TLS handshake failed";
        }
        return "connection failed";
    }

    private static bool IsTransient(AiProviderException ex) =>
        ex.Retryable && (ex.StatusCode is null or HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests || (int?)ex.StatusCode >= 500);

    internal static string ExtractCitations(ChatResponse response)
    {
        var citations = new Dictionary<string, (string Url, string Title)>(StringComparer.Ordinal);
        void AddCitation(string? url, string? title)
        {
            if (!IsPublicHttp(url)) return;
            var key = SourceUrlKey(url!);
            var candidateTitle = string.IsNullOrWhiteSpace(title) ? url! : title;
            if (!citations.TryGetValue(key, out var existing) || SameUrl(existing.Title, existing.Url) && !SameUrl(candidateTitle, url!))
                citations[key] = (url!, candidateTitle);
        }
        foreach (var message in response.Messages)
            foreach (var content in message.Contents)
            {
                if (content is WebSearchToolResultContent result)
                {
                    if (result.RawRepresentation is WebSearchCallResponseItem { Action: WebSearchOpenPageAction { Uri: { } pageUri } }) AddCitation(pageUri.OriginalString, null);
                    if (result.RawRepresentation is WebSearchCallResponseItem { Action: WebSearchFindInPageAction { Uri: { } findUri } }) AddCitation(findUri.OriginalString, null);
                    foreach (var source in result.Outputs ?? [])
                        if (source is UriContent uri) AddCitation(uri.Uri.OriginalString, SourceTitle(uri.RawRepresentation));
                }
                foreach (var annotation in content.Annotations ?? [])
                    if (annotation is CitationAnnotation { Url: { } citedUrl } citation) AddCitation(citedUrl.OriginalString, citation.Title);
            }
        return JsonSerializer.Serialize(citations.Values.Select(x => new { url = x.Url, title = x.Title }));
    }

    private static string? SourceTitle(object? rawSource)
    {
        if (rawSource is not IJsonModel<WebSearchActionUriSource> model) return null;
        using var document = JsonDocument.Parse(ModelReaderWriter.Write(model));
        return document.RootElement.TryGetProperty("title", out var title) && title.ValueKind == JsonValueKind.String ? title.GetString() : null;
    }

    private static bool ContainsSearchExcerpts(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return false;
        try
        {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.TryGetProperty("search_excerpts", out var excerpts) && excerpts.ValueKind == JsonValueKind.Array && excerpts.GetArrayLength() > 0;
        }
        catch (JsonException) { return false; }
    }

    /// <summary>Status, error and incomplete details read from the provider's raw response.</summary>
    private sealed record ResponseState(string Status, string? ErrorJson, string? IncompleteDetailsJson)
    {
        public static ResponseState From(ChatResponse response, string? rawBody)
        {
            if (response.RawRepresentation is not ResponseResult raw) return new("completed", null, null);
            using var document = TryParse(rawBody) ?? JsonDocument.Parse(ModelReaderWriter.Write(raw));
            var root = document.RootElement;
            var status = root.TryGetProperty("status", out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "in_progress" : "in_progress";
            string? Raw(string name) => root.TryGetProperty(name, out var node) && node.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) ? node.GetRawText() : null;
            return new(status, Raw("error"), Raw("incomplete_details"));
        }


        private static JsonDocument? TryParse(string? body)
        {
            if (string.IsNullOrWhiteSpace(body)) return null;
            try { return JsonDocument.Parse(body); } catch (JsonException) { return null; }
        }
    }

    private static string Now() => DateTimeOffset.UtcNow.ToString("O");
    private static bool IsPublicHttp(string? value) => Uri.TryCreate(value, UriKind.Absolute, out var u) && u.Scheme is "http" or "https" && string.IsNullOrEmpty(u.UserInfo);
    private static bool SameUrl(string a, string b) => string.Equals(SourceUrlKey(a), SourceUrlKey(b), StringComparison.Ordinal);
    private static string SourceUrlKey(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)) return value;
        var builder = new UriBuilder(uri) { Fragment = "" };
        if ((builder.Scheme == "https" && builder.Port == 443) || (builder.Scheme == "http" && builder.Port == 80)) builder.Port = -1;
        return builder.Uri.AbsoluteUri.TrimEnd('/');
    }
    private static string Clean(string? value, int max, string fallback) { var s = string.IsNullOrWhiteSpace(value) ? fallback : value.Trim(); return s.Length <= max ? s : s[..max]; }
    private static string Limit(string s, int max) => s.Length <= max ? s : s[..max];
    private static string CleanDiagnosticSnippet(string value, int max)
    {
        var clean = string.Concat(value.Select(c => char.IsControl(c) && c is not '\t' ? ' ' : c));
        clean = string.Join(' ', clean.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return Limit(clean, max);
    }
}
