using System.ClientModel;
using System.ClientModel.Primitives;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Anthropic;
using Anthropic.Exceptions;
using Microsoft.Extensions.AI;
using OpenAI;
using OpenAI.Responses;
using AnthropicCore = Anthropic.Core;
using AnthropicMessages = Anthropic.Models.Messages;

#pragma warning disable OPENAI001 // The OpenAI Responses client and its M.E.AI adapter are marked experimental; the app depends on them deliberately.

namespace ThreatIntelAggro;

public static class AiProviderIds
{
    public const string OpenAI = "openai";
    public const string Anthropic = "anthropic";
    public const string Local = "local";

    public static string DisplayName(string provider) => provider switch
    {
        OpenAI => "OpenAI",
        Anthropic => "Anthropic",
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
    public const string AnthropicHttpClientName = "AI.Anthropic";
    public const string LocalHttpClientName = "AI.Local";
    private readonly object _gate = new();
    private (string Key, OpenAIClient Client)? _openAi;
    private (string Key, AnthropicClient Client)? _anthropic;
    private (string Endpoint, string Key, OpenAIClient Client)? _local;

    public string? OpenAIApiKey => First(configuration["AI:Providers:OpenAI:ApiKey"], configuration["OpenAI:ApiKey"], Environment.GetEnvironmentVariable("OPENAI_API_KEY"));
    public string? AnthropicApiKey => First(configuration["AI:Providers:Anthropic:ApiKey"], Environment.GetEnvironmentVariable("ANTHROPIC_API_KEY"));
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
        AiProviderIds.Anthropic => AnthropicApiKey is not null,
        AiProviderIds.Local => HasValidLocalEndpoint,
        _ => false
    };

    public bool AnyConfigured => AiModelSettings.KnownProviders.Any(IsConfigured);

    public IReadOnlyList<string> ConfiguredProviders => AiModelSettings.KnownProviders.Where(IsConfigured).ToArray();

    public AiProviderCapabilities Capabilities(string provider) => provider switch
    {
        AiProviderIds.OpenAI => new(ForceSearch: true, Background: true, IsLocal: false, HostedSearch: true),
        // Checked against the live API: web search cannot be forced through tool choice.
        AiProviderIds.Anthropic => new(ForceSearch: false, Background: false, IsLocal: false, HostedSearch: true),
        AiProviderIds.Local => new(ForceSearch: false, Background: false, IsLocal: true, HostedSearch: false),
        _ => throw new InvalidOperationException($"AI provider '{provider}' is not supported.")
    };

    /// <summary>What each provider retains, shown beside it in Settings.</summary>
    public static string RetentionNote(string provider) => provider switch
    {
        AiProviderIds.OpenAI => "Requests send store: false. Background analysis keeps a response briefly on OpenAI so it can be polled.",
        AiProviderIds.Anthropic => "Uses only zero-data-retention-eligible features; retention is agreed per organization, and some models require 30-day retention.",
        AiProviderIds.Local => "Requests stay on your configured local/self-hosted OpenAI-compatible endpoint (AI:Providers:Local:Endpoint). No hosted web search is sent.",
        _ => ""
    };

    /// <summary>The highest output cap the app accepts for a provider.</summary>
    public static int MaxOutputTokensLimit(string provider) => provider switch
    {
        AiProviderIds.OpenAI => 64000,
        AiProviderIds.Anthropic => 128000,
        AiProviderIds.Local => 64000,
        _ => 0
    };

    /// <summary>The configured output cap for a provider, or null when none is configured.</summary>
    public int? ConfiguredMaxOutputTokens(string provider)
    {
        var keys = provider switch
        {
            AiProviderIds.OpenAI => new[] { configuration["AI:Providers:OpenAI:MaxOutputTokens"], configuration["OpenAI:MaxOutputTokens"] },
            AiProviderIds.Anthropic => new[] { configuration["AI:Providers:Anthropic:MaxOutputTokens"] },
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
        AiProviderIds.Anthropic => AnthropicClientFor().AsIChatClient(),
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
                AiProviderIds.Anthropic => await ListAnthropicModelsAsync(cancellationToken),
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

    private async Task<IEnumerable<string>> ListAnthropicModelsAsync(CancellationToken cancellationToken)
    {
        var models = await AnthropicClientFor().Models.List(new Anthropic.Models.Models.ModelListParams { Limit = 1000 }, cancellationToken);
        return models.Items.Select(model => model.ID);
    }

    private const string AnthropicEndpoint = "https://api.anthropic.com";

    private AnthropicClient AnthropicClientFor()
    {
        var key = AnthropicApiKey ?? throw new InvalidOperationException("AI provider 'anthropic' has no configured credential.");
        lock (_gate)
        {
            if (_anthropic is { } cached && cached.Key == key) return cached.Client;
            // Our own HttpClient and no SDK retries, as for OpenAI: the app keeps its own retry policy, and tests intercept
            // calls at the HTTP level. Synchronous stages may run for up to 30 minutes. The endpoint is fixed, so an
            // ANTHROPIC_BASE_URL in the environment, which the SDK would otherwise follow, cannot redirect the key or content.
            var client = new AnthropicClient(new AnthropicCore.ClientOptions
            {
                BaseUrl = AnthropicEndpoint,
                ApiKey = key,
                HttpClient = clients.CreateClient(AnthropicHttpClientName),
                MaxRetries = 0,
                Timeout = TimeSpan.FromMinutes(30)
            });
            _anthropic = (key, client);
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
    private static readonly TimeSpan SynchronousStageTimeout = TimeSpan.FromMinutes(30);
    private sealed class MaxOutputTokensException(string message) : InvalidOperationException(message) { }
    private sealed class SearchResultMissingException(string message) : InvalidOperationException(message) { }

    /// <summary>
    /// Stages whose schema Anthropic cannot compile: they run without enforced structured output, with the schema
    /// stated in the instructions and the JSON object taken from the reply.
    /// </summary>
    private static bool EnforcesSchema(AiStageRequest request) =>
        !(request.Provider == AiProviderIds.Anthropic && request.StageKey is "article-analysis" or "article-analysis-validation-repair");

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
        return request.Persistence is null ? RunOnceAsync(request, 0, ct) : RunPersistedAsync(request, null, 0, ct);
    }

    private async Task<AiStageResult> RunOnceAsync(AiStageRequest request, int searchAttempt, CancellationToken ct)
    {
        EnsureWithinBudget(request);
        var client = providers.GetChatClient(request.Provider, request.Model);
        var cap = request.MaxOutputTokens ?? providers.ConfiguredMaxOutputTokens(request.Provider) ?? DefaultMaxOutputTokens;
        var (response, rawBody) = await SendAsync(request, token => Call(client, request, cap, background: false, token), ct);
        var state = ResponseState.From(response, rawBody, request.Provider);
        if (state.Status is "failed" or "cancelled" or "incomplete")
        {
            if (HasRecordedUsage(response)) RecordUsage(request, response);
            throw new InvalidOperationException(FailureMessage(response, state, request));
        }
        RecordUsage(request, response);
        var text = OutputText(response, request);
        if (string.IsNullOrWhiteSpace(text))
            throw new AiProviderException($"AI provider '{request.Provider}' returned no output for stage '{request.StageKey}'.", null, string.IsNullOrEmpty(rawBody) ? null : rawBody);
        // Same rule as stored stages: required search that cannot be forced must show a result, after one retry at most.
        if (SearchUnforced(request, providers.Capabilities(request.Provider)) && !HasSearchResult(response))
        {
            if (searchAttempt > 0) throw new SearchResultMissingException(SearchMissingMessage(request, searchAttempt));
            log.LogWarning("Provider {Provider} returned no web-search result for stage {Stage}, which requires search; retrying once.", request.Provider, request.StageKey);
            return await RunOnceAsync(request, searchAttempt + 1, ct);
        }
        return new AiStageResult(text, ExtractCitations(response), response.ModelId, response.Usage?.InputTokenCount, response.Usage?.OutputTokenCount);
    }

    private async Task<AiStageResult> RunPersistedAsync(AiStageRequest request, int? maxOutputTokensOverride, int searchAttempt, CancellationToken ct)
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
        if (request.Provider == AiProviderIds.Anthropic)
        {
            // Anthropic streams with no background mode and reports no status while it works; a restart loses this call
            // and the retry submits a new one. The stage may run for up to 30 minutes.
            db.Execute("UPDATE analysis_responses SET status='in_progress',updated_utc=? WHERE article_id=? AND stage_key=?", Now(), articleId, stageKey);
            if (request.RequestTimeout < SynchronousStageTimeout) request = request with { RequestTimeout = SynchronousStageTimeout };
        }
        var (submitted, submittedBody) = await SendAsync(request, token => Call(client, request, cap, background, token), ct);
        var state = ResponseState.From(submitted, submittedBody, request.Provider);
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
                return result ?? await RunPersistedAsync(request, maxOutputTokensOverride, searchAttempt, ct);
            }
            return HandleFinalState(submitted, state, request, searchAttempt);
        }
        catch (MaxOutputTokensException) when (maxOutputTokensOverride is null && request.MaxOutputTokens is null && configuredCap is null)
        {
            return await RunPersistedAsync(request, OutputLimitRetryTokens, searchAttempt, ct);
        }
        catch (SearchResultMissingException) when (searchAttempt == 0)
        {
            log.LogWarning("Provider {Provider} returned no web-search result for stage {Stage}, which requires search; retrying once.", request.Provider, stageKey);
            return await RunPersistedAsync(request, maxOutputTokensOverride, searchAttempt + 1, ct);
        }
    }

    /// <summary>Anthropic streams and aggregates, since it has no background mode for long stages; the others use one request.</summary>
    private Task<ChatResponse> Call(IChatClient client, AiStageRequest request, int maxOutputTokens, bool background, CancellationToken ct) =>
        request.Provider == AiProviderIds.Anthropic
            ? StreamAsync(client, request, maxOutputTokens, ct)
            : client.GetResponseAsync(Messages(request), Options(request, maxOutputTokens, background), ct);

    // A stream that fails part-way has still been billed for what it used, so that usage is recorded before the failure
    // is passed on and budget caps count it. The updates gathered so far are never aggregated on that path, so the
    // counts are read from the raw message_start and message_delta events received. A stream that ends without an
    // error, even before message_delta, needs no such step: the adapter reports message_start's usage as an update.
    private async Task<ChatResponse> StreamAsync(IChatClient client, AiStageRequest request, int maxOutputTokens, CancellationToken ct)
    {
        var updates = new List<ChatResponseUpdate>();
        try
        {
            await foreach (var update in client.GetStreamingResponseAsync(Messages(request), Options(request, maxOutputTokens, background: false), ct))
                updates.Add(update);
        }
        catch
        {
            var partial = PartialUsage(updates);
            if (HasRecordedUsage(partial)) RecordUsage(request, partial);
            throw;
        }
        return updates.ToChatResponse();
    }

    private static ChatResponse PartialUsage(IReadOnlyList<ChatResponseUpdate> updates)
    {
        var usage = new StreamUsage();
        string? model = null;
        foreach (var update in updates)
        {
            if (update.RawRepresentation is not AnthropicMessages.RawMessageStreamEvent raw || raw.Json.ValueKind != JsonValueKind.Object) continue;
            var json = raw.Json;
            if (json.TryGetProperty("message", out var message) && message.ValueKind == JsonValueKind.Object)
            {
                if (message.TryGetProperty("model", out var id) && id.ValueKind == JsonValueKind.String) model = id.GetString();
                if (message.TryGetProperty("usage", out var startUsage)) usage = MaxUsage(startUsage, usage);
            }
            if (json.TryGetProperty("usage", out var deltaUsage)) usage = MaxUsage(deltaUsage, usage);
        }
        // Input counts the cache writes and reads too, as the adapter does for a stream that ends normally.
        return new ChatResponse
        {
            ModelId = model,
            Usage = new UsageDetails { InputTokenCount = usage.Input + usage.CacheCreation + usage.CacheRead, OutputTokenCount = usage.Output }
        };
    }

    private readonly record struct StreamUsage(long Input, long CacheCreation, long CacheRead, long Output);

    private static StreamUsage MaxUsage(JsonElement usage, StreamUsage seen)
    {
        if (usage.ValueKind != JsonValueKind.Object) return seen;
        static long Read(JsonElement node, string name) => node.TryGetProperty(name, out var value) && value.TryGetInt64(out var count) ? count : 0;
        return new StreamUsage(
            Math.Max(seen.Input, Read(usage, "input_tokens")),
            Math.Max(seen.CacheCreation, Read(usage, "cache_creation_input_tokens")),
            Math.Max(seen.CacheRead, Read(usage, "cache_read_input_tokens")),
            Math.Max(seen.Output, Read(usage, "output_tokens")));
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
            var state = ResponseState.From(polled, polledBody, request.Provider);
            var handle = polled.ContinuationToken is { } next ? Convert.ToBase64String(next.ToBytes().Span) : null;
            db.Execute("UPDATE analysis_responses SET status=?,actual_model=COALESCE(?,actual_model),resume_handle=COALESCE(?,resume_handle),updated_utc=? WHERE article_id=? AND stage_key=?", state.Status, polled.ModelId, handle, Now(), articleId, stageKey);
            if (state.Status is "queued" or "in_progress") continue;
            return HandleFinalState(polled, state, request);
        }
        throw new TimeoutException("The background AI response is still running after 30 minutes. Its response ID is saved; retrying will resume polling the same response.");
    }

    private AiStageResult HandleFinalState(ChatResponse response, ResponseState state, AiStageRequest request, int searchAttempt = 0)
    {
        var (articleId, stageKey) = (request.Persistence!.ArticleId, request.StageKey);
        if (state.Status == "completed")
        {
            RecordUsage(request, response);
            var result = OutputText(response, request);
            if (string.IsNullOrEmpty(result))
                throw new InvalidOperationException(NoOutputMessage(request.Provider));
            // Required search without forced tool choice: the response must contain at least one web-search result with
            // a URL; otherwise the stage is retried once, then fails.
            if (SearchUnforced(request, providers.Capabilities(request.Provider)) && !HasSearchResult(response))
            {
                var missing = SearchMissingMessage(request, searchAttempt);
                db.Execute("UPDATE analysis_responses SET status='failed',error=?,updated_utc=? WHERE article_id=? AND stage_key=?", missing, Now(), articleId, stageKey);
                throw new SearchResultMissingException(missing);
            }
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

    private static string SearchMissingMessage(AiStageRequest request, int searchAttempt) =>
        $"{AiProviderIds.DisplayName(request.Provider)} returned no web-search result for stage '{request.StageKey}', which requires search" +
        (searchAttempt == 0 ? "; the stage is retried once." : ", again after one retry.");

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
        var capabilities = providers.Capabilities(request.Provider);
        var options = new ChatOptions
        {
            ModelId = request.Model,
            Instructions = Instructions(request, capabilities),
            MaxOutputTokens = maxOutputTokens,
            Reasoning = ToReasoning(request.Effort),
            AllowBackgroundResponses = background ? true : null
        };
        // Anthropic's schema is set in its raw request.
        if (request.Schema is not null && request.Provider != AiProviderIds.Anthropic)
            options.ResponseFormat = ChatResponseFormat.ForJsonSchema(JsonSerializer.SerializeToElement(request.Schema), request.SchemaName);
        // Anthropic's search tool is set in its raw request, with a search limit.
        if (request.Search != AiSearchMode.None && capabilities.HostedSearch && request.Provider != AiProviderIds.Anthropic)
        {
            options.Tools = [new HostedWebSearchTool()];
            if (request.Search == AiSearchMode.Required && capabilities.ForceSearch) options.ToolMode = ChatToolMode.RequireAny;
        }
        if (request.Provider == AiProviderIds.OpenAI) options.RawRepresentationFactory = _ => OpenAIRawOptions(request);
        if (request.Provider == AiProviderIds.Anthropic)
        {
            // Effort, output cap, schema and search tool are set in the raw request, so the adapter's own effort mapping
            // and schema transform do not apply.
            options.Reasoning = null;
            options.RawRepresentationFactory = _ => AnthropicRawOptions(request, maxOutputTokens);
        }
        return options;
    }

    /// <summary>The stage requires search from a provider that offers hosted search but cannot be made to use it.</summary>
    private static bool SearchUnforced(AiStageRequest request, AiProviderCapabilities capabilities) =>
        request.Search == AiSearchMode.Required && capabilities.HostedSearch && !capabilities.ForceSearch;

    private static string Instructions(AiStageRequest request, AiProviderCapabilities capabilities)
    {
        var instructions = request.Instructions;
        if (SearchUnforced(request, capabilities))
            instructions += " This stage requires web search: use web search at least once before answering.";
        if (request.Schema is not null && !EnforcesSchema(request))
            instructions += "\n\nReturn only one JSON object, with no prose and no code fences, that matches this JSON schema exactly:\n" + request.Schema.ToJsonString();
        return instructions;
    }

    /// <summary>
    /// Provider-specific extension for Anthropic: no thinking field is sent, so Claude 5 models think adaptively by
    /// default; effort uses the same level names as the app (Anthropic has no none level, so none maps to low); the
    /// schema is sent in an equivalent form Anthropic accepts; web search is basic web_search_20250305, which is
    /// eligible for zero data retention and has no dynamic filtering, limited to a few searches per stage so a turn
    /// is less likely to be paused.
    /// </summary>
    private const int AnthropicMaxSearches = 5;

    private static AnthropicMessages.MessageCreateParams AnthropicRawOptions(AiStageRequest request, int maxOutputTokens)
    {
        AnthropicMessages.Effort? effort = request.Effort switch
        {
            "none" or "low" => AnthropicMessages.Effort.Low,
            "medium" => AnthropicMessages.Effort.Medium,
            "high" => AnthropicMessages.Effort.High,
            "xhigh" => AnthropicMessages.Effort.Xhigh,
            "max" => AnthropicMessages.Effort.Max,
            _ => null
        };
        AnthropicMessages.JsonOutputFormat? format = request.Schema is not null && EnforcesSchema(request)
            ? new AnthropicMessages.JsonOutputFormat
            {
                Schema = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(AnthropicSchema(request.Schema).ToJsonString())!
            }
            : null;
        var search = request.Search != AiSearchMode.None;
        return new AnthropicMessages.MessageCreateParams
        {
            Model = request.Model,
            MaxTokens = maxOutputTokens,
            Messages = [],
            Tools = search ? [new AnthropicMessages.WebSearchTool20250305 { MaxUses = AnthropicMaxSearches }] : null,
            // A property set to null is sent as JSON null, so only the fields that have a value are set.
            OutputConfig = (effort, format) switch
            {
                (null, null) => null,
                (null, _) => new AnthropicMessages.OutputConfig { Format = format },
                (_, null) => new AnthropicMessages.OutputConfig { Effort = effort },
                _ => new AnthropicMessages.OutputConfig { Effort = effort, Format = format }
            }
        };
    }

    /// <summary>
    /// The app's schema in a form Anthropic accepts: a single-element type list becomes that type, and a nullable
    /// enum becomes anyOf the enum and null. The set of accepted values is unchanged.
    /// </summary>
    public static JsonNode AnthropicSchema(JsonNode node)
    {
        switch (node)
        {
            case JsonArray array:
                return new JsonArray(array.Select(item => item is null ? null : AnthropicSchema(item)).ToArray());
            case JsonObject obj:
                var copy = new JsonObject();
                foreach (var (name, value) in obj) copy[name] = value is null ? null : AnthropicSchema(value);
                if (copy["type"] is JsonArray types)
                {
                    var names = types.Select(x => x?.GetValue<string>()).ToArray();
                    if (names.Length == 1) copy["type"] = names[0];
                    else if (copy["enum"] is JsonArray values && names.Contains("null"))
                    {
                        var others = names.Where(x => x != "null").ToArray();
                        // null is allowed by the null branch, so an enum that also lists it keeps only the other values.
                        var nonNull = values.Where(x => x is not null && x.GetValueKind() != JsonValueKind.Null).Select(x => x!.DeepClone()).ToArray();
                        copy.Remove("type");
                        copy.Remove("enum");
                        var branches = new JsonArray();
                        if (nonNull.Length > 0)
                            branches.Add(new JsonObject
                            {
                                ["type"] = others.Length == 1 ? others[0] : new JsonArray(others.Select(x => (JsonNode?)x).ToArray()),
                                ["enum"] = new JsonArray(nonNull)
                            });
                        branches.Add(new JsonObject { ["type"] = "null" });
                        copy["anyOf"] = branches;
                    }
                }
                return copy;
            default:
                return node.DeepClone();
        }
    }

    /// <summary>The reply text; for a stage whose schema is not enforced, the JSON object inside it.</summary>
    private static string OutputText(ChatResponse response, AiStageRequest request)
    {
        var text = response.Text;
        if (request.Schema is null || EnforcesSchema(request) || string.IsNullOrWhiteSpace(text)) return text;
        var start = text.IndexOf('{');
        var end = text.LastIndexOf('}');
        if (start < 0 || end <= start) return text;
        var candidate = text[start..(end + 1)];
        try { using var _ = JsonDocument.Parse(candidate); return candidate; }
        catch (JsonException) { return text; }
    }

    private static bool HasSearchResult(ChatResponse response) =>
        response.Messages
            .SelectMany(message => message.Contents)
            .OfType<WebSearchToolResultContent>()
            .Any(result => (result.Outputs ?? []).OfType<UriContent>().Any(uri => IsPublicHttp(uri.Uri.OriginalString)));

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
            AnthropicApiException api => Compose(provider, stage, api.StatusCode, null, api.RequestID, api.ResponseBody),
            // An error event inside an HTTP 200 stream, such as overloaded_error. Only its error type is passed on.
            AnthropicServiceException sse => StreamErrorEvent(failed, sse),
            AnthropicInvalidDataException => new AiProviderException($"{failed}: the response could not be read.", null, retryable: false),
            AnthropicException => new AiProviderException($"{failed}: {FailureKind(ex)}.", null),
            HttpRequestException http => new AiProviderException($"{failed}: {FailureKind(http)}.", http.StatusCode),
            // A response body that breaks off or cannot be read mid-stream: never pass the raw message on.
            IOException or ObjectDisposedException => new AiProviderException($"{failed}: the connection was interrupted while reading the response.", null),
            // An unreadable body is not a transient fault: polling it again returns the same page.
            JsonException => new AiProviderException($"{failed}: the response could not be read.", null, retryable: false),
            _ => null
        };
    }

    private static AiProviderException StreamErrorEvent(string failed, AnthropicServiceException ex)
    {
        var body = ex.Body;
        var type = body.ValueKind == JsonValueKind.Object && body.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object &&
            error.TryGetProperty("type", out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        type = type is { Length: > 0 and <= 64 } && type.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') ? type : "unknown";
        return new AiProviderException($"{failed}: the provider reported an error during the stream ({type}).", null, retryable: IsRetryableStreamError(type));
    }

    // Overload, rate-limit, server and timeout errors may pass on a later attempt; a rejected request fails the same way
    // again. An unknown type stays retryable, as an error without a type always was.
    private static bool IsRetryableStreamError(string type) =>
        type is not ("invalid_request_error" or "authentication_error" or "permission_error" or "not_found_error" or "request_too_large" or "billing_error");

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
        if (rawSource is AnthropicMessages.WebSearchResultBlock anthropicResult) return anthropicResult.Title;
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
        public static ResponseState From(ChatResponse response, string? rawBody, string provider)
        {
            // Anthropic reports how the turn ended through its stop reason. The local provider keeps its existing handling.
            if (response.RawRepresentation is not ResponseResult raw)
                return provider == AiProviderIds.Anthropic ? FromFinishReason(response.FinishReason, AiProviderIds.DisplayName(provider)) : new("completed", null, null);
            using var document = TryParse(rawBody) ?? JsonDocument.Parse(ModelReaderWriter.Write(raw));
            var root = document.RootElement;
            var status = root.TryGetProperty("status", out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "in_progress" : "in_progress";
            string? Raw(string name) => root.TryGetProperty(name, out var node) && node.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) ? node.GetRawText() : null;
            return new(status, Raw("error"), Raw("incomplete_details"));
        }

        /// <summary>A streamed turn has no response status; its stop reason says how it ended.</summary>
        private static ResponseState FromFinishReason(ChatFinishReason? reason, string providerName)
        {
            // A stream that ends without a stop reason was cut short; its partial text is never stored as a reply.
            if (reason is null) return new("failed", $"{providerName}'s reply ended before the turn finished (no stop reason was received).", null);
            if (reason == ChatFinishReason.Stop || reason == ChatFinishReason.ToolCalls) return new("completed", null, null);
            if (reason == ChatFinishReason.Length) return new("incomplete", null, null);
            if (reason == ChatFinishReason.ContentFilter) return new("failed", $"{providerName} declined this request (stop reason: refusal).", null);
            // Paused turns are not continued.
            if (reason.Value.Value == "pause_turn") return new("failed", $"{providerName} paused this turn (stop reason: pause_turn). Paused turns are not continued; retry the analysis.", null);
            return new("failed", $"{providerName} ended this turn with stop reason '{reason.Value.Value}'.", null);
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
