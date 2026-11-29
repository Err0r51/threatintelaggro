# PRD-1 — Provider-neutral AI layer on Microsoft.Extensions.AI

**Status:** Draft
**Depth:** Deep — three outside APIs, a schema migration, and a security boundary (configurable endpoints on an app with no authentication).
**Tracks:** [issue #6](https://github.com/f-bader/threatintelaggro/issues/6) and the maintainer's reply of 2026-11-28.

## 1. Purpose

Every AI call goes to OpenAI's Responses API through hand-written HTTP code in three places: `AnalysisService`, `OpenAiBriefingWriter` and `OpenAiArticleGroupNameGenerator`. The credential lookup is repeated in four places, with a fifth for the Settings model list. Group naming hardcodes `gpt-6-luna`. A SOC (Security Operations Centre) that must keep TLP:AMBER/RED material (Traffic Light Protocol, restricted sharing) on its own network, or that prefers Anthropic's models, cannot use the app.

The maintainer asked for the abstraction to be Microsoft.Extensions.AI (M.E.AI) `IChatClient`, with provider SDKs underneath and small provider-specific extensions where needed. Stage routing, configuration, persistence and evidence validation stay owned by the app.

## 2. Goals

1. All AI calls go through one app-owned stage runner on top of `IChatClient`. Behaviour with OpenAI stays the same, including background mode and resume after a restart.
2. One credential and endpoint configuration per provider, read only from environment or configuration.
3. Each pipeline stage, including group naming, can pick its own **provider**, model and effort. Each analysis keeps those choices across retries, as today.
4. Anthropic Claude works as a provider, including its hosted web search and citations.
5. An OpenAI-compatible local server (Ollama, vLLM, LM Studio, llama.cpp) works as a provider. It gets a context budget and a defined fallback when hosted search is not available.
6. Token usage is recorded for every analysis stage.

## 3. Non-Goals

- **A "local only" switch per feed or submission.** It appeared in issue #6's phase 4. It needs its own UI and its own guarantees about where data goes, so it is deferred to a follow-up PRD (see §9 Q1).
- **More than one local endpoint, and Azure OpenAI as a separate provider.** One `local` provider only. Azure stays reachable as today, through a deployment ID on the OpenAI provider.
- **Setting endpoints or keys from the UI.** Ever. This is the SSRF (server-side request forgery) boundary.
- **Background mode for Anthropic or local providers.** Their calls run synchronously, and a call still running when the process restarts is lost (accepted at framing).
- **Changing prompts, schemas, evidence validation or the KQL validator.** These stay byte-for-byte; the KQL validator is the MCP call to `mcp.xdrinternals.com`.
- **Function calling or agent loops.** Stages remain single request → JSON response.
- **Quality tuning for weaker models.** We document the risk; we do not re-prompt per provider.

## 4. Design

### 4.1 Decisions (locked)

- **D1 — `IChatClient` is the only transport abstraction.** There is no app-level provider interface. *Rationale:* the maintainer's direction, and one well-known contract instead of three request implementations.
- **D2 — Provider SDKs underneath.** OpenAI uses `Microsoft.Extensions.AI.OpenAI`, which wraps the official `OpenAI` SDK. Anthropic uses the official `Anthropic` SDK's `AsIChatClient()`. Local uses the same OpenAI SDK pointed at the configured endpoint, through the Chat Completions client. *Rationale:* local needs no extra package, and the maintainer accepted the new dependencies.
- **D3 — The app owns a stage runner** (`AiStageRunner`). It turns a stage request into `ChatMessage`s and `ChatOptions`, applies the provider-specific raw options, handles background mode and resume, maps errors, and extracts output text, citations, usage and the actual model. Analysis, briefings and group naming all call it. *Rationale:* the stage is the app's unit of work. Provider differences stay inside one class.
- **D4 — Each stage stores its provider as a separate field, not as a `provider:model` string.** *Rationale:* Ollama model tags contain colons (`llama3.1:8b`).
- **D5 — Provider capabilities are declared by the app, not discovered.** Each provider has a capability record: hosted search, background mode, vision, strict schema, and context window. *Rationale:* `IChatClient` has no capability model. `ChatClientMetadata` carries only the provider name, endpoint and default model.
- **D6 — Providers without background mode run synchronously** with streaming aggregation and a 30-minute stage timeout. A restart loses the call that was running, and the retry submits a new one. *Rationale:* accepted at framing. The timeout matches today's polling ceiling.
- **D7 — Resume uses an opaque handle.** `analysis_responses.resume_handle` stores the base64 of `ResponseContinuationToken.ToBytes()`. `response_id` stays as a diagnostic value. *Rationale:* this is the provider-neutral form of today's `response_id` polling.
- **D8 — Existing tests keep their HTTP fakes.** The OpenAI SDK is given our `IHttpClientFactory` clients through its transport option, so tests keep intercepting `api.openai.com` at the HTTP level. In phase 1, the only changes allowed to existing tests are (a) constructor wiring and (b) response fields the SDK needs in order to parse a fixture. No assertion is removed or weakened. New runner-level tests may use a fake `IChatClient`. *Rationale:* agreed at framing; it keeps wire-level parity provable.
- **D9 — The app keeps its own retry and polling policy.** SDK retries are turned off, so a transient error is not retried twice. *Rationale:* parity. Today's backoff schedule and 30-minute ceiling stay.
- **D10 — Endpoints and keys come from configuration only** (§4.3 *Configuration*). Settings shows only configured/missing, never the values. A local endpoint may be a private address on purpose; the operator's configuration is trusted. *Rationale:* the UI has no authentication.
- **D11 — Effort mapping.** `none`, `low`, `medium` and `high` map to the `ReasoningEffort` value of the same name, and `xhigh` maps to `ExtraHigh`. `max` (which the save validation accepts but the UI never offered) also maps to `ExtraHigh`. An empty effort sends no reasoning option, as today.
- **D12 — No ADR.** The repo keeps no ADRs, and this PRD plus issue #6 carry the decision record.

### 4.2 Assumptions (load-bearing)

- **A1** — The OpenAI SDK can parse the minimal fixture responses (`id`, `status`, `model`, `output`). If it cannot, the fixtures gain only the fields it requires (D8b).
- **A2** — `analysis_responses.status` values other than `completed` and `failed` are only used for reuse decisions, never shown in the UI. A generic `in_progress` is therefore enough for providers that report no status. *(Checked with grep, 2026-11-29: only `AnalysisService.cs` and `AppDatabase.cs` read the table.)*
- **A3** — No saved settings in the field use effort `max`.
- **A4** — Background stages still in flight when phase 1 deploys can be resubmitted once. Old rows have a `response_id` but no `resume_handle`, and they are treated as not resumable.
- **A5** — Analysis input is roughly 45–60k tokens. This comes from issue #6 and has not been measured. It sizes the context budget in phase 4.
- **A6** — The 121 existing tests pass on `main` as of 8d4cb84. No local .NET 11 SDK was available on 2026-11-29 to confirm this (§9 Q4).

### 4.3 Design details

**Request mapping.** Today's Responses API fields → M.E.AI (Microsoft.Extensions.AI):

| Today | M.E.AI | Notes |
|---|---|---|
| `model`, `instructions`, `max_output_tokens` | `ModelId`, `Instructions`, `MaxOutputTokens` | |
| `text.format` json_schema, strict | `ResponseFormat = ChatResponseFormat.ForJsonSchema(...)` | strict flag through the adapter's strict option |
| `reasoning.effort` | `Reasoning.Effort` | D11 |
| `input_image` data URL | `DataContent` in the user message | screenshot stage |
| `tools: [web_search]`, `tool_choice: required` | `Tools = [HostedWebSearchTool]`, `ToolMode = RequireAny` | |
| `include: web_search_call.action.sources`, `store: false` | OpenAI raw options via `RawRepresentationFactory` | provider-specific extension |
| `background: true` + `GET /responses/{id}` | `AllowBackgroundResponses` + `ContinuationToken` | OpenAI only |
| `incomplete_details.reason = max_output_tokens` | `FinishReason == Length` | keeps the existing 64,000-token retry |
| `output[].content[].output_text` | `ChatResponse.Text` | |
| `web_search_call` sources + `url_citation` | `WebSearchToolResultContent` + `CitationAnnotation` | same public-HTTP filter and de-duplication |
| response `model`, `usage` | `ChatResponse.ModelId`, `Usage` | |
| HTTP 404 while polling | SDK exception, status 404 → resubmit | message unchanged |
| failure diagnostics: status, request ID, body snippet | rebuilt from the SDK exception's raw response | same text shape |

**Components.**

- `AiProviderRegistry` (singleton) — provider id (`openai`, `anthropic`, `local`) → a lazily created `IChatClient`, a capability record (D5), and a model lister. It is built from configuration and `IHttpClientFactory`. Each provider has its own named `HttpClient`: OpenAI 90 s (background calls are short), Anthropic and local 30 min (D6).
- `AiStageRunner` — `RunAsync(AiStageRequest)` returns `AiStageResult` (text, citations JSON, actual model, usage). The request carries stage key, provider, model, effort, instructions, input (text, or text plus images), optional schema, search mode (`none` / `allowed` / `required`), output cap, and an optional persistence key (article id + stage key). Persistence covers `analysis_responses` writes, reuse, resume and the output-limit retry, all moved from `AnalysisService.CallModelAsync` unchanged in meaning.
- `AnalysisService` keeps all prompts, schemas, evidence validation and stage order. It replaces `CallModelAsync` and its helpers with runner calls. Its `HttpClient` stays for the KQL validator.
- `OpenAiBriefingWriter` → `AiBriefingWriter`, and `OpenAiArticleGroupNameGenerator` → `AiArticleGroupNameGenerator`. Both use the runner without persistence. `IBriefingWriter` and `Briefing:MockProvider` stay.

**Configuration** (D10). New keys sit under `AI:Providers`. The existing keys are kept as fallbacks:

| Provider | Keys | Fallback |
|---|---|---|
| openai | `AI:Providers:OpenAI:ApiKey` | `OpenAI:ApiKey`, `OPENAI_API_KEY` |
| anthropic | `AI:Providers:Anthropic:ApiKey` | `ANTHROPIC_API_KEY` |
| local | `AI:Providers:Local:Endpoint`, `:ApiKey` (optional), `:Vision`, `:StrictSchema`, `:ContextWindow` | — |

`OpenAI:MaxOutputTokens` keeps its meaning for every provider. A provider counts as configured when it has a key, or for local, an endpoint.

**Settings and snapshot** (phase 2).

- `AiModelSettings` gains `Provider`, `ResearchProvider`, `ArticleProvider`, `DetectionProvider` and `RepairProvider`. It also gains a group-naming stage: `GroupingProvider`, `GroupingModel` and `GroupingEffort`.
- An empty stage provider inherits the default provider. An empty default provider means `openai`, which keeps old saved settings and old per-article snapshots readable.
- **Save validation:**
  - A provider must be configured.
  - A stage whose provider differs from the default must name its own model.
- **Legacy import:** settings saved before phase 2 get `GroupingModel = gpt-6-luna` and `GroupingEffort = low`, so group naming behaves as before.
- `ForStage` returns `(provider, model, effort)`. Screenshot extraction, article-search-citations and briefings keep using the default stage, as today.
- `analysis_responses` gains a `provider` column, plus `input_tokens` and `output_tokens`. The token columns land in phase 1 (Goal 6).
- **Settings UI:** a provider `<select>` beside each model field, listing only configured providers. **Load model IDs** asks the selected provider (Anthropic and local through their model APIs). The model field stays free text.

**Capability fallbacks** (phases 3–4).

- Web search with a provider that has no hosted search:
  - Research runs from the fetched article and feed content, and `search_excerpts` stays empty.
  - The `article-search-citations` stage is skipped.
  - When the direct fetch was denied (401/403), analysis uses the feed summary, and a coverage limitation records it.
- Screenshot extraction on a provider without vision fails before any request, with an error naming the provider and stage.

**Context budget** (phase 4). This applies only when the provider declares a context window. The estimate is characters ÷ 4. When the estimate exceeds (window − output cap):

1. Drop the `sources` and reference excerpts, largest first.
2. Then truncate the article body.
3. Record each cut as a coverage limitation.

Evidence validation then rejects any claim whose source was dropped.

### 4.4 Platform facts

- **F1 — Verified 2026-11-29.** M.E.AI `ChatOptions` has `Instructions`, `ModelId`, `MaxOutputTokens`, `ResponseFormat`, `Reasoning`, `ToolMode`, `AllowBackgroundResponses` and `ContinuationToken`. The background properties are stable. Evidence: the `ChatOptions.cs` source on source.dot.net, and dotnet/extensions PR #7512.
- **F2 — Verified 2026-11-29.** `ReasoningEffort` has `None`, `Low`, `Medium`, `High` and `ExtraHigh`, with no `Max`. `ResponseContinuationToken` has `ToBytes()` / `FromBytes()`. Evidence: dotnet/extensions `main`.
- **F3 — Verified on `main` 2026-11-29; recheck at the pinned version at the start of phase 1.** `OpenAIResponsesChatClient`:
  - is `[Experimental("OPENAI001")]`, which needs a scoped suppression;
  - maps `HostedWebSearchTool` → `web_search` and `ExtraHigh` → `"xhigh"`;
  - maps `max_output_tokens` → `FinishReason.Length`;
  - surfaces web-search sources as `WebSearchToolResultContent` only when `include: web_search_call.action.sources` is set through raw options;
  - honours `StoredOutputEnabled = false` from raw options.
- **F4 — Verified on `main` 2026-11-29.** The Anthropic SDK's `AsIChatClient`:
  - maps `HostedWebSearchTool` → `web_search_20250305`;
  - maps a JSON-schema `ResponseFormat` → `output_config.format`;
  - maps `Reasoning.Effort` → adaptive thinking with `output_config.effort` (`ExtraHigh` → `xhigh`);
  - maps `RequiredChatToolMode` → `tool_choice: any`;
  - maps citations → `CitationAnnotation`;
  - streams through `GetStreamingResponseAsync`.

  Evidence: `src/Anthropic/AnthropicClientExtensions.cs` in anthropics/anthropic-sdk-csharp.
- **F5 — Verified 2026-11-29 (docs).** Background responses are supported only by the OpenAI Responses API. Evidence: Microsoft Agent Framework "background responses" documentation.
- **F6 — Unverified.** The Anthropic Messages API accepts hosted web search + JSON-schema output + citations in one request, and accepts `tool_choice: any` when the only tool is a server tool. AC9 depends on this. Probed at the start of phase 3.
- **F7 — Unverified.** The OpenAI SDK accepts an `HttpClient`-backed transport and a zero-retry policy through its client options. D8, D9 and AC1 depend on this. Checked by compiling at the start of phase 1.
- **F8 — Unverified, varies by deployment.** OpenAI-compatible local servers support `response_format: json_schema` and image input inconsistently, so the local capability flags are operator-declared. AC11 and AC13 depend on this.

## 5. Phasing

Each phase is a separate PR, in this order, agreed with the maintainer.

**Phase 1 — OpenAI parity on `IChatClient`.**

1. Check F3 and F7 against the pinned package versions.
2. Add `Microsoft.Extensions.AI` and `Microsoft.Extensions.AI.OpenAI`.
3. Build `AiProviderRegistry` (OpenAI only) and `AiStageRunner`.
4. Move every call site onto the runner, with one credential lookup, including the Settings model list.
5. Add `resume_handle`, `input_tokens` and `output_tokens` to `analysis_responses`, by idempotent `ALTER TABLE` in `AppDatabase`.
6. Delete the hand-written Responses HTTP code.

Group naming keeps `gpt-6-luna`/low, and no setting or UI changes.
*Exit:* the full suite is green under D8's rules, and the live OpenAI check (AC2) has run once.

**Phase 2 — Per-stage provider settings.**

1. Add the provider fields and the group-naming stage to `AiModelSettings`, its snapshot and its validation.
2. Add the `analysis_responses.provider` column.
3. Add the capability record with its OpenAI row, and route `ForStage` through it.
4. Add the Settings UI provider selects and the per-provider model list.
5. Update `docs/SETUP.md` for the new configuration keys.

*Exit:* the settings criteria pass, and the Settings page is verified rendered at 1280, 768 and 390 px.

**Phase 3 — Anthropic provider.**

1. **Probe first:** one live request answers F6, and its response is saved as a fixture marked `captured from Anthropic API, <date>`.
2. Add the `Anthropic` package and register the provider: synchronous, streaming, 30-minute timeout, hosted search, vision.
3. Update the README's "AI data processing" section to name the configured provider instead of only OpenAI.

If F6 is falsified, stop and escalate before building on it.
*Exit:* the Anthropic and cross-provider criteria pass, and the live Anthropic check has run once.

**Phase 4 — OpenAI-compatible local provider.** Register `local` from configuration, then add the capability fallbacks, the context budget, and the docs for running against Ollama or vLLM.
*Exit:* the local-provider criteria pass, against captured responses from a real local server.

## 6. Observability

- `analysis_responses` records the provider, requested model, actual model, effort, and input and output tokens for each stage.
- Briefing and group-naming calls log the provider, model and token usage at Information level.
- Failure diagnostics keep today's shape in `analysis_diagnostics`: provider, endpoint without query string, status, request ID, and body snippet.

## 7. Legacy removal checklist

- [ ] `SendResponsesApiAsync`, `PollResponseAsync`, `HandleResponseStateAsync`, `ExtractOutputText` and `ExtractSearchCitations` removed from `AnalysisService`.
- [ ] Hand-built Responses payloads removed from the briefing writer and the group namer, and the `gpt-6-luna` constant removed (phase 2).
- [ ] The four credential lookups and the Settings lookup replaced by the registry.
- [ ] The `OpenAIModels`, `BriefingAI` and `ArticleGroupNames` named clients replaced by per-provider clients.

## 8. Acceptance criteria

- [ ] **AC1** — Given the existing test suite with its OpenAI HTTP fakes, When it runs after phase 1, Then every test passes, and the diff to existing tests is limited to constructor wiring and fixture response fields. _(test: integration, mocks the OpenAI API)_
- [ ] **AC2** — Given a real OpenAI key and an isolated local database holding one representative article, When analysis runs end to end, Then the article reaches `analyzed`, research citations are stored, and every `analysis_responses` row has an actual model and token counts. _(test: live)_
- [ ] **AC3** — Given a stage whose background response is still `in_progress` when the service instance is discarded, When a new instance retries the analysis, Then it polls the stored `resume_handle` and submits no new request. _(test: integration, mocks the OpenAI API)_
- [ ] **AC4** — Given a stage that ends with the output-limit finish reason while `OpenAI:MaxOutputTokens` is unset, When the runner handles it, Then it retries once with a 64,000-token cap and stores the result. _(test: integration, mocks the OpenAI API)_
- [ ] **AC5** — Given a key set only in `OPENAI_API_KEY`, When analysis, a briefing, group naming and the Settings model list run, Then all four use it. With no key set, each reports its existing "credential missing" outcome. _(test: integration, mocks the OpenAI API)_
- [ ] **AC6** — Given settings saved before phase 2 and an article snapshot taken under them, When they are read after the upgrade, Then every stage resolves to `openai` with its old model and effort, and group naming resolves to `gpt-6-luna`/low. _(test: integration)_
- [ ] **AC7** — Given the Settings page, When a stage uses a different provider from the default but names no model, or names a provider that is not configured, Then the save is rejected with a message naming the stage. Given a valid save, the page shows the stored providers. _(test: e2e, rendered at 1280, 768 and 390 px)_
- [ ] **AC8** — Given any form post to Settings carrying an endpoint or API key field, When it is processed, Then no endpoint or key is stored or used. _(test: integration)_
- [ ] **AC9** — Given research on Anthropic and the direct article fetch denied, When the article is analysed, Then Claude's hosted web search runs, its citations are stored in `search_citations_json`, and evidence validation keeps only claims supported by stored excerpts. _(test: integration, uses Anthropic responses captured in the phase 3 probe)_
- [ ] **AC10** — Given detection on Anthropic and every other stage on OpenAI, When an article is analysed, Then the detection request goes to Anthropic with its model, and every other stage goes to OpenAI. After the settings change, a retry of the same article keeps that routing. _(test: integration, mocks both APIs)_
- [ ] **AC11** — Given the local provider with no hosted search and a denied direct fetch, When an article is analysed, Then no web-search tool is sent, `article-search-citations` is skipped, and the analysis uses the feed summary and records that limitation. _(test: integration, uses responses captured from a real local server)_
- [ ] **AC12** — Given the local provider declaring a context window smaller than the analysis input, When the article stage runs, Then the request stays within the window, and each trimmed source appears as a coverage limitation. _(test: integration)_
- [ ] **AC13** — Given a screenshot submission and a provider declared without vision, When extraction runs, Then it fails before sending anything, with an error naming the provider and stage. _(test: integration)_

## 9. Open questions

1. **Local-only switch.** Defer the per-feed/per-submission "local only" switch from issue #6 to a follow-up PRD, as fenced in §3? *Recommendation:* defer. Without it, sending only to the local provider is achieved by setting every stage to `local`.
2. **Live checks need your hands.** AC2, the phase 3 probe and the live Anthropic check spend a small amount of real credit and need your OpenAI and Anthropic keys. AGENTS.md rules out credits in ordinary tests, so these run once per phase with your permission.
3. **Local server for phase 4.** Which server should the fixtures be captured from? Ollama on this machine is the default assumption.
4. **Test environment.** The repo pins .NET SDK 11.0.100, which is not installed here. Should the build install it, or run `dotnet test` in the `mcr.microsoft.com/dotnet/sdk:11.0` container?

## 10. References

- Issue #6 and the maintainer's comment: https://github.com/f-bader/threatintelaggro/issues/6
- M.E.AI `ChatOptions`: https://source.dot.net/Microsoft.Extensions.AI.Abstractions/ChatCompletion/ChatOptions.cs.html
- OpenAI Responses adapter: https://github.com/dotnet/extensions/blob/main/src/Libraries/Microsoft.Extensions.AI.OpenAI/OpenAIResponsesChatClient.cs
- Anthropic `IChatClient` adapter: https://github.com/anthropics/anthropic-sdk-csharp/blob/main/src/Anthropic/AnthropicClientExtensions.cs
- Background responses: https://learn.microsoft.com/en-us/agent-framework/agents/background-responses
- Code today: `src/ThreatIntelAggro/AnalysisService.cs:392-550`, `Briefings.cs:146-191`, `ArticleGrouping.cs:351-431`, `AiModelSettings.cs`, `Pages/Settings.cshtml.cs:107-139`
