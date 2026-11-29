# PRD-1 — Provider-neutral AI layer on Microsoft.Extensions.AI

**Status:** Approved — 2026-11-29, framing approved ("let's do the separate field per stage … draft a PRD for this"), build approved ("happy with the PRD")
**Depth:** Deep — three outside APIs, a schema migration, and a security boundary (configurable endpoints on an app with no authentication).
**Tracks:** [issue #6](https://github.com/f-bader/threatintelaggro/issues/6) and the maintainer's reply of 2026-11-28.

## 1. Purpose

Every AI call goes to OpenAI's Responses API through hand-written HTTP code in three places: `AnalysisService`, `OpenAiBriefingWriter` and `OpenAiArticleGroupNameGenerator`. The credential lookup is repeated in four places, with a fifth for the Settings model list. Group naming hardcodes `gpt-6-luna`.

A SOC (Security Operations Centre) cannot use the app if it must keep TLP:AMBER/RED material (Traffic Light Protocol, restricted sharing) on its own network, or if it prefers Anthropic's models. Moving AI calls to a local model is not enough by itself, because generated KQL also leaves the machine through the KQL validator (`mcp.xdrinternals.com`).

The maintainer asked for the abstraction to be Microsoft.Extensions.AI (M.E.AI) `IChatClient`, with provider SDKs underneath and small provider-specific extensions where needed. Stage routing, configuration, persistence and evidence validation stay owned by the app.

## 2. Goals

1. All AI calls go through one app-owned stage runner on top of `IChatClient`. Behaviour with OpenAI stays the same, including background mode and resume after a restart.
2. One credential and endpoint configuration per provider, read only from environment or configuration.
3. Each pipeline stage, including group naming, can pick its own **provider and model pair** and its effort. Retries keep the choices in force when the analysis started. A reanalysis uses the current settings.
4. Anthropic Claude works as a provider, including its hosted web search and citations.
5. An OpenAI-compatible local server (Ollama, vLLM, LM Studio, llama.cpp) works as a provider. It gets its own output cap, a context budget, and a defined fallback when hosted search is not available.
6. Token usage is recorded for every analysis stage.
7. An operator can keep report-derived data on their network. With only the `local` provider configured (no OpenAI or Anthropic credentials) and the KQL validator switched off, analysis, briefings and group naming contact no host except the local endpoint and the article and reference URLs being fetched. What each provider retains is documented.

## 3. Non-Goals

- **TLP marking, or a "local only" switch per feed or submission.** The app has no TLP field today (scan of 2026-11-29). This needs its own UI and its own routing guarantees, so it is deferred to a follow-up PRD (see §9 Q1). Goal 7 gives the install-wide equivalent.
- **More than one local endpoint, and Azure OpenAI as a separate provider.** One `local` provider only. Azure stays reachable as today, through a deployment ID on the OpenAI provider.
- **Setting endpoints or keys from the UI.** Ever. This is the SSRF (server-side request forgery) boundary.
- **Background mode for Anthropic or local providers.** Their calls run synchronously, and a call still running when the process restarts is lost (accepted at framing).
- **Changing prompts, schemas, evidence validation, or the KQL validator's request and parsing.** The only change to the validator is an off switch (D15).
- **Function calling, agent loops, or continuing Anthropic's paused turns.** Stages remain single request → JSON response.
- **Quality tuning for weaker models.** We document the risk; we do not re-prompt per provider.
- **Hiding the app's IP address from article publishers.** Direct article fetching stays as it is.

## 4. Design

### 4.1 Decisions (locked)

- **D1 — `IChatClient` is the only transport abstraction.** There is no app-level provider interface. *Rationale:* the maintainer's direction, and one well-known contract instead of three request implementations.
- **D2 — Provider SDKs underneath.** OpenAI uses `Microsoft.Extensions.AI.OpenAI`, which wraps the official `OpenAI` SDK. Anthropic uses the official `Anthropic` SDK's `AsIChatClient()`. Local uses the same OpenAI SDK pointed at the configured endpoint, through the Chat Completions client. *Rationale:* local needs no extra package, and the maintainer accepted the new dependencies.
- **D3 — The app owns a stage runner** (`AiStageRunner`). It turns a stage request into `ChatMessage`s and `ChatOptions`, applies the provider-specific raw options, handles background mode and resume, maps errors, enforces required search (D14), and extracts output text, citations, usage and the actual model. Analysis, briefings and group naming all call it. *Rationale:* the stage is the app's unit of work. Provider differences stay inside one class.
- **D4 — Provider and model are stored and inherited as a pair.** The provider is a separate field, not a `provider:model` string, because Ollama model tags contain colons (`llama3.1:8b`). Each stage either leaves both empty and inherits the default pair, or stores both. A model saved without a provider gets the default provider written explicitly at save time. Effort still inherits on its own. *Rationale:* if they inherited independently, changing the default provider would silently pair an OpenAI model ID with another provider.
- **D5 — Provider capabilities are declared by the app, not discovered.** Each provider has a capability record:

  | Field | Meaning |
  |---|---|
  | `HostedSearch` | the provider can run web search itself |
  | `ForceSearch` | search can be made mandatory through tool choice |
  | `SearchWithSchema` | search and a JSON schema work in one request |
  | `Background` | background mode with polling |
  | `Vision` | image input |
  | `StrictSchema` | strict JSON-schema output |
  | `ContextWindow` | input size limit, in tokens |
  | `MaxOutputTokens` | output cap, in tokens |

  The Anthropic values come from the phase 0 probe. The OpenAI and Anthropic rows declare no `ContextWindow`, so the context budget and D17's restriction on the 64,000-token retry do not apply to them. *Rationale:* `IChatClient` has no capability model. `ChatClientMetadata` carries only the provider name, endpoint and default model.
- **D6 — Providers without background mode run synchronously** with streaming aggregation and a 30-minute stage timeout. A restart loses the call that was running, and the retry submits a new one. *Rationale:* accepted at framing. The timeout matches today's polling ceiling.
- **D7 — Resume uses an opaque handle.** `analysis_responses.resume_handle` stores the base64 of `ResponseContinuationToken.ToBytes()`. `response_id` stays as a diagnostic value. *Rationale:* this is the provider-neutral form of today's `response_id` polling.
- **D8 — Existing tests keep their HTTP fakes.** The OpenAI SDK is given our `IHttpClientFactory` clients through its transport option, so tests keep intercepting `api.openai.com` at the HTTP level. In phases 1–2, existing tests may change in only three ways:
  - (a) constructor wiring;
  - (b) response fields the SDK needs in order to parse a fixture;
  - (c) how a fake reads the request, listed by name in the PR. Known so far: `ArticleGroupingTests.NamingResponseHandler` reads `input` as a string, and the adapter sends an array.

  No assertion is removed or weakened. The one exception is D16's reanalysis change, which updates the snapshot assertion at `MediumFindingsTests.cs:761` deliberately in phase 2.

  New tests use fixtures captured from the real APIs (phase 0) and say so beside the fixture. Some cases cannot be produced on demand: an OpenAI `failed` response, an Anthropic response without search, and an Anthropic `pause_turn`. For these, a fixture may be derived from a captured one by a single stated edit, labelled `derived from <capture>: <edit>`. Runner-level tests may use a fake `IChatClient`. *Rationale:* agreed at framing and widened on the user's word, 2026-11-29.
- **D9 — The app keeps its own retry and polling policy.** SDK retries are turned off, so a transient error is not retried twice. *Rationale:* parity. Today's backoff schedule and 30-minute ceiling stay.
- **D10 — Endpoints and keys come from configuration only** (§4.3 *Configuration*).
  - Settings shows only configured/missing, never the values.
  - Provider IDs form a closed set (`openai`, `anthropic`, `local`). They are checked whenever settings or a snapshot are read, so an unknown ID fails before any lookup or request.
  - Error text and diagnostics name the provider ID, never the endpoint or a key. That text reaches the Inbox and the unauthenticated `/internal/articles/status`. For any exception from a provider call, the runner records a message it composes itself: provider ID, stage, HTTP status or failure kind (connection refused, timeout), and the request ID. It does not chain raw exception messages, because .NET puts `host:port` into transport errors. Briefing failures follow the same rule.
  - A local endpoint may be a private address on purpose; the operator's configuration is trusted.

  *Rationale:* the UI has no authentication.
- **D11 — Effort mapping.** `none`, `low`, `medium` and `high` map to the `ReasoningEffort` value of the same name, and `xhigh` maps to `ExtraHigh`. `max` (which the save validation accepts but the UI never offered) also maps to `ExtraHigh`. An empty effort sends no reasoning option, as today.
- **D12 — No ADR.** The repo keeps no ADRs, and this PRD plus issue #6 carry the decision record.
- **D13 — Data handling per provider.**
  - **OpenAI:** every request sends `store: false`. Background mode still keeps a response for a short time so it can be polled, and this is documented. The duration is rechecked against OpenAI's current docs before it is written into the README.
  - **Anthropic:** the adapter uses only features eligible for Zero Data Retention (ZDR): the Messages API, structured output, and basic web search (`web_search_20250305`, with no dynamic filtering). No Batch API, Files API or code execution. The docs explain that ZDR is agreed per organization, and that "Covered Models" require 30-day retention.
  - **Local:** nothing leaves the network.
  - The README's "AI data processing" section, `docs/SETUP.md`, and a one-line note per provider in Settings say this.

  *Rationale:* the user's request, 2026-11-29.
- **D14 — Required search without forced tool choice.** When a stage requires search and the provider lacks `ForceSearch`:
  1. The runner sends search as optional (`auto`) and states the requirement in the instructions.
  2. It then requires at least one web-search result with a URL in the response. For Anthropic, that means a `web_search_tool_result` block, surfaced as `WebSearchToolResultContent`.
  3. Those result URLs are stored in `search_citations_json`, merged with any citation annotations. They play the role of OpenAI's `action.sources`, which `BuildSearchExcerptSources` matches excerpts against (`AnalysisService.cs:649-665`). Inline citations alone are not required, because they may be unavailable alongside a JSON schema (F6b).
  4. With no search result, the runner retries once, then fails the stage with a clear error.

  OpenAI keeps `tool_choice: required`, for parity. An Anthropic `pause_turn` stop fails the stage with a clear error; it is not continued. *Rationale:* Anthropic's API rejects forced tool choice on current models, as reported by the design review.
- **D15 — The KQL validator gets an off switch:** `KqlValidator:Enabled`, default `true`. When `false`, validation returns the existing `unavailable` state with the message "KQL validation is disabled by configuration". No request is sent, and no KQL repair stage runs. *Rationale:* needed for Goal 7. It reuses an existing state, so there is no UI or schema change. Accepted 2026-11-29.
- **D16 — Settings snapshots.**
  - A retry of an analysis that is in progress or failed keeps its snapshot.
  - A reanalysis deletes the snapshot and the article's `analysis_responses` rows, so it runs on the current settings.
  - When a snapshot names a provider that is not configured at run time, the article fails before any request, with a message naming the provider. The snapshot and the stage rows are discarded, so the next retry uses the current settings.
  - `AnalyzeOneAsync`'s early return on a missing OpenAI key becomes "no provider configured at all".

  *Rationale:* switching to local must not leave old articles pinned to OpenAI. Accepted 2026-11-29.
- **D17 — Output cap per provider.** `AI:Providers:<P>:MaxOutputTokens` sets each provider's cap.
  - **OpenAI** falls back to `OpenAI:MaxOutputTokens`, then 32,000, as today.
  - **Anthropic** defaults to 32,000.
  - **Local** defaults to 8,192, and its cap must be below its `ContextWindow`; otherwise the provider counts as not configured and a startup error is logged.
  - The automatic retry at 64,000 tokens applies only to providers with no declared context window, which today means OpenAI and Anthropic (D5).
- **D18 — Fail fast without content.** When the article text is empty, the provider has no hosted search and there is no feed summary, analysis fails before any model call.

### 4.2 Assumptions (load-bearing)

- **A1** — The OpenAI SDK can parse the existing minimal fixture responses (`id`, `status`, `model`, `output`). If it cannot, the fixtures gain only the fields it requires (D8b).
- **A2** — `analysis_responses.status` values other than `completed` and `failed` are only used for reuse decisions, never shown in the UI. A generic `in_progress` is therefore enough for providers that report no status. *(Checked with grep, 2026-11-29: only `AnalysisService.cs` and `AppDatabase.cs` read the table.)*
- **A3** — No saved settings in the field use effort `max`.
- **A4** — Background stages still in flight when phase 1 deploys can be resubmitted once. Old rows have a `response_id` but no `resume_handle`, and they are treated as not resumable.
- **A5** — ~~Analysis input is roughly 45–60k tokens (from issue #6, unmeasured).~~ *Corrected 2026-11-29 from code constants:*
  - Body: up to 65,000 characters (`AnalysisService.cs:137`).
  - References: 8 × 14,000 characters (`:193`).
  - Excerpts: 8 × 1,800 characters (`:663`).

  That is about 48k tokens at characters ÷ 4. Detection and repair stages re-send all sources.
- **A6** — The 121 existing tests pass on `main` as of 8d4cb84. Not yet confirmed: no .NET 11 SDK was available on 2026-11-29 (§9 Q4).
- **A7** — Characters ÷ 4 undercounts hashes and URLs, so the context budget adds a 20% safety margin.

### 4.3 Design details

**Request mapping.** Today's Responses API fields → M.E.AI (Microsoft.Extensions.AI):

| Today | M.E.AI | Notes |
|---|---|---|
| `model`, `instructions`, `max_output_tokens` | `ModelId`, `Instructions`, `MaxOutputTokens` | cap per provider (D17) |
| `text.format` json_schema, strict | `ResponseFormat = ChatResponseFormat.ForJsonSchema(...)` | strict flag through the adapter's option; the schema on the wire must equal the app's schema (AC5) |
| `reasoning.effort` | `Reasoning.Effort` | D11 |
| `input_image` data URL | `DataContent` in the user message | screenshot stage |
| `tools: [web_search]`, `tool_choice: required` | `Tools = [HostedWebSearchTool]`, `ToolMode = RequireAny` | `RequireAny` only where `ForceSearch`; otherwise D14 |
| `include: web_search_call.action.sources`, `store: false` | OpenAI raw options via `RawRepresentationFactory` | provider-specific extension (D13) |
| `background: true` + `GET /responses/{id}` | `AllowBackgroundResponses` + `ContinuationToken` | OpenAI analysis stages only; briefings and group naming stay synchronous with today's 2-minute and 30-second limits |
| `incomplete_details.reason = max_output_tokens` | `FinishReason == Length` | 64,000-token retry per D17 |
| status `failed` / `cancelled` + `error` | OpenAI `RawRepresentation` (`ResponseResult`) | same error text as today |
| `output[].content[].output_text` | `ChatResponse.Text` | |
| `web_search_call` sources + `url_citation` | `WebSearchToolResultContent` + `CitationAnnotation` | same public-HTTP filter and de-duplication |
| response `model`, `usage` | `ChatResponse.ModelId`, `Usage` | |
| HTTP 404 while polling | SDK exception, status 404 → resubmit | message unchanged |
| failure diagnostics: status, request ID, body snippet | rebuilt from the SDK exception's raw response | provider ID instead of endpoint (D10) |

**Components.**

- `AiProviderRegistry` (singleton) — provider ID → a lazily created `IChatClient`, a capability record (D5), a model lister and a retention note (D13). It is built from configuration and `IHttpClientFactory`. Each provider has its own named `HttpClient`: OpenAI 90 s (background calls are short), Anthropic and local 30 min (D6).
- `AiStageRunner` — `RunAsync(AiStageRequest)` returns `AiStageResult` (text, citations JSON, actual model, usage).
  - **The request carries:** stage key, provider, model, effort, instructions, input (text, or text plus images), optional schema, search mode (`none` / `allowed` / `required`), and an optional persistence key (article ID + stage key).
  - **Persistence** covers `analysis_responses` writes, reuse, resume, and the output-limit retry. All of it moves from `AnalysisService.CallModelAsync` with its meaning unchanged.
- `AnalysisService` keeps all prompts, schemas, evidence validation and stage order. It replaces `CallModelAsync` and its helpers with runner calls, and checks capabilities before each stage. Its `HttpClient` stays for the KQL validator.
- `OpenAiBriefingWriter` → `AiBriefingWriter`, and `OpenAiArticleGroupNameGenerator` → `AiArticleGroupNameGenerator`. Both use the runner without persistence. `IBriefingWriter` and `Briefing:MockProvider` stay.

**Configuration** (D10, D15, D17). New keys sit under `AI:Providers`. The existing keys are kept as fallbacks:

| Provider | Keys | Fallback |
|---|---|---|
| openai | `AI:Providers:OpenAI:ApiKey`, `:MaxOutputTokens` | `OpenAI:ApiKey`, `OPENAI_API_KEY`; `OpenAI:MaxOutputTokens` |
| anthropic | `AI:Providers:Anthropic:ApiKey`, `:MaxOutputTokens` | `ANTHROPIC_API_KEY` |
| local | `AI:Providers:Local:Endpoint`, `:ApiKey` (optional), `:MaxOutputTokens`, `:ContextWindow`, `:Vision`, `:StrictSchema` | — |
| KQL validator | `KqlValidator:Enabled` (default `true`), `KqlValidator:Endpoint` (existing) | — |

A provider counts as configured when it has a key, or for local, an endpoint and a valid cap and window.

**Settings and snapshot** (phase 2).

- `AiModelSettings` gains `Provider`, `ResearchProvider`, `ArticleProvider`, `DetectionProvider` and `RepairProvider`. It also gains a group-naming stage: `GroupingProvider`, `GroupingModel` and `GroupingEffort`.
- Each stage pair follows D4. An empty default provider means `openai`, which keeps old saved settings and old per-article snapshots readable.
- **Save validation:**
  - A stage that sets a provider must also set a model, or the save is rejected.
  - A stage that sets a model without a provider is saved with the default provider written explicitly. That keeps the pair fixed (D4), and lets `MediumFindingsTests.cs:796`, which saves `DetectionModel` alone, keep passing.
  - The provider must be in the closed set.
  - An *explicitly chosen* provider must be configured. That check runs in the Settings page handler, not in `AiModelSettingsService.Save`. An empty default provider (meaning `openai`) can still be saved without a key, as today, so `MediumFindingsTests.cs:795-797` keeps passing.
- **Legacy import:** a one-time marker, `ai_settings_provider_migrated`, distinguishes an old row from a new one that leaves grouping empty to inherit. This follows the precedent at `Program.cs:77-81`. On first read after phase 2:
  - A stage with a model and no provider gets `openai` written explicitly.
  - Settings saved before phase 2 get `GroupingProvider = openai`, `GroupingModel = gpt-6-luna` and `GroupingEffort = low`.
- `ForStage` keeps returning `(model, effort)`, so `MediumFindingsTests.cs:801-803` stays unchanged. A new `ResolveStage` returns `(provider, model, effort)`, checked against the closed set (D10), and the runner uses that. Screenshot extraction, article-search-citations and briefings keep using the default pair, as today.
- **Snapshots** follow D16.
- `analysis_responses` gains a `provider` column. `input_tokens` and `output_tokens` land in phase 1.
- **Settings UI:**
  - A provider `<select>` beside each model field lists only configured providers.
  - A retention note per provider (D13).
  - **Load model IDs** asks the selected provider (Anthropic and local through their model APIs). The model field stays free text.

**Capability fallbacks** (phases 3–4).

- **Required search on a provider without `ForceSearch`:** D14.
- **Web search on a provider without `HostedSearch`:**
  - Research runs from the fetched article and feed content, and `search_excerpts` stays empty.
  - The `article-search-citations` stage is skipped.
  - When the direct fetch was denied (401/403), analysis uses the feed summary, and a coverage limitation records it.
  - With no feed summary either, D18 applies.
- **Screenshot extraction on a provider without `Vision`:** fails before any request, with an error naming the provider and stage.

**Context budget** (phase 4). This applies only when the provider declares a context window.

1. **Available input** = (`ContextWindow` − `MaxOutputTokens`) × 0.8, using characters ÷ 4 as the estimate.
2. **When the estimate is over:**
   1. Drop the `sources` and reference excerpts, largest first.
   2. Then truncate the article body.
   3. Record each cut as a coverage limitation.

   Evidence validation then rejects any claim whose source was dropped.
3. **Truncation check:** the stage fails as "input may have been truncated by the server" in either of two cases. Some local servers truncate silently (F11).
   - The server reports input tokens at or above `ContextWindow` − `MaxOutputTokens`.
   - The server reports input tokens below 60% of the app's own estimate. This catches a server whose real context length is smaller than the declared one.

   The docs explain how to set the server's context length, for example Ollama's `num_ctx` / `OLLAMA_CONTEXT_LENGTH`.

### 4.4 Platform facts

- **F1 — Verified 2026-11-29.** M.E.AI `ChatOptions` has `Instructions`, `ModelId`, `MaxOutputTokens`, `ResponseFormat`, `Reasoning`, `ToolMode`, `AllowBackgroundResponses` and `ContinuationToken`. The background properties are stable. Evidence: the `ChatOptions.cs` source on source.dot.net, and dotnet/extensions PR #7512.
- **F2 — Verified 2026-11-29.** `ReasoningEffort` has `None`, `Low`, `Medium`, `High` and `ExtraHigh`, with no `Max`. `ResponseContinuationToken` has `ToBytes()` / `FromBytes()`. Evidence: dotnet/extensions `main`.
- **F3 — Verified on `main` 2026-11-29; recheck at the pinned version in phase 1, step 1.** `OpenAIResponsesChatClient`:
  - is `[Experimental("OPENAI001")]`, which needs a scoped suppression;
  - maps `HostedWebSearchTool` → `web_search` and `ExtraHigh` → `"xhigh"`;
  - maps `max_output_tokens` → `FinishReason.Length`;
  - surfaces web-search sources only when `include: web_search_call.action.sources` is set through raw options;
  - honours `StoredOutputEnabled = false`;
  - issues a continuation token only when the response has `background: true` and status `queued`/`in_progress`;
  - always sends `input` as an array of items;
  - transforms strict schemas.

  The design review confirmed the last three.
- **F4 — Verified on `main` 2026-11-29.** The Anthropic SDK's `AsIChatClient`:
  - maps `HostedWebSearchTool` → `web_search_20250305`;
  - maps a JSON-schema `ResponseFormat` → `output_config.format`;
  - maps `Reasoning.Effort` → adaptive thinking with `output_config.effort`;
  - maps `RequiredChatToolMode` → `tool_choice: any`, unconditionally;
  - maps citations → `CitationAnnotation`;
  - surfaces `pause_turn` without continuing it.

  Evidence: `src/Anthropic/AnthropicClientExtensions.cs`.
- **F5 — Verified 2026-11-29 (docs).** Background responses are supported only by the OpenAI Responses API. Evidence: Microsoft Agent Framework "background responses" documentation.
- **F6a — Contradicted by Anthropic's API reference, as reported by the design review on 2026-11-29; confirm in phase 0.** Forced tool choice (`any`/`tool`) returns 400 on current models, and with thinking on older ones. D14 is the response.
- **F6b — Unverified.** What the Anthropic Messages API does with hosted web search plus `output_config.format` in one request. Anthropic's structured-outputs page lists citations as incompatible with a format, and web search always produces citations. The design review reported this on 2026-11-29 from a truncated fetch, so it is likely rather than certain. There are three possible outcomes:
  - rejected (400);
  - accepted with citation annotations;
  - accepted with `web_search_tool_result` blocks but no citation annotations.

  The phase 0 probe records which one occurs. D14 works with the second and third. If the request is rejected, search and schema are split across two requests, and that is escalated before phase 3. AC12 and the `SearchWithSchema` flag depend on this.
- **F7 — Unverified.** The OpenAI SDK accepts an `HttpClient`-backed transport and a zero-retry policy through its client options. D8, D9 and AC1 depend on this. Checked by compiling in phase 1, step 1.
- **F8 — Unverified, varies by deployment.** OpenAI-compatible local servers support `response_format: json_schema` and image input inconsistently, so the local capability flags are operator-declared. AC14, AC15 and AC17 depend on this.
- **F9 — Verified 2026-11-29 (docs, with one gap).** OpenAI treats `store: false` as "no stored application state". OpenAI's own guides disagree on whether background mode is compatible with ZDR. The background-mode retention figure ("about 10 minutes", from a search summary) was not found by the design review in the guide it fetched, so it is rechecked before the docs quote it (D13). Evidence: OpenAI "your data" and "background mode" guides.
- **F10 — Verified 2026-11-29 (docs).** Anthropic retention is set per organization (ZDR by agreement), with no per-request flag.
  - "Covered Models" require 30-day retention.
  - Structured output caches only the schema, for up to 24 hours.
  - Basic web search is ZDR-eligible; dynamic filtering is not.
  - The Batch API, Files API and code execution retain data on their own terms.

  Evidence: Anthropic "API and data retention".
- **F11 — Unverified.** Some local servers (Ollama by default) truncate over-long prompts without an error. AC16's truncation check depends on the server reporting input tokens.

## 5. Phasing

Each of phases 1–4 is a separate PR, in the order agreed with the maintainer. Phase 0 produces no production code; its fixtures land with phase 1.

**Phase 0 — Probe and capture.** This needs the user's OpenAI and Anthropic keys and a few small requests (§9 Q2).

- **Anthropic**, using the real `ResearchSchema`, `ArticleSearchSchema`, the intended model, and an effort level:
  1. Confirm F6a.
  2. Answer F6b, recording which of its three outcomes occurs and whether `web_search_tool_result` blocks carry result URLs.
  3. Note whether `pause_turn` occurs.
  4. Fill in the Anthropic capability row.
- **OpenAI:**
  1. Capture one background analysis stage (POST queued, GET in progress, GET completed).
  2. Capture one incomplete `max_output_tokens` response.
  3. Capture one 404 on an expired response ID.
  4. Capture one `cancelled` response via `POST /responses/{id}/cancel`.
- Save every response as a fixture marked `captured from <API>, <date>`. Derived fixtures follow D8.

*Exit:* F6a and F6b are recorded in §4.4, the Anthropic capability values are recorded, and the fixtures are committed. If F6b is falsified, escalate before phase 3 planning continues.

**Phase 1 — OpenAI parity on `IChatClient`.**

1. Check F3 and F7 against the pinned package versions.
2. Add `Microsoft.Extensions.AI` and `Microsoft.Extensions.AI.OpenAI`.
3. Build `AiProviderRegistry` (OpenAI only) and `AiStageRunner`.
4. Move every call site onto the runner, with one credential lookup, including the Settings model list.
5. Add `resume_handle`, `input_tokens` and `output_tokens` to `analysis_responses`, by idempotent `ALTER TABLE` in `AppDatabase`.
6. Delete the hand-written Responses HTTP code.

Group naming keeps `gpt-6-luna`/low, and no setting or UI changes.
*Exit:* the full suite is green under D8. AC2–AC6 pass, AC2 having run live once.

**Phase 2 — Per-stage provider settings and egress controls.**

1. Add provider pairs and the group-naming stage to `AiModelSettings` (D4), with closed-set checks (D10) and the legacy import.
2. Apply the snapshot rules (D16).
3. Add the `analysis_responses.provider` column.
4. Add the capability record with its OpenAI row.
5. Add the KQL validator off switch (D15).
6. Add the Settings UI: provider selects, per-provider model list, and retention notes.
7. Update `docs/SETUP.md`.

*Exit:* AC7–AC10 pass, and the Settings page is verified rendered at 1280, 768 and 390 px.

**Phase 3 — Anthropic provider.**

1. Add the `Anthropic` package.
2. Register the provider with the probe's capability row: synchronous, streaming, 30-minute timeout, cap per D17.
3. Add D14 (required search via citation check, `pause_turn` fails the stage), restricted to ZDR-eligible features (D13).
4. Update the README's "AI data processing" section.

*Exit:* AC11–AC13 pass, AC11 having run live once.

**Phase 4 — OpenAI-compatible local provider.**

1. Register `local` from configuration.
2. Add the capability fallbacks, D17's local cap, D18, the context budget and truncation check, and docs for running against Ollama or vLLM.

*Exit:* AC14–AC19 pass. AC14 runs live against a named local model and context window, and its responses become the AC15 fixtures.

## 6. Observability

- `analysis_responses` records the provider, requested model, actual model, effort, and input and output tokens for each stage.
- Briefing and group-naming calls log the provider, model and token usage at Information level.
- Failure diagnostics keep today's shape in `analysis_diagnostics`, but name the provider ID instead of the endpoint (D10): stage, status, request ID, body snippet.
- Context-budget cuts and the truncation check appear as coverage limitations or as stage errors.

## 7. Legacy removal checklist

- [ ] `SendResponsesApiAsync`, `PollResponseAsync`, `HandleResponseStateAsync`, `ExtractOutputText` and `ExtractSearchCitations` removed from `AnalysisService`.
- [ ] Hand-built Responses payloads removed from the briefing writer and the group namer, and the `gpt-6-luna` constant removed (phase 2).
- [ ] The four credential lookups and the Settings lookup replaced by the registry.
- [ ] The `OpenAIModels`, `BriefingAI` and `ArticleGroupNames` named clients replaced by per-provider clients.
- [ ] The OpenAI-key early return in `AnalyzeOneAsync` replaced (D16).

## 8. Acceptance criteria

**Phase 1 — OpenAI parity**

- [ ] **AC1** — Given the existing test suite with its OpenAI HTTP fakes, When it runs after phase 1, Then every test passes, and the diff to existing tests stays within D8 (a)–(c). _(test: integration, mocks the OpenAI API)_
- [ ] **AC2** — Given a real OpenAI key and an isolated local database holding one representative article, When analysis runs end to end, with the service instance discarded mid-stage and a new one started, Then the article reaches `analyzed`, research citations are stored, every `analysis_responses` row has an actual model and token counts, and each stage was POSTed exactly once. _(test: live)_
- [ ] **AC3** — Given a stage whose background response is `in_progress` when the service instance is discarded, When a new instance retries the analysis, Then it polls the stored `resume_handle` and submits no new request. _(test: integration, OpenAI responses captured in phase 0)_
- [ ] **AC4** — Given a captured 404 on poll, a captured `cancelled` response, a `failed` response derived from it, and an output-limit response with no configured cap, When the runner handles each, Then it resubmits once on the 404, records the same error text as today for `cancelled` and `failed`, and retries once at 64,000 tokens for the output limit. _(test: integration, OpenAI responses captured in phase 0, one derived per D8)_
- [ ] **AC5** — Given any OpenAI request from analysis, briefings or group naming, When it is sent, Then it carries `store: false`, and its JSON schema equals the app's schema. For research after a denied fetch, it carries `web_search`, `tool_choice: required` and the sources `include`. _(test: integration, mocks the OpenAI API)_
- [ ] **AC6** — Given a key set only in `OPENAI_API_KEY`, When analysis, a briefing, group naming and the Settings model list run, Then all four use it. With no key set, each reports its existing "credential missing" outcome. _(test: integration, mocks the OpenAI API)_

**Phase 2 — Settings and egress controls**

- [ ] **AC7** — Given settings saved before phase 2, including a stage with a model and no provider, and an article snapshot taken under them, When they are read after the upgrade, Then every stage resolves to `openai` with its old model and effort, and group naming resolves to `openai`/`gpt-6-luna`/low, with the provider written explicitly. _(test: integration)_
- [ ] **AC8** — Given the Settings page, When a stage sets a provider without a model, or an unconfigured provider, Then the save is rejected with a message naming the stage. When a stage sets a model without a provider, Then it is saved with the default provider shown explicitly. Given a valid save, the page shows the stored pairs and each provider's retention note. _(test: e2e, rendered at 1280, 768 and 390 px)_
- [ ] **AC9** — Given a stored settings row or snapshot carrying an unknown or crafted provider ID, When analysis, a briefing or group naming reads it, Then it fails with a message naming the stage, before any configuration lookup or request. _(test: integration)_
- [ ] **AC10** — Given an analysis snapshot, When a failed analysis is retried, Then it keeps the snapshot. When it is reanalysed, Then it runs on the current settings. When the snapshot's provider is no longer configured, Then the article fails before any request with a message naming the provider, and the next retry uses the current settings. _(test: integration)_

**Phase 3 — Anthropic**

- [ ] **AC11** — Given a real Anthropic key with every stage on Anthropic, When a normally fetched article is analysed in an isolated local database, Then it reaches `analyzed`, with citations stored and evidence validation applied. _(test: live)_
- [ ] **AC12** — Given research on Anthropic and a denied direct fetch, When the stage runs, Then the request carries `web_search_20250305` without forced tool choice or dynamic filtering. A response with at least one web-search result URL completes the stage and stores those URLs in `search_citations_json`. A response with none is retried once, then fails the stage with a clear error. A `pause_turn` fails the stage. _(test: integration, Anthropic responses captured in phase 0; no-search and `pause_turn` derived per D8)_
- [ ] **AC13** — Given detection on Anthropic and every other stage on OpenAI, When an article is analysed, Then the detection request goes to Anthropic with its model, and every other stage goes to OpenAI. After the settings change, a retry of the same article keeps that routing. _(test: integration, mocks both APIs)_

**Phase 4 — Local**

- [ ] **AC14** — Given a local server with a named model and declared context window, When a normally fetched article is analysed in an isolated local database, Then it reaches `analyzed`, and the responses are saved as fixtures. _(test: live)_
- [ ] **AC15** — Given the local provider with no hosted search, When an article whose direct fetch was denied is analysed, Then no web-search tool is sent, `article-search-citations` is skipped, and the analysis uses the feed summary and records the limitation. With no feed summary either, the article fails before any model call. _(test: integration, responses captured in AC14)_
- [ ] **AC16** — Given the local provider declaring a context window smaller than the analysis input, When the article stage runs, Then the estimated request stays within the budget, each trimmed source appears as a coverage limitation, and the 64,000-token retry is not used. A reported input-token count at the limit, or below 60% of the estimate, fails the stage as possibly truncated. _(test: integration)_
- [ ] **AC17** — Given a screenshot submission and a provider declared without vision, When extraction runs, Then it fails before sending anything, with an error naming the provider and stage. _(test: integration)_
- [ ] **AC18** — Given only `local` configured and `KqlValidator:Enabled=false`, When an article is analysed and a briefing and group naming run, Then no host is contacted except the local endpoint and the article and reference URLs. A handler fails the test on any other host. _(test: integration)_
- [ ] **AC19** — Given a local endpoint that refuses the connection, one that times out, and one that returns HTTP 500, When an analysis stage and a briefing fail against each, Then `ai_error`, the diagnostics row, the briefing error and `/internal/articles/status` name the provider ID, and contain neither the endpoint's host or port nor any key. _(test: integration)_

## 9. Open questions

1. **TLP / local-only per feed or submission.** Deferred to a follow-up PRD (§3). Until then, an install keeps material local by putting every stage on `local` and turning the validator off (Goal 7). *Recommendation:* defer.
2. **Live checks need your hands.** Phase 0 and AC2 need your OpenAI key; phase 0 and AC11 need your Anthropic key. Each spends a small amount of real credit, once. AGENTS.md rules out credits in ordinary tests, so none of these run in the suite.
3. **Local server for AC14.** The assumption is Ollama on this machine. The model and context window will be named at phase 4.
4. **Test environment.** The repo pins .NET SDK 11.0.100, which is not installed here. Should the build install it, or run `dotnet test` in the `mcr.microsoft.com/dotnet/sdk:11.0` container?

## 10. References

- Issue #6 and the maintainer's comment: https://github.com/f-bader/threatintelaggro/issues/6
- M.E.AI `ChatOptions`: https://source.dot.net/Microsoft.Extensions.AI.Abstractions/ChatCompletion/ChatOptions.cs.html
- OpenAI Responses adapter: https://github.com/dotnet/extensions/blob/main/src/Libraries/Microsoft.Extensions.AI.OpenAI/OpenAIResponsesChatClient.cs
- Anthropic `IChatClient` adapter: https://github.com/anthropics/anthropic-sdk-csharp/blob/main/src/Anthropic/AnthropicClientExtensions.cs
- Background responses: https://learn.microsoft.com/en-us/agent-framework/agents/background-responses
- OpenAI data controls: https://developers.openai.com/api/docs/guides/your-data · background mode: https://developers.openai.com/api/docs/guides/background
- Anthropic retention: https://platform.claude.com/docs/en/manage-claude/api-and-data-retention
- Code today: `src/ThreatIntelAggro/AnalysisService.cs:23-57,392-550,611-631`, `Briefings.cs:146-191`, `ArticleGrouping.cs:351-431`, `AiModelSettings.cs`, `Pages/Settings.cshtml.cs:107-139`, `Program.cs:140`
