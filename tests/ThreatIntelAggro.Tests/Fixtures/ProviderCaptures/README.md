# Provider captures

Real provider responses that the tests replay through a fake HTTP handler, for behaviour that
hand-written bodies could get wrong. Each file records its source in `_capture`, plus the request
that produced it, the HTTP status, the provider request ID, and the response body. No request
headers or keys are stored.

| File | What it shows |
|---|---|
| `openai-background-get-completed-with-sources.json` | OpenAI Responses API, 2026-11-30: a completed background research response, polled with `include[]=web_search_call.action.sources`. A poll without `include` returns no sources, so research citations depend on it. Trimmed as stated in `_capture`. |
| `anthropic-stream-research-search-with-schema.json` | Anthropic Messages API, streamed, 2026-11-30: the research stage with `web_search_20250305`, automatic tool choice and the Anthropic-compatible research schema → `server_tool_use`, `web_search_tool_result` with URLs, schema-valid text, `end_turn`. |
| `anthropic-stream-detection.json` | Anthropic Messages API, streamed, 2026-11-30: the detection stage with the Anthropic-compatible detection schema → `no_supported_detection`, `end_turn`. |
| `anthropic-stream-briefing.json` | Anthropic Messages API, streamed, 2026-11-30: a briefing with the briefing schema → four fields, `end_turn`. |
| `anthropic-stream-group-naming.json` | Anthropic Messages API, streamed, 2026-11-30: group naming with the naming schema → one label for group `topic:fixture`, `end_turn`. |
| `anthropic-stream-screenshot-extraction.json` | Anthropic Messages API, streamed, 2026-11-30: screenshot extraction of `docs/images/briefings.png` with the Anthropic-compatible extraction schema → transcript and metadata, `end_turn`. The image data is omitted from the stored request. |
