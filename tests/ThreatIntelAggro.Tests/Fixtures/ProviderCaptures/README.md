# Provider captures

Real provider responses that the tests replay through a fake HTTP handler, for behaviour that
hand-written bodies could get wrong. Each file records its source in `_capture`, plus the request
that produced it, the HTTP status, the provider request ID, and the response body. No request
headers or keys are stored.

| File | What it shows |
|---|---|
| `openai-background-get-completed-with-sources.json` | OpenAI Responses API, 2026-11-30: a completed background research response, polled with `include[]=web_search_call.action.sources`. A poll without `include` returns no sources, so research citations depend on it. Trimmed as stated in `_capture`. |
