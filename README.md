# Threat Intel Aggro

A self-hosted threat intelligence reader and detection workbench. Collect public reports, research their context, review indicators, and turn supported findings into detection drafts.

Built with ASP.NET Core Razor Pages and SQLite. Runs in a Docker container with persistent local storage.

![Threat Intel Aggro tour showing the inbox, briefings, insights, graph, detection drafts, sources, indicators, and settings](docs/images/overview.gif)

## Features

- RSS/Atom feeds, GitHub security advisories, OPML import, and scheduled collection with default Traffic Light Protocol (TLP) tagging.
- One-off article URLs and screenshot analysis with per-submission and per-article TLP controls.
- AI research and enrichment with source excerpts and evidence links.
- Inbox search, article grouping, and filters for followed vendors, industries, and products.
- IOC review, classification, approval, exclusions, expiry, CSV export, and a bearer-key API.
- Defender XDR and Sentinel detection drafts with KQL validation and JSON, KQL, and XDRConverter YAML downloads.
- Daily briefings with Markdown and PDF downloads, plus a private RSS feed.
- Outbound notifications for `Time-Critical Threat` articles, followed entity matches, and daily briefings via generic webhooks, Microsoft Teams, Slack, Discord, and SMTP email.
- Graph and insights views, automatic backups, and optional feed fetching through a Tailscale exit node.

## Authentication warning

> [!WARNING]
> **Threat Intel Aggro has no built-in user authentication.** Anyone who can reach the application can access its web UI and administrative actions. You are responsible for controlling access to your deployment. The IOC API key and secret RSS URL protect only their respective endpoints.

## AI data processing and TLP guardrails

All data submitted for analysis is processed by AI and sent to the provider chosen for each stage in Settings; this version supports OpenAI, Anthropic and a local/self-hosted OpenAI-compatible endpoint (`AI__Providers__Local__Endpoint`). This includes feed and article content, URLs, uploaded screenshots, extracted text, and briefing inputs.

Built-in Traffic Light Protocol (TLP) guardrails enforce sharing boundaries (`TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`) before any outbound AI, web search, KQL validator, RSS, API, or notification request is constructed:

- By default, items marked `TLP:AMBER+STRICT` or `TLP:RED` (configurable threshold in **Settings → TLP data-handling guardrails**) are blocked from external cloud AI providers, hosted web search, and the external KQL validator (`mcp.xdrinternals.com`).
- When a local/self-hosted OpenAI-compatible model is configured, restricted items can route exclusively to that local model with hosted web search disabled; otherwise they are held for manual review (`HELD · TLP REVIEW`).
- Private Briefing RSS feeds, `/api/iocs`, and outbound notifications exclude restricted items and their IOCs according to the configured TLP policy.

Always verify that your deployment configuration and TLP assignments match applicable privacy law and your organization's rules. Review AI-generated findings and detection drafts before using them.

What each provider retains:

- **OpenAI.** Every request sends `store: false`. Analysis stages use background mode, which keeps a response on OpenAI for a short time so the app can poll it; see OpenAI's background-mode documentation for the current retention period.
- **Anthropic.** The app uses only features eligible for Zero Data Retention: the Messages API, structured output and basic web search (`web_search_20250305`, without dynamic filtering). It does not use the Batch API, the Files API or code execution. Zero Data Retention is agreed per organization with Anthropic, not per request, and some models ("Covered Models") require 30-day retention. Structured output caches the JSON schema, not the content, for up to 24 hours.

Generated KQL is sent to the KQL validator (`mcp.xdrinternals.com` by default) unless `KqlValidator__Enabled` is `false` or blocked by TLP policy.

## Documentation

- [Contributing](docs/CONTRIBUTING.md)
- [Setup and configuration](docs/SETUP.md)
- [Using the application and IOC API](docs/USAGE.md)
- [Backups and restore](docs/BACKUPS.md)
- [Offline grouping diagnostics](docs/GROUPING_DIAGNOSTICS.md)
- [Data contracts](docs/DATA_CONTRACTS.md)
- [Releasing](docs/RELEASING.md)

Licensed under the [MIT License](LICENSE).
