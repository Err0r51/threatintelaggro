# Setup and configuration

## Docker Compose

Copy `.env.example` to `.env`, set `OPENAI_API_KEY`, and start the app from the repository root.

```sh
cp .env.example .env
docker compose up -d
```

Open [localhost:5088](http://localhost:5088), then select a model in **Settings → AI model and reasoning**. The app starts with the Unit 42 feed and collects available entries from the last 14 days.

Compose pulls `ghcr.io/f-bader/threatintelaggro` and stores the database, keys, and backups in the `aggro-data` volume at `/data`. The published port binds to host loopback. To update the image, run `docker compose pull` followed by `docker compose up -d`.

| Setting | Purpose |
| --- | --- |
| `OPENAI_API_KEY` | OpenAI credential |
| `AGGRO_IMAGE_TAG` | Container version, default `latest` |
| `AGGRO_TRUSTED_PROXY_IPS` | Comma-separated proxy IPs trusted for forwarded client IP and scheme, empty by default |
| `AGGRO_DATA_DIR` | Local storage directory, set to `/data` by Compose |

Compose reads the first three settings from `.env`. For a different data location, edit the service's volume mapping and `AGGRO_DATA_DIR` together.

The app trusts one forwarded-header hop from the listed proxy IPs. Use the proxy address as seen by the container. Restart the app after changing the list. API and RSS limits are 120 and 30 requests per minute per client IP respectively, with HTTP 429 and `Retry-After` when exceeded. Requests through a proxy share its budget unless trusted forwarding provides the client IP.

The [README authentication warning](../README.md#authentication-warning) applies to every deployment.

## Run from source

Install the .NET SDK version in `global.json`. From the repository root, run the following commands and set `OPENAI_API_KEY` in your environment.

```sh
DOTNET_CLI_HOME="$PWD/.dotnet-cli" dotnet restore src/ThreatIntelAggro/ThreatIntelAggro.csproj
AGGRO_DATA_DIR="$PWD/.local-data" DOTNET_CLI_HOME="$PWD/.dotnet-cli" dotnet run --project src/ThreatIntelAggro
```

To build the container from the checkout, use the development overlay.

```sh
docker compose -f compose.yaml -f compose.dev.yaml up --build
```

![Settings for diagnostics visibility, inbox defaults, and feed routing](images/settings.png)

## AI settings

Choose the default provider, model and reasoning effort in Settings. Per-stage overrides cover research, article analysis, detection generation, KQL repair and article group naming. Each override stores its provider and model as a pair. A blank override inherits the default pair, so changing the default provider never pairs one provider's model ID with another provider. Effort inherits separately. A model saved without a provider is stored with the default provider.

Each analysis keeps the providers, models and efforts it started with across retries. A reanalysis uses the current settings. When an analysis's saved provider is no longer configured, the article fails before any request, and the next retry uses the current settings.

Credentials and endpoints come from deployment configuration only. Settings shows whether each provider is configured, never the values, and lists what each provider retains. OpenAI requests send `store: false`; background analysis keeps a response on OpenAI briefly so it can be polled. Anthropic requests use only features eligible for Zero Data Retention, which is agreed per organization with Anthropic; some models require 30-day retention. The README's AI data processing section has the details. **Load model IDs** lists the selected provider's models and makes no generation request. Settings lists the providers this version supports: OpenAI and Anthropic.

| Setting | Purpose |
| --- | --- |
| `AI__Providers__OpenAI__ApiKey` | OpenAI credential. `OpenAI__ApiKey` and `OPENAI_API_KEY` are still read as fallbacks |
| `AI__Providers__OpenAI__MaxOutputTokens` | OpenAI output cap, 1,000–64,000 tokens. Falls back to `OpenAI__MaxOutputTokens`, then 32,000. Without a configured cap, a stage that hits the limit is retried once at 64,000 |
| `AI__Providers__Anthropic__ApiKey` | Anthropic credential. `ANTHROPIC_API_KEY` is read as a fallback |
| `AI__Providers__Anthropic__MaxOutputTokens` | Anthropic output cap, 1,000–128,000 tokens, default 32,000. Without a configured cap, a stage that hits the limit is retried once at 64,000 |
| `KqlValidator__Enabled` | `false` stops sending generated KQL to the validator; detections then show validation as unavailable. Default `true` |
| `KqlValidator__Endpoint` | Validator endpoint, default `https://mcp.xdrinternals.com/mcp` |

OpenAI requests use the Responses API with `store: false`. Analysis stages run in background mode, which keeps a response on OpenAI briefly so it can be polled; an analysis resumes polling the same response after a restart. KQL assistance and validation use the validator endpoint unless it is switched off. Provider errors and validation results appear in the application; they name the provider, not its endpoint.

Anthropic requests use the Messages API and run synchronously, streamed, for up to 30 minutes per stage; a stage that is running when the app restarts is submitted again. Anthropic does not allow web search to be forced, so a stage that requires search states the requirement and is retried once if the reply contains no web-search result. Anthropic cannot compile the article-analysis schema, so on Anthropic that stage and its repair receive the schema in their instructions and are checked by the app's own validation instead. Effort uses the same level names; `none` maps to `low`, because Claude 5 models always think. The app sends no `thinking` field and relies on the model default, so use a Claude 5 model: Opus 4.8 and 4.7 run without thinking when the field is omitted, and Sonnet 4.5 and Haiku 4.5 reject effort. A long web-search turn that Anthropic pauses (stop reason `pause_turn`) is not continued; the stage fails and can be retried.

For Compose, add these settings explicitly to the service environment.

## Optional Tailscale feed routing

Prepare an approved Tailscale exit node and make `/dev/net/tun` available on the Docker host. Add `AGGRO_TAILSCALE_EXIT_NODE` with the node's Tailscale IP and `AGGRO_TAILSCALE_AUTHKEY` with an enrollment key to `.env`.

```sh
docker compose -f compose.yaml -f compose.tailscale.yaml up -d
```

For a source build, insert `-f compose.dev.yaml` before the Tailscale overlay and add `--build`.

Select **Tailscale Exit Node** while adding a source or under **Sources → Edit**, or set the default in **Settings → Feed routing**. New sources use the selected route, while OPML imports inherit the default. The route covers feed and GitHub advisory collection. Article retrieval and AI requests use their own clients. An unavailable Tailscale Exit Node reports a failure without retrying directly.

The sidecar identity persists in `tailscale-feed-state`. The proxy has no published port and accepts CONNECT requests from the app bridge to vetted public destinations. If `172.30.181.0/24` conflicts with your network, change it in both `compose.tailscale.yaml` and `deploy/feed-proxy.conf`. Switch feeds using Tailscale Exit Node back to Direct before removing the overlay.

## Volume permission errors

The container runs as UID 1654. For an older named volume that fails with access denied on `/data/keys`, repair ownership once.

```sh
docker compose run --rm --user 0:0 --entrypoint sh threat-intel-aggro -c 'chown -R "$APP_UID:$APP_UID" /data'
docker compose up -d
```

For bind mounts, make the host directory writable by UID 1654. See [backups and restore](BACKUPS.md) before moving stored data.
