# Offline article grouping diagnostics

Run diagnostics against a SQLite database export to explain grouping without starting the web app, feed workers, analysis providers, or group naming. No AI or network calls are made. The command opens the input read-only, creates a consistent SQLite snapshot in a temporary directory, validates it, and deletes that temporary copy on exit. It does not initialize or migrate the input database. Use an export with the current grouping schema; incompatible or corrupt snapshots produce an error.

Build the application first:

```sh
dotnet build src/ThreatIntelAggro/ThreatIntelAggro.csproj --configuration Release
```

Compare the stored cache with groups calculated by the current algorithm:

```sh
dotnet src/ThreatIntelAggro/bin/Release/net11.0/ThreatIntelAggro.dll \
  --grouping-diagnostics compare --database /path/to/aggro-debug.db \
  > grouping-comparison.json
```

Explain one article or a pair:

```sh
dotnet src/ThreatIntelAggro/bin/Release/net11.0/ThreatIntelAggro.dll \
  --grouping-diagnostics explain article 13778 --database /path/to/aggro-debug.db

dotnet src/ThreatIntelAggro/bin/Release/net11.0/ThreatIntelAggro.dll \
  --grouping-diagnostics explain pair 13696 13778 --database /path/to/aggro-debug.db
```

In a container, invoke `dotnet ThreatIntelAggro.dll` with the same arguments and a mounted export path. Run this as a separate process rather than restarting the application. Redirect output to a different file from the input database. Reports contain article titles, source URLs, extracted evidence, and analyst group names; keep them with your other collected data.

## Reading the results

- `algorithmVersion` is the proposed algorithm version. Version 2 fixes identifiers appearing only in visible summary text. Version 3 adds conservative evidence-anchored topics. Optional `--algorithm 3` asserts the version being evaluated; other versions are rejected. This is a comparison with the saved cache, not an implementation of arbitrary historical algorithms.
- `state` contains the saved revision and algorithm version. A version mismatch or unfinished revision can explain a stale cache.
- `changes` lists added and removed groups and changed memberships, including article IDs. Stored and proposed groups both apply analyst exclusions and include ignored groups. Labels and review state appear alongside membership reports; the change list compares membership, not label edits.
- Evidence signals retain their origin (`title`, `summary`, `url`, or an analysis field), source IDs, basis, confidence, and reference titles, types, inspection status, and original-source support when available. `usedByCurrentRules` says whether the current matcher accepts that signal; it is not an assertion that the article concerns the same incident.
- `analysisCondition` explains whether analysis is eligible, missing, invalid, unverified, or not analyzed. Original title/summary/URL identifiers remain available independently of analysis eligibility.
- Pair reports show normalized input, exact shared identifiers and campaigns, direct references, shared references, summary similarity, date distance, and the duplicate thresholds. A passing pair score alone does not guarantee membership in a larger duplicate cluster.
- `candidates` precede exclusions and the minimum-two-members check. `proposedGroups` follow those checks. `review` exposes the saved exclusions and ignored/manual-name state so missing membership can be explained.

## Evidence-anchored topics (version 3)

Exact CVE/GHSA identifiers in original titles, visible summaries, and article URLs create vulnerability anchors. Identifiers extracted from verified analysis additionally require evidence from the original article. Exact campaign anchors require original-source support, `source_reported` basis, medium/high confidence, and a non-placeholder name. Their persisted keys retain the historical normalization and hashing.

A fetched reference to a collected article can add coverage to an existing campaign anchor when the target has exactly one original anchor, the referring article has no conflicting original anchors, and an original-supported campaign claim explicitly cites that report. Alternatively, a contextual exact campaign name can be corroborated by the same originally affected product in both articles and a fetched citation to the original campaign report. A product match alone or a bare citation does not establish incident membership. This runs once against original membership: a roundup cannot propagate its inherited memberships into other groups. Multiple topics may share an article without being merged.

An external report can anchor an incident only when each participating article ties a campaign claim to both original-article evidence and that exact fetched related report. At least one claim must explicitly name the campaign; competing explicit names prevent automatic consolidation. Inferred descriptive claims may corroborate this relationship but do not create exact campaign identities themselves. Shared citations, tools, actors, vendors, or title similarity alone are insufficient. Category/index pages and broadly titled overviews, trackers, and roundups are rejected as report anchors. These guards are conservative heuristics; ambiguous relationships remain separate for future optional AI review.

Group identity comes from the exact identifier, campaign key, or canonical report URL, not a member ID or connected component. Diagnostics expose `reviewMigration` decisions. Existing reviewed identities and decisions are preserved rather than guessing how to merge conflicting labels or ignored/excluded relationships. Overlapping replacement anchors are blocked where they could bypass those decisions. Original overrides and identity records are retained. An explicit review marker distinguishes analyst actions, including restoring an ignored group, from generated names. Review changes invalidate the grouping revision; generated-name writes do not.

Reconciliation replaces the cache and version in a single transaction. When the algorithm version changes, `article_group_cache_history` retains the preceding cache and its algorithm version; repeated reconciliations do not overwrite that snapshot. To roll back matching behavior, redeploy the previous application version: its worker detects the version mismatch and rebuilds using its own rules. The original review records remain available. No diagnostics command changes the cache or deploys anything.

Optional AI membership review and inbox presentation improvements are later phases.

Diagnostics describe logical membership. They do not apply inbox search/read/mapping filters, the 100-card limit, or the inbox's overlapping-member claiming behavior. A matching logical group therefore does not guarantee a particular card placement.

## Identifier extraction and cache refresh

Version 2 extracts CVE and GHSA identifiers before punctuation normalization, decodes HTML entities in summary text, and excludes HTML tags/attributes and script/style contents. Duplicate-title and summary similarity rules and campaign keys retain their previous normalization and identities. On deployment, the grouping worker detects the version change and reconciles the cache. Existing naming-provider behavior still applies to newly created or changed groups; the offline diagnostics never invoke it.

Exit codes are `0` for success, `2` for invalid command arguments or missing article IDs, and `1` for database or other execution errors. Standard output contains JSON on success; errors go to standard error.

## Verification

Run the regression suite:

```sh
dotnet test tests/ThreatIntelAggro.Tests/ThreatIntelAggro.Tests.csproj --configuration Release
```

Use production exports outside the repository. Add minimized synthetic fixtures for regressions rather than committing a full export. Before and after a comparison, a file hash can confirm that the input database is unchanged. For a live WAL database, a file hash is not a transaction-level integrity check; prefer a consistent exported backup.

The test suite embeds a minimized sample of public-report grouping metadata from the supplied export in `Fixtures/GroupingExportSample.json`. It retains identifiers, source relationships, relevant campaign/product provenance, and dates for cross-topic regression checks. Full article bodies, evidence excerpts, IOCs, credentials, review settings, and the database itself are excluded. The full 947-article snapshot is used separately for offline comparison and migration checks.
