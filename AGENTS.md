# OAuch Agent Notes

## Workspace entrypoint
- Solution: `src/OAuch/OAuch.sln`
- This root `AGENTS.md` is the repo-level guide for future agents working anywhere in the workspace. `CLAUDE.md` just imports it.

## Solution structure
- `src/OAuch/OAuch` is the ASP.NET Core web app.
- `src/OAuch/OAuch.Database` contains the EF Core `DbContext` and entities.
- `src/OAuch/OAuch.Protocols` contains OAuth/OIDC/JWT/TLS protocol logic.
- `src/OAuch/OAuch.Shared` contains shared enums, settings, logging types, and interfaces.
- `src/OAuch/OAuch.OAuthThreatModel` contains the threat-model library.
- `src/OAuch/OAuch.Compliance` is a library of compliance/test definitions (tests, threats, documents, results) consumed by the app and related projects.

## Runtime and app behavior
- All projects in the solution target `net11.0`.
- `Nullable` is enabled across the projects, and several projects also set `LangVersion` to `latest`.
- The web app still uses the classic `Program` + `Startup` pattern.
- The app uses MVC with Razor views and maps a SignalR hub at `/testrunhub`.
- Local storage defaults to SQLite with `Data Source=oauch.db;` from `src/OAuch/OAuch/appsettings.json`.
- Docker switches the database path to `/db/oauch.db` via `src/OAuch/OAuch/appsettings.Docker.json` (selected by `DOTNET_ENVIRONMENT=Docker` in the Dockerfile).
- Startup calls `db.Database.EnsureCreated()`; this repo currently relies on automatic database creation, not EF migrations.

## OAuch test cases

When writing or reviewing compliance tests, follow the [OAuch test-case skill](.agents/skills/oauch-test-case/SKILL.md#compare-with-a-working-flow). Reuse a working flow, change one thing and attribute the difference in behavior to that change. Trust an access token returned by `GetToken()` without an extra API call. Keep unrelated settings such as DPoP enabled if configured. Require a particular OAuth error or HTTP status only when the test checks that specific detail.

Reserve `TestOutcomes.Failed` for test defects and internal OAuch misconfiguration. A server response or stalled callback must never produce it. A changed request that stops working can answer the test even if the server gives no explanation. Use `Skipped` when a prerequisite is missing or the test cannot make the required observation.

## Database backward compatibility

**Every change must preserve existing production data.** Existing databases must open in place. Keep sites editable, historical results and logs readable, and pending runs resumable with their original settings. Preserve saved IDs and their meaning on read and on subsequent saves. Never require a reset, reimport or bulk ID rewrite. `EnsureCreated()` does not upgrade existing tables. Any necessary schema evolution needs a tested, non-destructive upgrade path for populated databases.

### What is stored

Paths in this section are relative to `src/OAuch/`. Check `OAuch.Database/OAuchDbContext.cs` and `OAuch.Database/Entities/` for the EF model. Keep table and column mappings, keys, nullability and cross-record references compatible.

| SQLite table | Data to preserve |
| --- | --- |
| `Sites` | `SiteId` (key), `OwnerId`, `Name`, nullable `LatestResultId` pointing to a run's `TestResultId`, and `CurrentConfigurationJson` containing the editable `SiteSettings`. |
| `SerializedTestRuns` | `TestResultId` (run GUID, distinct from a case's string `TestId`), `SiteId`, `StartedAt` and the four JSON columns below. The entity is `SerializedTestRun` in `Entities/TestResult.cs`. |
| `Certificates` | `SavedCertificateId` (key), `OwnerId`, `Name`, nullable `Password` and binary `Blob` (uploaded PKCS#12). Settings reference these rows by GUID. Preserve the certificate resolver and import format. |
| `UserSessions` | Composite key (`Scheme`, `LoginId`), `InternalId`, nullable `RemoteIp` and `LoggedInAt`. Still mapped even though the single-user app uses `Guid.Empty` as owner and has no current session writer. |

| Run column | JSON contract |
| --- | --- |
| `ConfigurationJson` | Snapshot of `OAuch.Shared/Settings/SiteSettings.cs` for this run. Both settings columns include nested `ClientSettings`, per-flow `GrantOverride` values, endpoints, credentials, signing settings, flow exclusions, `SelectedStandards`, `CertificateId` and `ApiCertificateId`. Runtime certificate collections and `IsConfidentialClient` are ignored. |
| `SelectedDocumentIdsJson` | Array of `OAuthDocument.Id` strings. Preserve internal IDs such as `SecBCP` even if the displayed `FriendlyId` is `RFC9700`. Unknown IDs are filtered out during lookup. |
| `TestResultsJson` | Array read as `List<TestResult>`. Each concrete result stores `TestId`, `StartedAt`, nullable `Outcome`, `TestLog` and any case-specific data, including `TestResult<T>.ExtraInfo`. The nested `LoggedTest` repeats the ID and outcome and contains timestamps, `HasThrown` and polymorphic `Children` from `OAuch.Shared/Logging/`. |
| `StateCollectionJson` | `OAuch.Shared/StateCollection.cs` persists the private `_bag` via `[JsonProperty]`. Its dictionary keys are **names** from `StateKeys`. Its values carry concrete type information, including generic arguments. |

Preserve the following state key names and value types. `Find<T>` returns null for the wrong type and `Get<T>` can then replace saved data with an empty value.

| Key | Value |
| --- | --- |
| `ModernConnectionResults` | `Dictionary<string, IEnumerable<SslProtocols>>` |
| `SecurityReports` | `Dictionary<string, SecurityReport>`, including nested `CertificateReport` |
| `UrlMappings` | `Dictionary<string, string>` |
| `TokenCache` | `Dictionary<string, List<ValidToken>>`, including flow type, issue time, PAR URI and response items |
| `FeatureCache` | `Dictionary<string, bool>` |
| `WorkingPkceTypes` | `List<PKCESupportTypes>` |
| `JsonWebKeySet` | `OAuch.Protocols.JWK.JwkSet` with `JsonWebKey` members and custom JSON names and converters. `TokenKey` is ignored. |

### Changes that can break old runs

- **Keep the existing class-based test IDs.** `OAuch.Compliance/Tests/Test.cs` derives `TestId` from `GetType().FullName`. Preserve the exact namespace, class name and casing of every existing concrete test. Do not replace these strings with new IDs or reuse an ID for a different check. Change display text or refactor implementation internals while keeping the public test and result types. Catalog lookups, threat mappings, logs, report links and retries depend on these strings.
- **Preserve JSON type and member names independently of test IDs.** `OAuch/Helpers/OAuchJsonConvert.cs` uses Newtonsoft.Json `TypeNameHandling.Auto`. Polymorphic results, log items and state can contain `$type` with CLR namespace, type and assembly names, and collections can have `$values`. Keep old types resolvable. The forgiving binder only substitutes `DummyTestResult` for certain missing result types. This loses typed data and cannot run the original implementation. Missing log or state types can still throw.
- **Keep field meanings, constructors and defaults compatible.** Public getters can be serialized even without `[JsonProperty]`. Preserve JSON attributes, converters, collection shapes, flow strings and nested payloads such as `TokenProviderInfo.Settings`, `WorkingProviders`, timeouts and `ResumeWhen`. Prefer optional additions with defaults suitable for old records. Unknown properties can disappear when resaved, even if loading succeeds. Historical entropy results, for example, can contain `ExtraInfo.StdDev` which today's `EntropyInfo` omits.
- **Preserve enum values.** `TestOutcomes` stores full = 0, partial = 1, not implemented = 2, skipped = 3, failed = 4. Null means pending. Never renumber or repurpose existing values. Check settings enums, log categories, flags and case-specific enums too. Preserve names wherever a dictionary key or converter writes strings.
- **Preserve flow identifiers.** The exact `OAuthHelper` flow strings occur in `ExcludedFlows`, `GrantOverride.FlowType`, provider settings and token cache keys. Keep the existing spelling, spacing and order, including multi-part response types such as `code id_token token`. Provider factories are rebuilt from saved settings.
- **Check both identity and result type when changing wiring.** `OAuch/TestRuns/TestRunManager.cs` merges saved and newly scheduled cases by exact result type. `ComplianceResult` indexes by `TestId`. Historical `Tokens.ShortTokenTimeoutTest` rows can have `TokenTimeoutTestResult`. A new result type alone can duplicate the same ID on resume. Preserve this legacy pairing when loading old runs and verify both timeout cases together. Test implementations, document definitions and computed ratings are reconstructed from code, so changing them can also alter historical reports.

### Verification for persistence-sensitive work

1. Trace writes in `OAuch/Controllers/DashboardController.cs` (site settings, certificates, import/export) and `OAuch/TestRuns/TestRunManager.cs` (new runs and in-place updates). Also check `ReportController`, dashboard history and log readers. Site exports reuse the same nested objects in `SiteData[]` JSON or zipped JSON. Import creates new row IDs and remaps the current client certificate. Check API and historical certificate references separately because they are not automatically remapped.
2. Use synthetic or sanitized historical fixtures and disposable databases. Never edit production rows to test compatibility. Keep actual credentials, certificate blobs, tokens, private keys and raw logs out of console output and commits.
3. Check old data through load, display, save and reload. Include a completed run, a pending run, a retry, an older settings object with missing fields and a backup round trip. Verify IDs, types, outcomes, logs, state and certificate references. Resume uses the run snapshot and can append new cases. Retry clears the selected outcome and log children but retains `ExtraInfo` and shared state. Check for duplicate IDs, lost fields, dummy substitutions and unintended reruns. A successful build alone cannot verify these behaviors.

## HTTPS certificates
- By default Kestrel listens on `https://*:443` (HTTP/1.1 and HTTP/2), configured in `appsettings.json`.
- `OAUCH_HTTP_ONLY=true` replaces the configured Kestrel endpoints with HTTP/1.1 on port 8080 and skips certificate handling and HTTPS redirects. Use only locally or behind a TLS-terminating reverse proxy.
- In `DEBUG` builds, `Program.cs` first tries to load a certificate from the Windows certificate store (CurrentUser, then LocalMachine) with subject `oauch.io`, then falls back to `localhost`.
- Outside the Development environment, if no certificate is configured through the standard Kestrel settings (`Kestrel__Certificates__Default__*` or `Kestrel:Endpoints:Https:Certificate`), `Helpers/SelfSignedCertificateProvider.cs` generates a self-signed certificate (5-year validity, renewed 30 days before expiry) and persists it at the path in `SelfSignedCertificatePath` (`/db/selfsigned-certificate.pfx` in `appsettings.Docker.json`), so it survives container restarts.
- A user-supplied certificate (PFX, or PEM with `KeyPath`) always takes precedence over the generated one.
- Do not bake `dotnet dev-certs` certificates into images (they expire after a year and are not available in containers).

## Local development
- README points developers to Visual Studio first; `dotnet build`/`msbuild` and VS Code also work.
- A .NET 11-capable SDK is required (there is no `global.json`, so the machine-default SDK is used; `dotnet --version` reported `11.0.101` here).
- The launch profile runs with `ASPNETCORE_ENVIRONMENT=Development` and `applicationUrl` set to `https://oauch.io:443`.
- README expects a local hosts-file override of `127.0.0.1 oauch.io`; without that override, local browsing must be switched to `https://localhost/`.
- HSTS is intentionally disabled so non-`oauch.io` redirects keep working.
- Razor runtime compilation is only enabled in `DEBUG`.
- Response compression is only enabled outside `DEBUG`, because the code comments note interference with Visual Studio's injected debug script.

## Build and tooling notes
- Build entrypoint: `dotnet build src/OAuch/OAuch.sln`. This works out of the box in this environment (about 12 seconds incremental, 0 errors, ~19 existing warnings such as `SYSLIB0057`, `ASPDEPR003` and `CS8604`).
- If a sandboxed environment blocks restore (e.g. it denies access to `%AppData%\NuGet\NuGet.Config`), use a workspace-local `DOTNET_CLI_HOME` and a readable local NuGet config.
- Do not add or update NuGet packages without the user's explicit permission.
- `.github/workflows` exists but is empty, so there is no repo-local CI definition to use as the source of truth.
- `msbuild.log` in the repo root is gitignored build output; ignore it.

## Docker
- `src/OAuch/Dockerfile` is the single Dockerfile (local and multi-platform `buildx` builds). It uses the `dotnet/sdk:11.0` and `dotnet/aspnet:11.0` images; keep these in step with the solution's target framework.
- Build from `src/OAuch`: `docker build -t oauch .`; run with `docker run --name oauch -p 8443:443 -v ./db:/db oauch:latest`.
- `src/OAuch/docker.txt` holds additional build/run notes (including the multi-platform `buildx` command). The README's Docker section documents the custom-certificate options.

## Repo conventions and gotchas
- Use English for all code comments, function names, and other code identifiers that are being introduced or renamed.
- `src/OAuch/.editorconfig` silences these diagnostics: `SYSLIB0039`, `CS0618`, `IDE0290`, `IDE0056`, `IDE0230`, `IDE0079`, `IDE1006`.
- `src/OAuch/OAuch/OAuch.csproj` has a `Date` target that writes a generated `gen.cs` file into `obj`; do not hand-edit generated intermediates.
- `docs/` contains OAuth/OpenID reference documents (RFC 6749, 6750, 6819, 7009, 7523, 7636, 8628, the Security BCP, OIDC Core, FAPI 1.0, and an ASVS mapping) that explain many threat and test names used in the codebase.
- There are no automated test cases to run yet as part of normal validation, so for generated code the default verification step is to build the solution and confirm the build result.

## Git workflow
- Never commit directly to `main` or `master` (unless explicitly asked).
- Create a new branch for each task.
- Prefer branch names like `ai/<task-slug>`.
- Make local changes first; do not push automatically unless the user explicitly asks.
- Before committing, run relevant tests, lint, and type checks.
- Keep commits small and reviewable.
- Do not force-push unless explicitly requested.
- Do not open a PR until checks pass or failures are clearly explained.
