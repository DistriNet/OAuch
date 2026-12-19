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

## HTTPS certificates
- Kestrel listens on `https://*:443` (HTTP/1.1 and HTTP/2), configured in `appsettings.json`.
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
