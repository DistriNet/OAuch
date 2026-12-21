---
name: oauch-test-case
description: Create, modify or review an OAuch test case (also called an OAuth test case) in OAuch.Compliance. Use for OAuth or OpenID Connect compliance checks, verdicts, related Test, TestResult and TestImplementation subclasses, shared test families and document wiring. Excludes .NET unit tests.
---

# Build an OAuch test case

Work from the repository root. Read `AGENTS.md` and use `src/OAuch/OAuch.Compliance/Tests` as the base for the case paths below. Keep the case in the existing endpoint or feature namespace. Check the project file for excluded folders.

## Choose the evidence first

Identify the requirement, the applicable flows and settings, what would establish each verdict, and which observation would be inconclusive. Look up the relevant document in `OAuch.Compliance/ComplianceDatabase.cs` and the matching text in `docs/` when available. Search by full namespace because several endpoints reuse class names.

Start with the least expensive observation that answers the question. Use an existing dependency, setting, cached token or report when appropriate. For a fresh exchange, **use the first working provider that meets the case's requirements**. Do not iterate over equivalent providers. Distinct inputs required by the question are separate from provider selection.

| Need | Read alongside the new case |
| --- | --- |
| Local setting or feature result | `AuthEndpoint/HasFragmentTest.cs`, `Features/HasJwtAccessTokensTest.cs` |
| Applicability of a standard | `DocumentSupport/OpenIdSupportedTest.cs` |
| ID token inspection | `IdTokens/HasCorrectAudienceTest.cs` and `Shared/IdTokenInspectionTestImplementationBase.cs` |
| Endpoint report or a threshold variant | `TokenEndpoint/HasPragmaHeaderTest.cs`, `Tokens/AccessTokenEntropySugReqTest.cs` and their bases in `Shared/` |
| Multiple related grants | `Features/FlowsSupportedHelpers.cs` and `Features/ImplicitFlowsSupportedTest.cs` |
| Fresh protocol interaction, API, shared state or delayed execution | [Provider, pipeline and state guide](references/runtime.md) |

Use a thin concrete subclass when an existing family already owns the workflow. For new siblings, keep the common sequence in an abstract base and vary the endpoint, selector, threshold or observation via a base argument or override. Keep each concrete case independently identifiable.

## Compare with a working flow

Use a successful prerequisite such as `HasSupportedFlowsTestResult` as the baseline for the same flow. Repeat the normal operation only if the test needs fresh output, such as the exact code to exchange again.

- Treat an `AccessToken` returned by `GetToken()` as working. Never add an `ApiRequest` just to validate it. Call the protected resource only when its behavior is part of the question.
- Change only the input or action under test. Keep unrelated settings intact. A configured `DPoPSigningKey` is no reason to skip a code reuse test or disable DPoP.
- If the normal operation succeeds and the changed operation fails, attribute the difference to the change. A server may return a generic error, a nonstandard status or no OAuth error at all. Require a specific error or status only when the test explicitly checks it.
- Log the action and what happened. For example, “The first exchange returned an access token. Reusing the same code returned no second token.” See the [code reuse examples](references/runtime.md#compare-code-exchanges) for how the verdict depends on the question.

## Wire the three types

Typically put all three public types in one `NameTest.cs`. Read `Test.cs`, `TestResult.cs` and `TestImplementation.cs` if changing the shape. Reflection enforces constraints that the compiler cannot check.

1. Derive `NameTest` from `OAuch.Compliance.Test`. It must be exported, concrete and constructible without arguments. Give it a user-facing `Title`, `Description`, `ResultFormatter` and `ResultType => typeof(NameTestResult)`. The full type name is the persisted `TestId`. Keep existing test and result names stable for saved runs.
2. Derive `NameTestResult` from `TestResult` or `TestResult<TInfo>`. Give it exactly one public constructor `NameTestResult(string testId) : base(testId) { }` and point `ImplementationType` to `typeof(NameTestImplementation)`. Check both type links even when inheriting. Each case needs its own concrete result because the runner deduplicates by result type.
3. Derive `NameTestImplementation` from `TestImplementation`, `TestImplementation<TInfo>` or a suitable family base. Give the concrete implementation exactly one public constructor taking `TestRunContext context`, its own exact result type and concrete prerequisite result types. Pass them to `base(context, result, flows, ...)` as appropriate. Supply constants and other options inside the base call. The runner resolves results by **exact type** and recursively schedules prerequisites first. Avoid cycles.

Constructor parameters determine scheduling. Only dependencies forwarded to the implementation base or added via `AddDependency(dep)` are visible to `GetDependency<T>`. See `IdTokens/IsSignedTest.cs` for adding a dependency through a specialized base. An undeclared lookup hits `Debugger.Break()`. `GetDependency<T>(true)` returns the first matching full or partial success, otherwise null. `HasSucceeded<T>()` and `HasFailed<T>()` test that same condition and its inverse. Use `GetDependency<T>(false)` and inspect `Outcome` and nullable `ExtraInfo` when the distinction between unsupported, skipped, pending and failed matters.

## Implement and explain the verdict

Override `Task Run()`. Await asynchronous work or return `Task.CompletedTask` for a synchronous check. Assign `Result.Outcome` on every terminal path, including early exits. Check that the intended observation actually occurred before drawing a conclusion.

| `TestOutcomes` value | Meaning |
| --- | --- |
| `SpecificationFullyImplemented` | The requirement holds, or a feature probe confirmed support. |
| `SpecificationNotImplemented` | Evidence contradicts the requirement, or the probed feature is absent. |
| `SpecificationPartiallyImplemented` | A defined intermediate result. Override the result's `ImplementationScore` for this outcome. The base only gives full and negative outcomes 1 and 0. |
| `Skipped` | The case is inapplicable, a prerequisite is missing, or the available evidence cannot answer the question. Log why. |
| `Failed` | Reserved for a defect in the test itself or an internal OAuch misconfiguration that prevents the test from running correctly. |
| `null` | Pending. Leave this only for intentional resume logic with saved state. |

**A stalled callback or anything the server returns must never produce `TestOutcomes.Failed`.** This includes HTTP 4xx and 5xx responses, OAuth errors, malformed payloads and missing response fields. Apply this rule even when an existing case does otherwise.

- A rejection after a single change can demonstrate correct enforcement. Use `Skipped` if the test could not attempt the change, such as when the first exchange yielded no code. Once the changed operation runs, an unexpected error format alone never justifies skipping it.
- Check the cause of `UnexpectedError` before assigning a verdict. A stalled callback sets both `WasCallbackStalled` and `UnexpectedError`. Neither flag proves an internal defect.
- `TestResult.Run` converts uncaught exceptions to `Failed`. Validate server-controlled input and handle expected parsing errors where they occur. Let genuine test bugs surface.

Check the title as a question. `TestResultFormatter.YesGoodNoBad` prints YES for full implementation. `YesBadNoGood` prints NO for full implementation, as in `HasFragmentTest`. A custom formatter can express a qualified verdict. Formatting only changes display. A deprecated-feature probe reports presence as full and `Results/SpecificationCompliance.cs` inverts compliance for that list.

Use `LogInfo(message)` for significant decisions, missing prerequisites, observations and resume instructions. Use `LogInfo(message, expected, received)` for safe comparisons. Prefer counts and field names over raw credentials, codes or tokens. `Log(value)` uses a registered `ILogConverter<T>` in `OAuch/Startup.cs`. The runner supplies a per-test log and copies the outcome into it. HTTP and token helpers already log exchanges. Use `Context.Browser` for necessary live feedback, keeping the reasoning in the persistent test log.

## Include and verify

- `ComplianceDatabase.AllTests` discovers exported tests automatically. `OAuch/TestRuns/TestRunManager.cs` schedules only the selected documents' `IsSupportedTest`, `Countermeasures`, `DeprecatedFeatures`, `AdditionalTests` and their transitive dependencies. A threat reference alone does not schedule a case.
- In `AllDocuments` use `Tests["OAuch.Compliance.Tests.Area.NameTest"]` in the applicable `TestRequirementLevel` with the supported `RequirementLevel` and `LocationInDocument`. Use `AdditionalTests` for standalone unscored checks, or rely on constructor dependencies for helpers. Use `IsSupportedTest` for document support. Check `Threats/` when the requirement affects an existing mitigation. Avoid guessing a standard, section or requirement level.
- For each exchange, check stalled callbacks, HTTP 4xx and 5xx responses and malformed or incomplete responses. Verify that none can reach `Failed` through an explicit assignment or an uncaught exception. For comparisons, check that a generic rejection and a correctly formatted rejection give the same verdict unless the format itself is under test.
- Build with `dotnet build src/OAuch/OAuch.sln`. Then check the new ID and intended document in a fresh PowerShell process. Adapt this example.

```powershell
pwsh -NoProfile -File .agents/skills/oauch-test-case/scripts/check-case.ps1 -TestId OAuch.Compliance.Tests.IdTokens.HasCorrectAudienceTest -DocumentId OIDC
```

The [offline checker](scripts/check-case.ps1) reads the Debug build using PowerShell on .NET 11. It checks reflection and reachability without executing a flow. Review the actual base call, evidence, log and displayed answer for positive, negative and unavailable inputs. Check interrupted and resumed runs for stateful cases. Report what was verified and any untested behavior.
