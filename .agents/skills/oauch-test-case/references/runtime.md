# Providers, pipelines and state

Paths here are relative to `src/OAuch`. The available helpers live in `OAuch.Compliance/Tests` and `OAuch.Protocols/OAuth2`. Check the concrete provider's `CreateTokenPipeline()` and the relevant `BuildingBlocks/` before relying on any stage.

## Pick a source of evidence

- **Feature results.** `Features/FlowsSupportedHelpers.cs` records `TokenProviderInfo` for working grants. `HasSupportedFlowsTestImplementation` aggregates them into `ExtraInfo.WorkingProviders`. Its result exposes `HasFlow`, capability flags and provider factories. If adding a grant, follow the concrete grant through this aggregator and `TokenProviderFactory.CreateProvider` in `TokenProvider.cs`.
- **Previously issued tokens.** `TokenHelper.GetAllTokenResults(Context)` enumerates cached `ValidToken` samples by flow. Select a relevant sample and check the needed fields. The cache merges authorization and token response items, with later keys winning. Inspect the specific response instead when origin matters. For the common ID token case, override `ProcessToken(string flowType, ValidToken fullTokenResult, JsonWebToken idToken)` on `IdTokenInspectionTestImplementationBase`. It gates on `OpenIdSupportedTestResult` and parses the first stored identity token. Resolve client settings with `Context.SiteSettings.GetClient(flowType)`.
- **HTTP evidence.** `Http` is a context-bound `HttpHelper`. `await Http.GetSecurityReport(url)` reuses a report keyed by scheme, server and path, falling back to a GET. Use a specific exchange's response when method, query, body or response provenance matters. Check that the selected setting matches the endpoint, especially when reusing a base.
- **Per-run state.** `Context.State.Find<T>(StateKeys.Key)` reads an optional value. `Get<T>` creates and stores a missing value. `Add` replaces it. Use the existing keys and types, e.g. `List<PKCESupportTypes>` under `WorkingPkceTypes`. Declare a dependency on the producer when its observation must precede yours. An empty newly created collection does not establish that the producer ran.

## Request a fresh observation

This example requires an authorization response to reach a verdict. Forward `HasSupportedFlowsTestResult flows` to the base constructor and use the following inside `async Task Run()`. The namespaces for the stage and result are `OAuch.Protocols.OAuth2.BuildingBlocks` and `OAuch.Protocols.OAuth2`.

```csharp
var flows = GetDependency<HasSupportedFlowsTestResult>(true);
var provider = flows?.CreateProviderWithStage<GetAuthParameters, bool, Dictionary<string, string?>>(Context);
if (provider == null) {
    LogInfo("No working flow uses the authorization endpoint.");
    Result.Outcome = TestOutcomes.Skipped;
    return;
}

var token = await provider.GetToken();
var response = token.AuthorizationResponse;
if (response?.WasCallbackStalled == true) {
    LogInfo("The callback stalled before the authorization response could be inspected.");
    Result.Outcome = TestOutcomes.Skipped;
    return;
}
if (response == null) {
    LogInfo("Could not inspect an authorization response.");
    Result.Outcome = TestOutcomes.Skipped;
    return;
}
// Evaluate the response, including any OAuth error or malformed fields, against the requirement.
```

A [verdict of `Failed`](../SKILL.md#implement-and-explain-the-verdict) requires an internal test defect or misconfiguration. Never assign it for a stalled callback, an HTTP error or any other server response. `TokenResult.UnexpectedError` can reflect a callback or response parsing problem. Inspect the response relevant to the check before deciding whether you have enough evidence. For example, an HTTP 503 cannot establish whether the server rejected an invalid client ID. Log the status and skip that check.

Choose the provider according to the observation. The example uses the default access-token requirement.

| Need | Method on `HasSupportedFlowsTestResult` |
| --- | --- |
| Access token | `CreateAccessTokenProvider(Context)` |
| ID token, including ID-only grants | `CreateIdentityTokenProvider(Context)` |
| Specific capabilities | `CreateProvider(Context, mustHaveRefresh: true)` or named flags `mustHaveCodes`, `mustHaveJwtTokens`, `mustHaveIdTokens`, `mustHaveDPoPTokens` |
| Flow or effective client criteria | `CreateProvider(Context, (factory, provider) => ...)` |
| A specific pipeline step | `CreateProviderWithStage<TProcessor, TIn, TOut>(Context, extraValidator: ...)` |

The overloads order their booleans differently. Use named arguments. `mustHaveAccessTokens` defaults to true even with `mustHaveIdTokens: true`. Set it to false if access tokens are irrelevant. The stage overload accepts a validator for additional factory capabilities. A match indicates prior success. Still check the new result. A missing provider means skip for a dependent check.

For scoped settings, use nested record copies such as `Context with { SiteSettings = Context.SiteSettings with { ResponseMode = ResponseModes.FormPost } }` and pass the copy to the factory. Copy any nested client or collection you change. Flow overrides may replace default client values. Use the provider's effective settings. For follow-up operations, start from `provider.CreateRefreshProvider()` or the nullable `provider.CreateRevocationProvider()` and check prerequisites.

## Follow the exchange

- `GetToken()` executes the provider's pipeline and returns a `TokenResult`. Inspect `UnexpectedError`, the appropriate `AuthorizationResponse` or `TokenResponse`, its error/status and the exact field being tested. `IsValid` can be true with both responses absent. Combined token properties can fall back to the authorization response. An absent token alone cannot distinguish a protocol decision from a local failure.
- For observations within a flow, first check provider events such as `OnResponseReceived`. For a stage hook, `FindProcessor<T>()` returns the first matching processor or null. `AddBefore<T, TIn, TOut>` consumes and returns `TIn`, `AddAfter` consumes and returns `TOut`, and a replacement must match the original input and output types. Implement `Processor<TIn, TOut>.Process` and return the value the next step expects. `Succeeded = false` stops subsequent stages. A null result by itself does not. Hooks wrap the original processor in `MultiProcessor`, so a later lookup by the old type can miss it. Check that your observation actually ran.
- Prefer the established pipeline. A manually composed `ProviderPipeline.Start().Then(...)` can omit steps from the configured grant. When splitting phases, compare with the current provider and persist only the state needed to continue.
- For the configured protected resource, normally require `TestUriSupportedTestResult` and a fresh access token. Use `var request = new ApiRequest(Context)` then `var response = await request.Send(token)`. The helper applies configured method, body, headers, token placeholders, certificates, DPoP handling, nonce retry and the configured failure indicator. Read `ManualAccessTokenInUrl`, `ManualAccessTokenInBody` and `ManualAccessTokenInHeader` **after** request construction. Override `GetRequest` only when necessary and preserve unrelated settings.
- `response.StatusCode.IsOk()` is a useful success check. `ApiRequest.Send` also returns `HttpResponse.Invalid` (a synthetic 500) for missing configuration or exceptions. Establish a working baseline and distinguish a relevant negative response from transport or setup errors.

## Persist information and resume

Pair `TestResult<TInfo>` with `TestImplementation<TInfo>` for serializable measurements or later use. `TInfo` needs a public parameterless constructor for the generic implementation. Its `ExtraInfo` getter lazily creates the object, while another case reading the result's `ExtraInfo` can see null. Use simple properties, persist the evidence used by any score override, and keep providers and delegates out of the result.

For a wait across runs, see `TokenEndpoint/AuthorizationCodeTimeoutTest.cs` and `ParEndpoint/RequestUriTimeoutTest.cs` for the two phases. Implement `Shared.ITimeDelayedTest` on the info type. Save the observation and `DateTime? ResumeWhen`, explain when or how to resume, and leave the outcome null. Before the deadline preserve that state. Once due, validate it and finish with an explicit outcome. `Results/ComplianceResult.cs` derives a resume time from pending results. The manager serializes results and state, then recreates implementations on resume. An explicit retry clears outcome and log children but retains extra info and shared state. Guard against stale values, especially completed phases with no remaining deadline.
