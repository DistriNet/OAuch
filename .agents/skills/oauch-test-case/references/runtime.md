# Providers, pipelines and state

Paths here are relative to `src/OAuch`. The available helpers live in `OAuch.Compliance/Tests` and `OAuch.Protocols/OAuth2`. Check the concrete provider's `CreateTokenPipeline()` and the relevant `BuildingBlocks/` before relying on any stage.

## Pick a source of evidence

- **Feature results.** `Features/FlowsSupportedHelpers.cs` records `TokenProviderInfo` for working grants. `HasSupportedFlowsTestImplementation` aggregates them into `ExtraInfo.WorkingProviders`. Its result exposes `HasFlow`, capability flags and provider factories. If adding a grant, follow the concrete grant through this aggregator and `TokenProviderFactory.CreateProvider` in `TokenProvider.cs`.
- **Previously issued tokens.** `TokenHelper.GetAllTokenResults(Context)` enumerates cached `ValidToken` samples by flow. Select a relevant sample and check the needed fields. The cache merges authorization and token response items, with later keys winning. Inspect the specific response instead when origin matters. For the common ID token case, override `ProcessToken(string flowType, ValidToken fullTokenResult, JsonWebToken idToken)` on `IdTokenInspectionTestImplementationBase`. It gates on `OpenIdSupportedTestResult` and parses the first stored identity token. Resolve client settings with `Context.SiteSettings.GetClient(flowType)`.
- **HTTP evidence.** `Http` is a context-bound `HttpHelper`. `await Http.GetSecurityReport(url)` reuses a report keyed by scheme, server and path, falling back to a GET. Use a specific exchange's response when method, query, body or response provenance matters. Check that the selected setting matches the endpoint, especially when reusing a base.
- **Per-run state.** `Context.State.Find<T>(StateKeys.Key)` reads an optional value. `Get<T>` creates and stores a missing value. `Add` replaces it. Use the existing keys and types, e.g. `List<PKCESupportTypes>` under `WorkingPkceTypes`. Declare a dependency on the producer when its observation must precede yours. An empty newly created collection does not establish that the producer ran.

## Request a fresh observation

Use the following guards only when the test needs to inspect the contents of an authorization response. For a test of whether a changed request succeeds, use the [comparison rules](../SKILL.md#compare-with-a-working-flow). Forward `HasSupportedFlowsTestResult flows` to the base constructor and use the following inside `async Task Run()`. The namespaces for the stage and result are `OAuch.Protocols.OAuth2.BuildingBlocks` and `OAuch.Protocols.OAuth2`.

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

A [verdict of `Failed`](../SKILL.md#implement-and-explain-the-verdict) requires an internal test defect or misconfiguration. Never assign it for a stalled callback, an HTTP error or any other server response. `TokenResult.UnexpectedError` can reflect a callback or response parsing problem. It does not by itself determine the verdict.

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

## Compare code exchanges

Start with a successful exchange that supplies the authorization code and access token. Keep the provider's DPoP configuration. Reuse the same code and inspect the second exchange's own response so the original token cannot be mistaken for a newly issued one.

| Question | How to decide |
| --- | --- |
| Can the same code be exchanged twice? (`TokenEndpoint/MultipleCodeExchangesTest.cs`) | A second access token means `SpecificationNotImplemented`. No second token after the retry means `SpecificationFullyImplemented`, even without `invalid_grant`. No API call is needed. |
| Does the original access token stop working after the rejected retry? (`TokenEndpoint/TokenValidAfterMultiExchangeTest.cs`) | Use the working API prerequisite. After the rejection, call the API with the original token. Success means `SpecificationNotImplemented`. Failure means `SpecificationFullyImplemented` even if the status is neither 401 nor 403. Omit the preliminary API call. |

If the first exchange did not supply the code and token needed for the comparison, log what was missing and skip. If the second exchange issued a token, the first question has an answer but the second question's prerequisite (a rejected retry) is missing.

## Follow the exchange

- `GetToken()` runs the provider's pipeline and returns a `TokenResult`. For access-token issuance, check `result.AccessToken` directly. `IsValid` can be true with both responses absent. Combined token properties can fall back to the authorization response. Inspect `AuthorizationResponse` or `TokenResponse` directly when the source of a field matters.
- For observations within a flow, first check provider events such as `OnResponseReceived`. For a stage hook, `FindProcessor<T>()` returns the first matching processor or null. `AddBefore<T, TIn, TOut>` consumes and returns `TIn`, `AddAfter` consumes and returns `TOut`, and a replacement must match the original input and output types. Implement `Processor<TIn, TOut>.Process` and return the value the next step expects. `Succeeded = false` stops subsequent stages. A null result by itself does not. Hooks wrap the original processor in `MultiProcessor`, so a later lookup by the old type can miss it. Check that your observation actually ran.
- Prefer the established pipeline. A manually composed `ProviderPipeline.Start().Then(...)` can omit steps from the configured grant. When splitting phases, compare with the current provider and persist only the state needed to continue.
- For the configured protected resource, normally require `TestUriSupportedTestResult` and a fresh access token. Use `var request = new ApiRequest(Context)` then `var response = await request.Send(token)`. The helper applies configured method, body, headers, token placeholders, certificates, DPoP handling, nonce retry and the configured failure indicator. Read `ManualAccessTokenInUrl`, `ManualAccessTokenInBody` and `ManualAccessTokenInHeader` **after** request construction. Override `GetRequest` only when necessary and preserve unrelated settings.
- Use `response.StatusCode.IsOk()` to check whether the API call succeeded. `ApiRequest.Send` can return `HttpResponse.Invalid` (a synthetic 500) for missing configuration or exceptions. Avoid claiming the server sent a specific error when logging the result.

## Persist information and resume

Pair `TestResult<TInfo>` with `TestImplementation<TInfo>` for serializable measurements or later use. `TInfo` needs a public parameterless constructor for the generic implementation. Its `ExtraInfo` getter lazily creates the object, while another case reading the result's `ExtraInfo` can see null. Use simple properties, persist the evidence used by any score override, and keep providers and delegates out of the result.

For a wait across runs, see `TokenEndpoint/AuthorizationCodeTimeoutTest.cs` and `ParEndpoint/RequestUriTimeoutTest.cs` for the two phases. Implement `Shared.ITimeDelayedTest` on the info type. Save the observation and `DateTime? ResumeWhen`, explain when or how to resume, and leave the outcome null. Before the deadline preserve that state. Once due, validate it and finish with an explicit outcome. `Results/ComplianceResult.cs` derives a resume time from pending results. The manager serializes results and state, then recreates implementations on resume. An explicit retry clears outcome and log children but retains extra info and shared state. Guard against stale values, especially completed phases with no remaining deadline.
