using OAuch.Compliance.Tests.Features;
using OAuch.Compliance.Tests.Shared;
using OAuch.Protocols.Http;
using OAuch.Protocols.OAuth2;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.Tokens {
    public class TokenTimeoutTest : Test {
        public override string Title => "Do access tokens have a short timeout";
        public override string Description => "This test checks if access tokens time out after at most one hour.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(TokenTimeoutTestResult);
    }
    public class TokenTimeoutTestResult : TestResult<TokenTimeoutInfo> {
        public TokenTimeoutTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(TokenTimeoutTestImplementation);
    }
    public class TokenTimeoutInfo : ITimeDelayedTest {
        public string? AccessToken { get; set; }
        public string? TokenType { get; set; }
        public DateTime? ResumeWhen { get; set; }
    }
    public class TokenTimeoutTestImplementation : TestImplementation<TokenTimeoutInfo> {
        public TokenTimeoutTestImplementation(TestRunContext context, TokenTimeoutTestResult result, HasSupportedFlowsTestResult flows) : base(context, result, flows) { }

        public virtual int MaxTimeout { // in seconds
            get {
                return 3600; // an expiry time of one hour is the default
            }
        }

        public async override Task Run() {
            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            if (flows == null) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            if (string.IsNullOrEmpty(ExtraInfo.AccessToken) || ExtraInfo.ResumeWhen == null) {
                ExtraInfo = new TokenTimeoutInfo();
                var provider = flows.CreateAccessTokenProvider(Context);
                if (provider == null) {
                    Result.Outcome = TestOutcomes.Skipped;
                    return;
                }

                var tokenResult = await provider.GetToken();
                if (string.IsNullOrEmpty(tokenResult.AccessToken)) {
                    Result.Outcome = TestOutcomes.Skipped;
                    LogInfo("No access token was issued.");
                    return;
                }
                var expiresIn = tokenResult.ExpiresIn;
                ExtraInfo.AccessToken = tokenResult.AccessToken;
                ExtraInfo.ResumeWhen = DateTime.Now.AddSeconds(MaxTimeout);
                if (expiresIn != null) {
                    LogInfo($"The token has a reported lifetime of {expiresIn.Value} seconds.");
                    if (expiresIn.Value > MaxTimeout) {
                        LogInfo("The access token lives longer than one hour.");
                        Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                        ExtraInfo.ResumeWhen = null;
                        return;
                    } else {
                        ExtraInfo.ResumeWhen = DateTime.Now.AddSeconds(expiresIn.Value); // if the server reports an expiry shorter than MaxTimeout, use that
                    }
                }
                if (string.IsNullOrWhiteSpace(Context.SiteSettings.TestUri)) {
                    ExtraInfo.ResumeWhen = null;
                    Result.Outcome = TestOutcomes.Skipped;
                    return;
                }
                var baseline = await new ApiRequest(Context).Send(tokenResult);
                if (!baseline.StatusCode.IsOk()) {
                    LogInfo("The token did not work before the timeout.");
                    ExtraInfo.ResumeWhen = null;
                    Result.Outcome = TestOutcomes.Skipped;
                    return;
                }
                ExtraInfo.TokenType = tokenResult.TokenResponse?.TokenType ?? "Bearer";
                LogInfo($"Access token request succeeded. Please resume this test run after {ExtraInfo.ResumeWhen.Value:HH:mm:ss} to complete the test.");
            } else if (DateTime.Now >= ExtraInfo.ResumeWhen.Value) {
                var savedToken = new HttpServerResponse(System.Net.HttpStatusCode.OK);
                savedToken.Items["access_token"] = ExtraInfo.AccessToken;
                savedToken.Items["token_type"] = ExtraInfo.TokenType ?? "Bearer";
                var request = new ApiRequest(Context);
                var response = await request.Send(new TokenResult { TokenResponse = savedToken });
                ExtraInfo.ResumeWhen = null;
                if (response.StatusCode.IsOk()) {
                    // the call to the API worked; the token has not timed out
                    LogInfo("The access token can still be used after it should have expired.");
                    Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                } else if (ExtraInfo.TokenType == null || response.StatusCode is not (System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden)) {
                    LogInfo("Cannot confirm expiry without a working baseline and a definitive rejection.");
                    Result.Outcome = TestOutcomes.Skipped;
                } else {
                    LogInfo("The access token has expired.");
                    Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
                }
            } // else: do nothing and keep the Outcome == null
        }
    }
}
