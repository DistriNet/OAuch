using OAuch.Compliance.Tests.DocumentSupport;
using OAuch.Protocols.JWT;
using OAuch.Protocols.OAuth2;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Linq;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.IdTokens {
    public class IsAuthorizationCodeHashPresentTest : Test {
        public override string Title => "Is the c_hash claim present";
        public override string Description => "This test determines whether the value of the c_hash claim is present if the ID Token is issued from the Authorization Endpoint.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(IsAuthorizationCodeHashPresentTestResult);
    }
    public class IsAuthorizationCodeHashPresentTestResult : TestResult {
        public IsAuthorizationCodeHashPresentTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(IsAuthorizationCodeHashPresentTestImplementation);
    }
    public class IsAuthorizationCodeHashPresentTestImplementation : TestImplementation {
        public IsAuthorizationCodeHashPresentTestImplementation(TestRunContext context, IsAuthorizationCodeHashPresentTestResult result, OpenIdSupportedTestResult oidc)
            : base(context, result, oidc) { }

        public override Task Run() {
            if (HasFailed<OpenIdSupportedTestResult>()) {
                Result.Outcome = TestOutcomes.Skipped;
                return Task.CompletedTask;
            }

            Result.Outcome = TestOutcomes.Skipped;
            var idTokens = TokenHelper.GetAllTokenResults(Context).Where(vt => vt.FlowType == OAuthHelper.CODE_IDTOKEN_FLOW_TYPE || vt.FlowType == OAuthHelper.CODE_IDTOKEN_TOKEN_FLOW_TYPE);
            foreach (var idToken in idTokens) {
                var jwtIdToken = JsonWebToken.CreateFromString(idToken.AuthorizationIdentityToken, Context.Log);
                if (jwtIdToken == null)
                    continue;

                if (string.IsNullOrEmpty(jwtIdToken.Claims.CodeHash)) {
                    LogInfo("An identity token was issued from the authorization endpoint, but did not contain a 'c_hash' claim");
                    Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                    return Task.CompletedTask;
                }
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
            }
            if (Result.Outcome == TestOutcomes.Skipped) {
                LogInfo("No readable ID token from the required authorization response was available.");
            }
            return Task.CompletedTask;
        }
    }
}
