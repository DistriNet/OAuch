using OAuch.Compliance.Tests.Features;
using OAuch.Protocols.Http;
using OAuch.Protocols.OAuth2;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.ApiEndpoint {
    public class AreBearerTokensDisabledTest : Test {
        public override string Title => "Are the access tokens bearer tokens?";
        public override string Description => "This test determines whether the API endpoint accepts the access token as is, or whether it requires additional client authentication.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesBadNoGood;
        public override Type ResultType => typeof(AreBearerTokensDisabledTestResult);
    }
    public class AreBearerTokensDisabledTestResult : TestResult {
        public AreBearerTokensDisabledTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(AreBearerTokensDisabledTestImplementation);
    }
    public class AreBearerTokensDisabledTestImplementation : TestImplementation {
        public AreBearerTokensDisabledTestImplementation(TestRunContext context, AreBearerTokensDisabledTestResult result, HasSupportedFlowsTestResult supportedFlows, TestUriSupportedTestResult testUriSupported) : base(context, result, supportedFlows, testUriSupported) { }
        
        public override async Task Run() {
            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            if (flows == null || HasFailed<TestUriSupportedTestResult>()) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            // Assume a bearer token until the API rejects an unbound use of it
            Result.Outcome = TestOutcomes.SpecificationNotImplemented;

            var settings = Context.SiteSettings;
            bool mtlsConfigured = settings.ApiCertificateId != null;
            bool dpopConfigured = !string.IsNullOrWhiteSpace(settings.DPoPSigningKey);
            if (!mtlsConfigured && !dpopConfigured) {
                // The call to TestUri succeeded (in another test) without any proof of possession
                LogInfo("The API accepted the access token without mTLS or DPoP");
                return;
            }

            var provider = flows.CreateAccessTokenProvider(Context);
            if (provider == null)
                return;
            var token = await provider.GetToken();
            if (string.IsNullOrWhiteSpace(token.AccessToken))
                return; // weird

            bool isDPoPToken = dpopConfigured
                && string.Equals(token.TokenResponse?.TokenType, "DPoP", StringComparison.OrdinalIgnoreCase);
            if (!mtlsConfigured && !isDPoPToken) {
                LogInfo("The authorization server issued a bearer token instead of a DPoP token");
                return;
            }

            // Retry with only the access token: no client certificate and no DPoP proof
            var unboundContext = Context with {
                SiteSettings = settings with {
                    CertificateId = null,
                    ApiCertificateId = null,
                    ClientCertificates = [],  // 'with' also copies the cached certificate collections
                    ApiCertificates = [],
                    DPoPSigningKey = null     // ApiRequest then sends 'Authorization: Bearer <token>' without a DPoP header
                }
            };
            var response = await new ApiRequest(unboundContext).Send(token);
            if (!response.StatusCode.IsOk()) // the API requires proof of possession: the token is sender-constrained
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
        }
    }

}