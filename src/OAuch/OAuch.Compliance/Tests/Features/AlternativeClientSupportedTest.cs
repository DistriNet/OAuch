using OAuch.Protocols.Http;
using OAuch.Protocols.OAuth2;
using OAuch.Protocols.OAuth2.BuildingBlocks;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using OAuch.Shared.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.Features {
    public class AlternativeClientSupportedTest : Test {
        public override string Title => "Can the alternative client obtain an access token";
        public override string Description => "This test checks whether a distinct alternative client can obtain an access token using client_secret_basic or client_secret_post.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(AlternativeClientSupportedTestResult);
    }

    public class AlternativeClientSupportedTestResult : TestResult {
        public AlternativeClientSupportedTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(AlternativeClientSupportedTestImplementation);
    }

    public class AlternativeClientSupportedTestImplementation : TestImplementation {
        public AlternativeClientSupportedTestImplementation(TestRunContext context, AlternativeClientSupportedTestResult result, HasSupportedFlowsTestResult flows)
            : base(context, result, flows) { }

        public override async Task Run() {
            var settings = Context.SiteSettings;
            var alternative = settings.AlternativeClient;
            if (string.IsNullOrWhiteSpace(alternative?.ClientId)) {
                LogInfo("No alternative client ID was configured.");
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            if (settings.ClientAuthenticationMechanism is not (ClientAuthenticationMechanisms.ClientSecretBasic or ClientAuthenticationMechanisms.ClientSecretPost)
                || settings.CertificateId != null || settings.ClientCertificates.Count > 0) {
                LogInfo("The alternative client supports only client_secret_basic or client_secret_post without a client certificate.");
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                return;
            }
            if (string.IsNullOrWhiteSpace(alternative.ClientSecret)) {
                LogInfo("The alternative client requires a client secret.");
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                return;
            }

            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            if (settings.DefaultClient.ClientId == alternative.ClientId ||
                flows?.GetFactories().Any(f => settings.GetClient(f.FlowType).ClientId == alternative.ClientId) == true) {
                LogInfo("The alternative client ID must differ from the main client ID and its working grant overrides.");
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                return;
            }

            // Keep the main client's grant overrides, signing key, logs and cached tokens out of this exchange.
            var alternativeContext = Context with {
                SiteSettings = settings with {
                    DefaultClient = alternative,
                    Overrides = null,
                    UseRequestParameter = false,
                    RequestSigningKey = null
                },
                State = new StateCollection(),
                Log = LogContext.NullLogger
            };
            var provider = flows?.CreateProviderWithStage<CreateTokenRequest, Dictionary<string, string?>, HttpRequest>(alternativeContext);
            if (provider == null) {
                LogInfo("No working grant uses the token endpoint to obtain an access token.");
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            LogInfo($"Checking the alternative client with the {provider.FlowType} grant.");
            var result = await provider.GetToken();
            if (result.UnexpectedError != null || result.AuthorizationResponse?.WasCallbackStalled == true ||
                (int?)result.TokenResponse?.ResponseCode >= 500) {
                LogInfo("The alternative client exchange could not be completed.");
                Result.Outcome = TestOutcomes.Failed;
            } else if (result.TokenResponse is { IsValid: true } response && !string.IsNullOrWhiteSpace(response.AccessToken)) {
                LogInfo("The token endpoint issued an access token to the alternative client.");
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
            } else {
                LogInfo("The alternative client did not obtain an access token from the token endpoint.");
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
            }
        }
    }
}
