using OAuch.Protocols.Http;
using OAuch.Protocols.OAuth2;
using OAuch.Protocols.OAuth2.BuildingBlocks;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using OAuch.Shared.Logging;
using OAuch.Shared.Settings;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.Features {
    public class AlternativeClientSupportedTest : Test {
        public override string Title => "Can the alternative client obtain an access token";
        public override string Description => "This test checks whether a distinct alternative client can obtain an access token as a public client or using client_secret_basic or client_secret_post.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(AlternativeClientSupportedTestResult);
    }

    public class AlternativeClientSupportedTestResult : TestResult {
        public AlternativeClientSupportedTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(AlternativeClientSupportedTestImplementation);
    }

    internal static class AlternativeClient {
        // TokenProvider has already applied the main client's override for this grant.
        public static bool HasDifferentId(TokenProviderFactory _, TokenProvider provider) =>
            provider.SiteSettings.DefaultClient.ClientId != provider.SiteSettings.AlternativeClient.ClientId;

        public static ClientSettings ForRequest(SiteSettings settings) {
            var client = settings.AlternativeClient;
            // The form encoder omits null fields. Keep the saved settings unchanged.
            return string.IsNullOrWhiteSpace(client.ClientSecret) ? client with { ClientSecret = null } : client;
        }
    }

    public class AlternativeClientSupportedTestImplementation : TestImplementation {
        public AlternativeClientSupportedTestImplementation(TestRunContext context, AlternativeClientSupportedTestResult result, HasSupportedFlowsTestResult flows)
            : base(context, result, flows) { }

        public override async Task Run() {
            var settings = Context.SiteSettings;
            if (string.IsNullOrWhiteSpace(settings.AlternativeClient?.ClientId)) {
                LogInfo("No alternative client ID was configured.");
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            if (settings.ClientAuthenticationMechanism is not (ClientAuthenticationMechanisms.ClientSecretBasic or ClientAuthenticationMechanisms.ClientSecretPost)
                || settings.CertificateId != null || settings.ClientCertificates.Count > 0) {
                LogInfo("Alternative clients cannot use JWT client authentication or client certificates.");
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                return;
            }

            var alternative = AlternativeClient.ForRequest(settings);
            if (settings.DefaultClient.ClientId == alternative.ClientId) {
                LogInfo("The alternative client ID must differ from the default client ID.");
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
            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            // The client credentials grant requires a confidential client (RFC 6749 section 4.4).
            var provider = flows?.CreateProviderWithStage<CreateTokenRequest, Dictionary<string, string?>, HttpRequest>(
                alternativeContext, (f, _) => alternative.ClientSecret != null || f.FlowType != OAuthHelper.CLIENT_CREDENTIALS_FLOW_TYPE);
            if (provider == null) {
                LogInfo("No working token endpoint grant is applicable to the alternative client.");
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
