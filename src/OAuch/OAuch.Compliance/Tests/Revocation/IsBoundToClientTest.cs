using OAuch.Compliance.Tests.DocumentSupport;
using OAuch.Compliance.Tests.Features;
using OAuch.Protocols.OAuth2;
using OAuch.Protocols.OAuth2.BuildingBlocks;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.Revocation {
    public class IsBoundToClientTest : Test {
        public override string Title => "Is revocation bound to a specific client";
        public override string Description => "This test checks if the revocation endpoint only revokes tokens that are bound to the authenticated client.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(IsBoundToClientTestResult);
    }
    public class IsBoundToClientTestResult : TestResult {
        public IsBoundToClientTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(IsBoundToClientTestImplementation);
    }
    public class IsBoundToClientTestImplementation : TestImplementation {
        public IsBoundToClientTestImplementation(TestRunContext context, IsBoundToClientTestResult result, HasSupportedFlowsTestResult flows, RFC7009SupportedTestResult revocation, CanAccessTokensBeRevokedTestResult at, CanRefreshTokensBeRevokedTestResult rt) : base(context, result, flows, revocation, at, rt) { }

        public async override Task Run() {
            bool at = HasSucceeded<CanAccessTokensBeRevokedTestResult>(), rt = HasSucceeded<CanRefreshTokensBeRevokedTestResult>();
            if (HasFailed<RFC7009SupportedTestResult>() || !(at || rt)) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            if (string.IsNullOrWhiteSpace(Context.SiteSettings.AlternativeClient?.ClientId)) {
                Result.Outcome = TestOutcomes.Skipped;
                LogInfo("This test requires an alternative client identifier");
                return;
            }

            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            if (flows == null) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var provider = flows.CreateProvider(Context, rt, false, false, false);
            if (provider == null) {
                Result.Outcome = TestOutcomes.Skipped;
                LogInfo("Could not find a working flow");
                return;
            }

            if (Context.SiteSettings.AlternativeClient.ClientId == provider.SiteSettings.DefaultClient.ClientId ||
                provider.SiteSettings.ClientCertificates.Count > 0 ||
                provider.SiteSettings.ClientAuthenticationMechanism == ClientAuthenticationMechanisms.PrivateKeyJwt) {
                LogInfo("A distinct alternative client with independent credentials is required.");
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var result = await provider.GetToken();
            if (result.RefreshToken == null && result.AccessToken == null) {
                Result.Outcome = TestOutcomes.Failed;
                LogInfo("Provider did not return a refresh or access token");
                return; // should not happen
            }

            var alternativeSettings = Context.SiteSettings with {
                DefaultClient = Context.SiteSettings.AlternativeClient
            };
            var revoker = provider.CreateRevocationProvider(alternativeSettings)!;

            bool succeeded;
            if (rt && result.RefreshToken != null)
                succeeded = await revoker!.RevokeToken(result.RefreshToken, true);
            else if (at && result.AccessToken != null)
                succeeded = await revoker!.RevokeToken(result.AccessToken, false);
            else {
                Result.Outcome = TestOutcomes.Failed;
                return; // weird
            }

            var response = revoker.Pipeline.FindProcessor<GetServerResponseFromHttpResponse>();
            if (succeeded) {
                LogInfo("The endpoint acknowledged the request, but the response does not establish whether the token was revoked.");
                Result.Outcome = TestOutcomes.Skipped;
            } else if (response?.Error == "invalid_grant") {
                LogInfo("The revocation endpoint rejected the token for the alternative client.");
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
            } else {
                LogInfo("The response did not establish whether revocation was bound to the client.");
                Result.Outcome = TestOutcomes.Failed;
            }
        }
    }
}
