using OAuch.Compliance.Tests.Features;
using OAuch.Protocols.OAuth2;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.TokenEndpoint {
    public class IsRefreshBoundToClientTest : Test {
        public override string Title => "Is the refresh token bound to a client";
        public override string Description => "This test checks if the refresh token is bound to a specific client.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(IsRefreshBoundToClientTestResult);
    }
    public class IsRefreshBoundToClientTestResult : TestResult {
        public IsRefreshBoundToClientTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(IsRefreshBoundToClientTestImplementation);
    }
    public class IsRefreshBoundToClientTestImplementation : TestImplementation {
        public IsRefreshBoundToClientTestImplementation(TestRunContext context, IsRefreshBoundToClientTestResult result, HasSupportedFlowsTestResult flows, AlternativeClientSupportedTestResult alternative) : base(context, result, flows, alternative) { }

        public async override Task Run() {
            if (HasFailed<AlternativeClientSupportedTestResult>()) {
                LogInfo("The alternative client has not been verified.");
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            if (flows == null) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var provider = flows.CreateProvider(Context, AlternativeClient.HasDifferentId, mustHaveRefresh: true);
            if (provider == null) {
                Result.Outcome = TestOutcomes.Skipped;
                LogInfo("No working flow returns refresh tokens with a client ID different from the alternative client ID.");
                return;
            }

            var result = await provider.GetToken();
            if (result.RefreshToken == null) {
                Result.Outcome = TestOutcomes.Skipped;
                LogInfo("Provider did not return refresh token");
                return; // should not happen
            }

            var postSettings = this.Context.SiteSettings with {
                DefaultClient = AlternativeClient.ForRequest(Context.SiteSettings)
            };
            var refreshProvider = provider.CreateRefreshProvider(postSettings);
            var refreshedResult = await refreshProvider.RefreshToken(result.RefreshToken);
            if (refreshedResult.AccessToken == null) {
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
                LogInfo("No token was issued to the wrong client id");
            } else {
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                LogInfo("Valid token received using the alternative client ID");
            }
        }
    }
}
