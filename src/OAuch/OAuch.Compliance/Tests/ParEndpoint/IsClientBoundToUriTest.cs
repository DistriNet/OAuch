using OAuch.Compliance.Tests.Features;
using OAuch.Protocols.OAuth2;
using OAuch.Protocols.OAuth2.BuildingBlocks;
using OAuch.Protocols.OAuth2.Pipeline;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.ParEndpoint {
    public class IsClientBoundToUriTest : Test {
        public override string Title => "Is the client bound to the request_uri";
        public override string Description => "This test checks whether the request_uri is bound to the client that posted the authorization request.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(IsClientBoundToUriTestResult);
    }
    public class IsClientBoundToUriTestResult : TestResult {
        public IsClientBoundToUriTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(IsClientBoundToUriTestImplementation);
    }
    public class IsClientBoundToUriTestImplementation : TestImplementation {
        public IsClientBoundToUriTestImplementation(TestRunContext context, IsClientBoundToUriTestResult result, HasSupportedFlowsTestResult flows, IsParSupportedTestResult par, AlternativeClientSupportedTestResult alternative) : base(context, result, flows, par, alternative) { }

        public async override Task Run() {
            if (HasFailed<IsParSupportedTestResult>()) { // no PAR support
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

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

            var prov = flows.CreateProviderWithStage<PushAuthorizationRequest, Dictionary<string, string?>, Dictionary<string, string?>>(Context, AlternativeClient.HasDifferentId);
            if (prov == null) {
                LogInfo("No working PAR flow uses a client ID different from the alternative client ID.");
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }
            prov.Pipeline.AddAfter<PushAuthorizationRequest, Dictionary<string, string?>, Dictionary<string, string?>>(new ChangeClientToAlternative());

            var result = await prov.GetToken();
            if (result.AccessToken == null && result.IdentityToken == null) {
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
                LogInfo("The server detected the invalid client id.");
            } else {
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                LogInfo("The server issued a valid token to the wrong client.");
            }
        }
        class ChangeClientToAlternative : Processor<Dictionary<string, string?>, Dictionary<string, string?>> {
            public override Task<Dictionary<string, string?>?> Process(Dictionary<string, string?> value, IProvider provider, TokenResult tokenResult) {
                value["client_id"] = provider.Context.SiteSettings.AlternativeClient.ClientId;
                return Task.FromResult(value);
            }
        }
    }
}
