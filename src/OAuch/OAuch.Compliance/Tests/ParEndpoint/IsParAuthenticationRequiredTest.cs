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
    internal sealed class StopAfterPar : Processor<Dictionary<string, string?>, Dictionary<string, string?>> {
        public override Task<Dictionary<string, string?>?> Process(Dictionary<string, string?> value, IProvider provider, TokenResult tokenResult) {
            Succeeded = false; // The request URI is already available. No browser redirect is needed.
            return Task.FromResult<Dictionary<string, string?>?>(value);
        }
    }

    public class IsParAuthenticationRequiredTest : Test {
        public override string Title => "Is PAR authentication required at the authorization endpoint";
        public override string Description => "This test checks whether Pushed Authorization Requests (PAR) are required to authenticate on the authorization endpoint.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(IsParAuthenticationRequiredTestResult);
    }
    public class IsParAuthenticationRequiredTestResult : TestResult {
        public IsParAuthenticationRequiredTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(IsParAuthenticationRequiredTestImplementation);
    }
    public class IsParAuthenticationRequiredTestImplementation : TestImplementation {
        public IsParAuthenticationRequiredTestImplementation(TestRunContext context, IsParAuthenticationRequiredTestResult result, HasSupportedFlowsTestResult flows, IsParSupportedTestResult par) : base(context, result, flows, par) { }

        public async override Task Run() {
            if (HasFailed<IsParSupportedTestResult>()) { // no PAR support
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            if (flows == null) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var prov = flows.CreateProviderWithStage<PushAuthorizationRequest, Dictionary<string, string?>, Dictionary<string, string?>>(Context);
            if (prov == null) {
                Result.Outcome = TestOutcomes.Skipped; // no providers that support the PAR standard (weird, should not happen here, because we know PAR is supported)
                return;
            }

            prov.Pipeline.FindProcessor<PushAuthorizationRequest>()!.AuthenticateClient = false;
            prov.Pipeline.AddAfter<PushAuthorizationRequest, Dictionary<string, string?>, Dictionary<string, string?>>(new StopAfterPar());
            var result = await prov.GetToken();
            if (result.ParRequestUri == null) {
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
                LogInfo("The PAR endpoint rejected the unauthenticated request.");
            } else {
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                LogInfo("The PAR endpoint returned a request URI without client authentication.");
            }
        }
    }
}
