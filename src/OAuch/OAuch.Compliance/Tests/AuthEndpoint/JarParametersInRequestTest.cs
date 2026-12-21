using OAuch.Compliance.Tests.Features;
using OAuch.Compliance.Tests.ParEndpoint;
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

namespace OAuch.Compliance.Tests.AuthEndpoint {
    public class JarParametersInRequestTest : Test {
        public override string Title => "Server requires all parameters to be in request object";
        public override string Description => "This test checks whether the server requires all parameters related to the authorization to be included in the request object.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(JarParametersInRequestTestResult);
    }
    public class JarParametersInRequestTestResult : TestResult {
        public JarParametersInRequestTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(JarParametersInRequestTestImplementation);
    }
    public class JarParametersInRequestTestImplementation : TestImplementation {
        public JarParametersInRequestTestImplementation(TestRunContext context, JarParametersInRequestTestResult result, HasSupportedFlowsTestResult flows, IsJarSupportedTestResult jar) : base(context, result, flows, jar) { }

        public async override Task Run() {
            if (HasFailed<IsJarSupportedTestResult>()) { // no JAR support
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            if (flows == null) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }

            var prov = flows.CreateProviderWithStage<RewriteAsJarJwt, Dictionary<string, string?>, Dictionary<string, string?>>(Context);
            if (prov == null) {
                Result.Outcome = TestOutcomes.Skipped;
                return;
            }
            prov.Pipeline.Replace<RewriteAsJarJwt, Dictionary<string, string?>, Dictionary<string, string?>>(new MoveResponseType());

            var response = (await prov.GetToken()).AuthorizationResponse;
            if (response?.Code == null && response?.AccessToken == null && response?.IdentityToken == null) {
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
                LogInfo("The server detected the missing response_type from the request object.");
            } else {
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                LogInfo("The server did not detect the missing response_type from the request object.");
            }
        }
        class MoveResponseType : Processor<Dictionary<string, string?>, Dictionary<string, string?>> {
            public override Task<Dictionary<string, string?>?> Process(Dictionary<string, string?> value, IProvider provider, TokenResult tokenResult) {
                var responseType = value["response_type"];
                value.Remove("response_type");
                OAuthHelper.RewriteAsJarJwt(provider.SiteSettings with { UseRequestParameter = true }, value);
                value["response_type"] = responseType;
                return Task.FromResult(value);
            }
        }
    }
}
