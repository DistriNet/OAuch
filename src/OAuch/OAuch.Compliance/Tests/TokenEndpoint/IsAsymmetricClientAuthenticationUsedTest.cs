using OAuch.Compliance.Tests.Features;
using OAuch.Protocols.Http;
using OAuch.Protocols.OAuth2.BuildingBlocks;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.TokenEndpoint {
    public class IsAsymmetricClientAuthenticationUsedTest : Test {
        public override string Title => "Does the server support asymmetric client authentication";
        public override string Description => "This test determines whether the server supports asymmetric client authentication, such as mTLS or 'private_key_jwt'.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(IsAsymmetricClientAuthenticationUsedTestResult);
    }
    public class IsAsymmetricClientAuthenticationUsedTestResult : TestResult {
        public IsAsymmetricClientAuthenticationUsedTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(IsAsymmetricClientAuthenticationUsedTestImplementation);
    }
    public class IsAsymmetricClientAuthenticationUsedTestImplementation : TestImplementation {
        public IsAsymmetricClientAuthenticationUsedTestImplementation(TestRunContext context, IsAsymmetricClientAuthenticationUsedTestResult result, HasSupportedFlowsTestResult flows) : base(context, result, flows) { }
        public override Task Run() {
            var flows = GetDependency<HasSupportedFlowsTestResult>(true);
            if (flows == null) {
                Result.Outcome = TestOutcomes.Skipped;
                return Task.CompletedTask;
            }

            var p = flows.CreateProviderWithStage<CreateTokenRequest, Dictionary<string, string?>, HttpRequest>(Context);
            if (p == null) {
                LogInfo("Could not find a working flow that uses the token endpoint");
                Result.Outcome = TestOutcomes.Skipped;
                return Task.CompletedTask;
            }

            if (p.SiteSettings.ClientAuthenticationMechanism == ClientAuthenticationMechanisms.PrivateKeyJwt && string.IsNullOrWhiteSpace(p.SiteSettings.RequestSigningKey)) {
                LogInfo("No request signing key was available to demonstrate private-key JWT authentication.");
                Result.Outcome = TestOutcomes.Skipped;
            } else if (p.SiteSettings.ClientAuthenticationMechanism == ClientAuthenticationMechanisms.PrivateKeyJwt || p.SiteSettings.ClientCertificates.Count > 0) {
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
            } else {
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
            }
            return Task.CompletedTask;
        }
    }
}
