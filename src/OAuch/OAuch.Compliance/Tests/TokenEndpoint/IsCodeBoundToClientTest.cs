using OAuch.Compliance.Tests.Features;
using OAuch.Protocols.Http;
using OAuch.Protocols.OAuth2;
using OAuch.Protocols.OAuth2.BuildingBlocks;
using OAuch.Protocols.OAuth2.Pipeline;
using OAuch.Shared;
using OAuch.Shared.Enumerations;
using System;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace OAuch.Compliance.Tests.TokenEndpoint {
    public class IsCodeBoundToClientTest : Test {
        public override string Title => "Is the authorization code bound to the client";
        public override string Description => "This test checks if the authorization code is bound to the client.";
        public override TestResultFormatter ResultFormatter => TestResultFormatter.YesGoodNoBad;
        public override Type ResultType => typeof(IsCodeBoundToClientTestResult);
    }
    public class IsCodeBoundToClientTestResult : TestResult {
        public IsCodeBoundToClientTestResult(string testId) : base(testId) { }
        public override Type ImplementationType => typeof(IsCodeBoundToClientTestImplementation);
    }
    public class IsCodeBoundToClientTestImplementation : TestImplementation {
        public IsCodeBoundToClientTestImplementation(TestRunContext context, IsCodeBoundToClientTestResult result, HasSupportedFlowsTestResult flows, AlternativeClientSupportedTestResult alternative) : base(context, result, flows, alternative) { }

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

            var provider = flows.CreateProviderWithStage<CreateTokenRequest, Dictionary<string, string?>, HttpRequest>(
                Context, AlternativeClient.HasDifferentId, mustHaveCodes: true);
            if (provider == null) {
                Result.Outcome = TestOutcomes.Skipped;
                LogInfo("No working authorization code flow uses a client ID different from the alternative client ID.");
                return;
            }

            provider.Pipeline.Replace<CreateTokenRequest, Dictionary<string, string?>, HttpRequest>(new CreateAlternativeTokenRequest());
            var result = await provider.GetToken();
            if (result.AccessToken == null) {
                Result.Outcome = TestOutcomes.SpecificationFullyImplemented;
                LogInfo("The authorization code is bound to the client id");
            } else {
                Result.Outcome = TestOutcomes.SpecificationNotImplemented;
                LogInfo("The authorization code can be exchanged with the wrong client id");
            }
        }

        private class CreateAlternativeTokenRequest : Processor<Dictionary<string, string?>, HttpRequest> {
            public override Task<HttpRequest?> Process(Dictionary<string, string?> parameters, IProvider tokenProvider, TokenResult tokenResult) {
                var tokenUri = tokenProvider.SiteSettings.TokenUri!;
                var request = HttpRequest.CreatePost(tokenUri);
                request.Headers[HttpRequestHeaders.ContentType] = "application/x-www-form-urlencoded";
                if (tokenUri.IsSecure())
                    request.ClientCertificates = []; // do not use mTLS authentication
                OAuthHelper.AddClientAuthentication(tokenProvider.SiteSettings, request.Headers, parameters, AlternativeClient.ForRequest(tokenProvider.SiteSettings));
                request.Content = EncodingHelper.FormUrlEncode(parameters);
                return Task.FromResult<HttpRequest?>(request);
            }
        }
    }
}
