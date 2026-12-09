using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

namespace ThreatIntelAggro.Tests;

/// <summary>Builds the AI stage runner over a test's HTTP fake, so provider calls are still intercepted at the HTTP level.</summary>
internal static class AiTestWiring
{
    public static AiProviderRegistry Registry(HttpMessageHandler handler, IConfiguration config) => new(config, new HandlerClientFactory(handler));

    public static IHttpClientFactory ClientFactory(HttpMessageHandler handler) => new HandlerClientFactory(handler);

    public static AiStageRunner Runner(HttpMessageHandler handler, AppDatabase db, IConfiguration config) =>
        new(Registry(handler, config), db, NullLogger<AiStageRunner>.Instance);

    private sealed class HandlerClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }
}
