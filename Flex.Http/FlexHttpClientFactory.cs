namespace Flex.Http;

/// <summary>
/// Convenience factory for <see cref="FlexHttpClient"/> and its handler pipeline.
/// </summary>
public static class FlexHttpClientFactory
{
    /// <summary>Creates a <see cref="FlexHttpClient"/> (keeps access to <see cref="FlexHttpClient.LastConnectionInfo"/>).</summary>
    public static FlexHttpClient Create(FlexHttpClientOptions? options = null)
        => new(options);

    /// <summary>Creates the same client typed as <see cref="HttpClient"/>, for dependency-injection scenarios.</summary>
    public static HttpClient CreateClient(FlexHttpClientOptions? options = null)
        => new FlexHttpClient(options);

    /// <summary>Creates a normalization handler plus <c>SocketsHttpHandler</c> for use with <c>IHttpClientFactory</c>.</summary>
    public static HttpMessageHandler CreateHandler(FlexHttpClientOptions? options = null)
        => FlexHttpHandlerFactory.CreateHandler(options);

    /// <summary>Creates the raw <c>SocketsHttpHandler</c> with the configured SNI/TLS/addressing behaviour.</summary>
    public static SocketsHttpHandler CreateSocketsHttpHandler(FlexHttpClientOptions? options = null)
        => FlexHttpHandlerFactory.CreateSocketsHttpHandler(options);
}
