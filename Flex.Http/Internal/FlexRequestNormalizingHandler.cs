namespace Flex.Http.Internal;

/// <summary>
/// Thin handler that normalizes requests and then delegates to the <see cref="SocketsHttpHandler"/> built by
/// <see cref="FlexHttpHandlerFactory.CreateSocketsHttpHandler"/>.
/// </summary>
internal sealed class FlexRequestNormalizingHandler : DelegatingHandler
{
    private readonly FlexHttpClientOptions _options;

    public FlexRequestNormalizingHandler(FlexHttpClientOptions options, HttpMessageHandler innerHandler)
        : base(innerHandler)
    {
        _options = options;
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        FlexRequestPolicy.Apply(request, _options);
        return base.SendAsync(request, cancellationToken);
    }

    protected override HttpResponseMessage Send(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        FlexRequestPolicy.Apply(request, _options);
        return base.Send(request, cancellationToken);
    }
}
