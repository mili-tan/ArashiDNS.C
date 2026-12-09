namespace Flex.Http;

/// <summary>
/// An <see cref="HttpClient"/>-compatible client with full control over TLS SNI, DNS bypass/pinned addresses and
/// simplified TLS version/cipher suite selection.
/// <para>
/// Everything <see cref="HttpClient"/> offers (send APIs, default headers, base address, cookies, decompression,
/// redirects, connection pooling, HTTP/1.1, HTTP/2 and conditional HTTP/3) continues to work because this type
/// derives from <see cref="HttpClient"/> and delegates the protocol stack to <see cref="System.Net.Http.SocketsHttpHandler"/>.
/// </para>
/// </summary>
public sealed class FlexHttpClient : HttpClient
{
    private readonly FlexHttpClientOptions _options;

    /// <summary>Creates a client with default options.</summary>
    public FlexHttpClient()
        : this(new FlexHttpClientOptions(), disposeHandler: true)
    {
    }

    /// <summary>Creates a client with the supplied options.</summary>
    /// <param name="options">Client options. A snapshot is taken, so later mutations have no effect.</param>
    /// <param name="disposeHandler">
    /// Whether the internally created handler should be disposed with this client.
    /// </param>
    public FlexHttpClient(FlexHttpClientOptions? options, bool disposeHandler = true)
        : this(CreatePipeline(options, innerHandler: null), disposeHandler)
    {
    }

    /// <summary>
    /// Creates a client that uses a caller-supplied primary handler. The handler is wrapped so that
    /// <see cref="FlexHttpClientOptions.HostHeaderOverride"/> and HTTP version limits are still applied.
    /// </summary>
    public FlexHttpClient(FlexHttpClientOptions options, HttpMessageHandler innerHandler)
        : this(CreatePipeline(options, innerHandler), disposeHandler: true)
    {
    }

    /// <summary>
    /// Creates a client that uses a caller-supplied primary handler and controls whether that handler is disposed with
    /// this client.
    /// </summary>
    public FlexHttpClient(FlexHttpClientOptions options, HttpMessageHandler innerHandler, bool disposeHandler)
        : this(CreatePipeline(options, innerHandler), disposeHandler)
    {
    }

    private FlexHttpClient(Pipeline pipeline, bool disposeHandler)
        : base(pipeline.Handler, disposeHandler)
    {
        // The exposed options object is a separate clone from the one the runtime components hold, so mutating it
        // cannot silently reconfigure live connections. Both share the same Statistics instance.
        _options = pipeline.ExposedOptions;
        Statistics = pipeline.RuntimeOptions.Statistics!;

        DefaultRequestVersion = _options.Protocols.DefaultRequestVersion;
        DefaultVersionPolicy = _options.Protocols.DefaultVersionPolicy;

        Action<FlexConnectionInfo>? userCallback = pipeline.RuntimeOptions.OnConnectionEstablished;
        pipeline.RuntimeOptions.OnConnectionEstablished = info =>
        {
            LastConnectionInfo = info;
            userCallback?.Invoke(info);
        };
    }

    /// <summary>
    /// The effective options snapshot the client was built with. Mutating this object does not change the behaviour of
    /// an already created client; it is provided for inspection. <see cref="FlexHttpClientOptions.Statistics"/> is the
    /// same live instance the client uses.
    /// </summary>
    public FlexHttpClientOptions Options => _options;

    /// <summary>Live connection counters for this client.</summary>
    public FlexClientStatistics Statistics { get; }

    /// <summary>Information about the most recent TLS handshake, or <see langword="null"/> before the first one.</summary>
    public FlexConnectionInfo? LastConnectionInfo { get; private set; }

    private static Pipeline CreatePipeline(FlexHttpClientOptions? options, HttpMessageHandler? innerHandler)
    {
        // RuntimeOptions is what the connect callback, TLS handshaker and request normalizer read. It is never handed
        // out, so it stays frozen for the client's lifetime.
        FlexHttpClientOptions runtime = FlexHttpHandlerFactory.Prepare(options);
        FlexHttpClientOptions exposed = runtime.Clone();

        HttpMessageHandler transport = innerHandler ?? FlexHttpHandlerFactory.BuildSocketsHttpHandler(runtime);
        return new Pipeline(
            runtime,
            exposed,
            new Internal.FlexRequestNormalizingHandler(runtime, transport));
    }

    private sealed record Pipeline(
        FlexHttpClientOptions RuntimeOptions,
        FlexHttpClientOptions ExposedOptions,
        HttpMessageHandler Handler);
}
