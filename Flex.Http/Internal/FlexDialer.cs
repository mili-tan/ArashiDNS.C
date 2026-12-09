using System.Net;
using System.Net.Sockets;

namespace Flex.Http.Internal;

/// <summary>
/// Establishes TCP connections with RFC 8305-style staggered ("Happy Eyeballs") attempts across a list of addresses.
/// </summary>
internal static class FlexDialer
{
    public static async ValueTask<Socket> DialAsync(
        IReadOnlyList<IPAddress> addresses,
        int port,
        FlexAddressOptions options,
        FlexClientStatistics? statistics,
        CancellationToken cancellationToken)
    {
        List<IPAddress> ordered = Order(addresses, options.FamilyPreference);
        if (ordered.Count == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        if (ordered.Count == 1 || options.HappyEyeballsDelayMs == Timeout.Infinite)
        {
            Exception? last = null;
            foreach (IPAddress address in ordered)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    return await ConnectOneAsync(address, port, statistics, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    last = ex;
                }
            }

            throw last ?? new SocketException((int)SocketError.HostUnreachable);
        }

        return await HappyEyeballsAsync(
            ordered,
            port,
            Math.Max(0, options.HappyEyeballsDelayMs),
            statistics,
            cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask<Socket> HappyEyeballsAsync(
        List<IPAddress> addresses,
        int port,
        int delayMs,
        FlexClientStatistics? statistics,
        CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var attempts = new List<Task<Socket>>();
        var errors = new List<Exception>();
        int next = 0;

        try
        {
            if (delayMs == 0)
            {
                // A zero delay means "race every address immediately", used when the caller prefers the lowest
                // possible latency over the extra sockets that Happy Eyeballs would open.
                foreach (IPAddress address in addresses)
                {
                    attempts.Add(ConnectOneAsync(address, port, statistics, linked.Token));
                }

                next = addresses.Count;
            }

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (attempts.Count == 0)
                {
                    if (next >= addresses.Count)
                    {
                        break;
                    }

                    attempts.Add(ConnectOneAsync(addresses[next++], port, statistics, linked.Token));
                }

                Task completed;
                if (next < addresses.Count)
                {
                    Task delay = Task.Delay(delayMs, linked.Token);
                    completed = await Task.WhenAny(attempts.Cast<Task>().Append(delay)).ConfigureAwait(false);
                    if (completed == delay)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        attempts.Add(ConnectOneAsync(addresses[next++], port, statistics, linked.Token));
                        continue;
                    }
                }
                else
                {
                    completed = await Task.WhenAny(attempts).ConfigureAwait(false);
                }

                var winner = (Task<Socket>)completed;
                attempts.Remove(winner);

                try
                {
                    return await winner.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    errors.Add(ex);
                }

                if (attempts.Count == 0 && next >= addresses.Count)
                {
                    break;
                }
            }

            throw new AggregateException("All TCP connection attempts failed.", errors);
        }
        finally
        {
            linked.Cancel();

            // Anything that races to completion after we return must not leak a socket or an unobserved exception.
            foreach (Task<Socket> attempt in attempts)
            {
                _ = attempt.ContinueWith(
                    static task =>
                    {
                        if (task.Status == TaskStatus.RanToCompletion)
                        {
                            task.Result.Dispose();
                        }
                        else
                        {
                            _ = task.Exception;
                        }
                    },
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
    }

    private static async Task<Socket> ConnectOneAsync(
        IPAddress address,
        int port,
        FlexClientStatistics? statistics,
        CancellationToken cancellationToken)
    {
        statistics?.OnAttempt();

        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true,
        };

        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
            statistics?.OnEstablished();
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static List<IPAddress> Order(IReadOnlyList<IPAddress> addresses, AddressFamilyPreference preference)
    {
        IEnumerable<IPAddress> query = addresses;

        if (!Socket.OSSupportsIPv6)
        {
            query = query.Where(static address => address.AddressFamily != AddressFamily.InterNetworkV6);
        }

        query = preference switch
        {
            AddressFamilyPreference.PreferIPv4 =>
                query.OrderBy(static address => address.AddressFamily == AddressFamily.InterNetwork ? 0 : 1),
            AddressFamilyPreference.PreferIPv6 =>
                query.OrderBy(static address => address.AddressFamily == AddressFamily.InterNetworkV6 ? 0 : 1),
            _ => query,
        };

        return query.Distinct().ToList();
    }
}
