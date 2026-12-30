// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

#nullable enable

using System;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.Internal;
using Microsoft.AspNetCore.InternalTesting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json.Linq;
using Xunit;

namespace Microsoft.AspNetCore.SignalR.Tests;

public partial class HubConnectionHandlerTests
{
    private const string AdmissionBindingHubPath = "/admission-binding-hub";
    private const string AdmissionBindingGateHeader = "X-Test-Admission-Gate";
    private const string AdmissionBindingConnectionTokenHeader = "X-SignalR-Connection-Token";
    private const byte HubRecordSeparator = 0x1E;

    // A Long Polling POST is admitted against the connection's principal before its body is published to
    // the application pipe. If an authentication refresh lands in that window, the hub invocation parsed
    // out of the published body is dispatched under the refreshed principal — not the one the POST was
    // admitted under. The admitting principal has to be preserved for the duration of body publication
    // and the dispatch of that already-admitted send.
    [Fact]
    public async Task LongPollingHubInvocationIsDispatchedUnderAdmittingPrincipalAcrossMidBodyRefresh()
    {
        using (StartVerifiableLog())
        {
            var gate = new AdmissionBindingGate();
            var observer = new AdmissionBindingObserver();
            using var host = CreateAdmissionBindingHost(gate, observer, LoggerFactory);
            await host.StartAsync().DefaultTimeout();

            try
            {
                var url = host.Services.GetRequiredService<IServer>().Features
                    .Get<IServerAddressesFeature>()!.Addresses.Single();
                using var client = new HttpClient();

                var tokens = host.Services.GetRequiredService<AdmissionBindingTokens>();
                // Same stable NameIdentifier on both tokens so the dispatcher's refresh check accepts the
                // swap. The Name claim differs so we can tell which principal the hub was dispatched under.
                var admittingToken = tokens.Create(nameIdentifier: "alice", name: "alice-admitting");
                var refreshedToken = tokens.Create(nameIdentifier: "alice", name: "alice-refreshed");

                var connectionToken = await NegotiateAsync(client, url, admittingToken).DefaultTimeout();

                // The first Long Polling GET returns an empty 200 to signal the transport is established.
                // Subsequent polls block until there is something to deliver.
                using (var establishmentResponse = await PollAsync(client, url, connectionToken, admittingToken).DefaultTimeout())
                {
                    Assert.Equal(HttpStatusCode.OK, establishmentResponse.StatusCode);
                }

                // Next poll receives the hub handshake response once we POST the handshake frame.
                var handshakePoll = PollAsync(client, url, connectionToken, admittingToken);

                await SendHubFrameAsync(
                    client, url, connectionToken, admittingToken,
                    "{\"protocol\":\"json\",\"version\":1}",
                    gated: false).DefaultTimeout();

                using var handshakeResponse = await handshakePoll.DefaultTimeout();
                Assert.Equal(HttpStatusCode.OK, handshakeResponse.StatusCode);
                var handshakeFrame = await ReadFirstFrameAsync(handshakeResponse).DefaultTimeout();
                // Empty object = handshake accepted.
                Assert.Equal("{}", handshakeFrame);

                // Second poll will collect the invocation completion once dispatch runs.
                var invocationPoll = PollAsync(client, url, connectionToken, admittingToken);

                // Gated invocation POST: the body copy parks server-side between the admission check and
                // publication to the application pipe, so the refresh can land before any invocation bytes
                // reach the hub dispatcher.
                var invocationPost = SendHubFrameAsync(
                    client, url, connectionToken, admittingToken,
                    "{\"type\":1,\"invocationId\":\"1\",\"target\":\"" + nameof(AdmissionBindingHub.WhoAmI) + "\",\"arguments\":[]}",
                    gated: true);

                await gate.PostParked.DefaultTimeout();

                // Refresh via the public /refresh endpoint while the admitted POST's body is parked. The
                // refresh is launched in the background: with the fix in place, publication of the refresh
                // is drained against the pending admitted send and the response won't complete until the
                // body is released. The observer's RefreshValidated TCS gives the test a deterministic
                // checkpoint that the refresh has entered its validate-then-publish phase before we release.
                var refreshTask = RefreshAsync(client, url, connectionToken, refreshedToken);
                await observer.RefreshValidated.Task.DefaultTimeout();

                // Release the gated body so the invocation bytes are published, the pending-send drain
                // completes, and the refresh is free to publish the new principal.
                gate.Release();

                using var refreshResponse = await refreshTask.DefaultTimeout();
                Assert.Equal(HttpStatusCode.OK, refreshResponse.StatusCode);

                using var invocationPostResponse = await invocationPost.DefaultTimeout();
                Assert.Equal(HttpStatusCode.OK, invocationPostResponse.StatusCode);

                using var invocationPollResponse = await invocationPoll.DefaultTimeout();
                Assert.Equal(HttpStatusCode.OK, invocationPollResponse.StatusCode);

                var completionFrame = await ReadFirstFrameAsync(invocationPollResponse).DefaultTimeout();
                var completion = JObject.Parse(completionFrame);
                Assert.Equal(3, completion.Value<int>("type"));
                Assert.Equal("1", completion.Value<string>("invocationId"));

                // The reporter captured inside the hub method sees whatever identity the dispatcher bound
                // to HubCallerContext.User at invocation time. Without the admission-principal binding,
                // that identity is the refreshed one — which is the bug. With the fix it is the admitting
                // one, regardless of whether the fix snapshots the admitting principal per send or
                // serializes refresh with pending admitted sends.
                var observedName = await observer.InvocationUserName.Task.DefaultTimeout();
                Assert.Equal("alice-admitting", observedName);
                Assert.Equal("alice-admitting", completion.Value<string>("result"));
            }
            finally
            {
                gate.Release();
                await host.StopAsync().DefaultTimeout();
            }
        }
    }

    private static async Task<string> NegotiateAsync(HttpClient client, string url, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{url}{AdmissionBindingHubPath}/negotiate?negotiateVersion=1");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request).DefaultTimeout();
        response.EnsureSuccessStatusCode();
        var body = JObject.Parse(await response.Content.ReadAsStringAsync());
        return body.Value<string>("connectionToken")!;
    }

    private static Task<HttpResponseMessage> PollAsync(HttpClient client, string url, string connectionToken, string token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, $"{url}{AdmissionBindingHubPath}?id={connectionToken}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client.SendAsync(request, HttpCompletionOption.ResponseContentRead);
    }

    private static Task<HttpResponseMessage> SendHubFrameAsync(
        HttpClient client,
        string url,
        string connectionToken,
        string token,
        string frameJson,
        bool gated)
    {
        var payload = new byte[Encoding.UTF8.GetByteCount(frameJson) + 1];
        var written = Encoding.UTF8.GetBytes(frameJson, payload);
        payload[written] = HubRecordSeparator;

        var request = new HttpRequestMessage(HttpMethod.Post, $"{url}{AdmissionBindingHubPath}?id={connectionToken}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Content = new ByteArrayContent(payload);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
        if (gated)
        {
            request.Headers.Add(AdmissionBindingGateHeader, "1");
        }
        return client.SendAsync(request, HttpCompletionOption.ResponseContentRead);
    }

    private static async Task<HttpResponseMessage> RefreshAsync(HttpClient client, string url, string connectionToken, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{url}{AdmissionBindingHubPath}/refresh");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add(AdmissionBindingConnectionTokenHeader, connectionToken);
        return await client.SendAsync(request);
    }

    private static async Task<string> ReadFirstFrameAsync(HttpResponseMessage response)
    {
        var bytes = await response.Content.ReadAsByteArrayAsync();
        var separator = Array.IndexOf(bytes, HubRecordSeparator);
        Assert.True(separator >= 0, "poll body did not contain a hub protocol frame.");
        return Encoding.UTF8.GetString(bytes, 0, separator);
    }

    private static IHost CreateAdmissionBindingHost(AdmissionBindingGate gate, AdmissionBindingObserver observer, ILoggerFactory loggerFactory)
    {
        return new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost
                    .UseKestrel()
                    .ConfigureLogging(o => o.AddProvider(new AdmissionBindingForwardingLoggerProvider(loggerFactory)))
                    .ConfigureServices(services =>
                    {
                        services.AddSingleton(gate);
                        services.AddSingleton(observer);
                        services.AddSingleton<AdmissionBindingTokens>();

                        services.AddSingleton<IDataProtectionProvider, EphemeralDataProtectionProvider>();
                        services.Configure<KeyManagementOptions>(o => o.XmlRepository = new EphemeralXmlRepository());

                        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
                            .AddJwtBearer(options =>
                            {
                                options.TokenValidationParameters = new TokenValidationParameters
                                {
                                    ValidateAudience = false,
                                    ValidateIssuer = false,
                                    ValidateActor = false,
                                    ValidateLifetime = true,
                                    IssuerSigningKey = AdmissionBindingTokens.SharedKey,
                                };
                            });
                        services.AddAuthorization();
                        services.AddConnections();
                        services.AddSignalR(o => o.EnableDetailedErrors = true);
                    })
                    .Configure(app =>
                    {
                        app.UseRouting();
                        app.UseAuthentication();
                        app.UseAuthorization();
                        app.Use(async (context, next) =>
                        {
                            if (HttpMethods.IsPost(context.Request.Method)
                                && context.Request.Headers.ContainsKey(AdmissionBindingGateHeader))
                            {
                                context.Request.Body = new GatedRequestStream(context.Request.Body, gate);
                            }
                            await next();
                        });
                        app.UseEndpoints(endpoints =>
                        {
                            endpoints.MapHub<AdmissionBindingHub>(AdmissionBindingHubPath, options =>
                            {
                                options.Transports = HttpTransportType.LongPolling;
                                options.EnableAuthenticationRefresh = true;
                                options.OnAuthenticationRefresh = ctx =>
                                {
                                    observer.RefreshValidated.TrySetResult();
                                    return Task.FromResult(true);
                                };
                                // Bounds the red-test failure mode so a mis-dispatched invocation never hangs
                                // on a poll waiting to carry its completion back.
                                options.LongPolling.PollTimeout = TimeSpan.FromSeconds(5);
                            });
                        });
                    })
                    .UseUrls("http://127.0.0.1:0");
            })
            .Build();
    }

    [Authorize]
    private sealed class AdmissionBindingHub : Hub
    {
        private readonly AdmissionBindingObserver _observer;

        public AdmissionBindingHub(AdmissionBindingObserver observer)
        {
            _observer = observer;
        }

        public string WhoAmI()
        {
            var name = Context.User?.Identity?.Name ?? string.Empty;
            _observer.InvocationUserName.TrySetResult(name);
            return name;
        }
    }

    private sealed class AdmissionBindingObserver
    {
        public TaskCompletionSource<string> InvocationUserName { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        // Signaled from the OnAuthenticationRefresh callback. Lets the test wait for the /refresh endpoint
        // to reach the validate-then-publish phase before releasing the gated body, so the race the test
        // is asserting against actually occurs regardless of whether the fix drains the publish phase.
        public TaskCompletionSource RefreshValidated { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class AdmissionBindingTokens
    {
        public static readonly SymmetricSecurityKey SharedKey =
            new(SHA256.HashData(Guid.NewGuid().ToByteArray()));

        private readonly JwtSecurityTokenHandler _handler = new();

        public string Create(string nameIdentifier, string name)
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, nameIdentifier),
                new Claim(ClaimTypes.Name, name),
                // Distinguishes otherwise-identical tokens so the dispatcher sees a genuinely changed principal.
                new Claim("jti", Guid.NewGuid().ToString()),
            };
            var token = new JwtSecurityToken(
                "SignalRTestServer",
                "SignalRTests",
                claims,
                expires: DateTime.UtcNow.AddMinutes(10),
                signingCredentials: new SigningCredentials(SharedKey, SecurityAlgorithms.HmacSha256));
            return _handler.WriteToken(token);
        }
    }

    private sealed class AdmissionBindingGate
    {
        private readonly SyncPoint _syncPoint = new();

        public Task PostParked => _syncPoint.WaitForSyncPoint();

        public Task WaitForReleaseAsync() => _syncPoint.WaitToContinue();

        public void Release() => _syncPoint.Continue();
    }

    // Wraps the Kestrel request body so the first read parks on the shared sync point. The dispatcher's
    // body copy at HttpConnectionDispatcher.ProcessSendAsync runs after the connection-association check,
    // which models the exact window between admission and publication without racing on timing.
    private sealed class GatedRequestStream : Stream
    {
        private readonly Stream _inner;
        private readonly AdmissionBindingGate _gate;
        private int _gated;

        public GatedRequestStream(Stream inner, AdmissionBindingGate gate)
        {
            _inner = inner;
            _gate = gate;
        }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Exchange(ref _gated, 1) == 0)
            {
                await _gate.WaitForReleaseAsync().ConfigureAwait(false);
            }
            return await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count)
            => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class AdmissionBindingForwardingLoggerProvider : ILoggerProvider
    {
        private readonly ILoggerFactory _loggerFactory;

        public AdmissionBindingForwardingLoggerProvider(ILoggerFactory loggerFactory)
        {
            _loggerFactory = loggerFactory;
        }

        public ILogger CreateLogger(string categoryName) => _loggerFactory.CreateLogger(categoryName);

        public void Dispose() { }
    }
}
