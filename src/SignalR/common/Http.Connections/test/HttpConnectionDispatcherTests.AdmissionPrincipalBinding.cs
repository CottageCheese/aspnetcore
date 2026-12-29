// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.Buffers;
using System.IO;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http.Connections.Internal;
using Microsoft.AspNetCore.Internal;
using Microsoft.AspNetCore.InternalTesting;
using Microsoft.Extensions.Primitives;

namespace Microsoft.AspNetCore.Http.Connections.Tests;

public partial class HttpConnectionDispatcherTests
{
    // A Long Polling POST is admitted against the connection's principal before its body is published to the
    // application pipe. An authentication refresh that lands in that window replaces the cached connection
    // principal, so an invocation admitted under one principal can later be observed by a reader of the
    // application pipe (for example a Hub dispatcher) under the refreshed one. The admitting principal must
    // be preserved for the duration of body publication and dispatch of that already-admitted send.
    [Fact]
    public async Task LongPollingPostPreservesAdmittingPrincipalAcrossMidBodyPrincipalChange()
    {
        using (StartVerifiableLog())
        {
            var manager = CreateConnectionManager(LoggerFactory);
            var dispatcher = CreateDispatcher(manager, LoggerFactory);
            var options = new HttpConnectionDispatcherOptions();
            var connection = manager.CreateConnection(options, negotiateVersion: 1);
            connection.TransportType = HttpTransportType.LongPolling;

            var admittingUser = CreateAuthenticatedUserWithStableIdentity("admitting");
            connection.User = admittingUser;

            var bodyPublishSync = new SyncPoint();
            using var requestBody = new ControllableMemoryStream(bodyPublishSync);
            var payload = Encoding.UTF8.GetBytes("invocation-from-admitting-principal");
            requestBody.Write(payload, 0, payload.Length);
            requestBody.Seek(0, SeekOrigin.Begin);

            var context = new DefaultHttpContext();
            context.Request.Body = requestBody;
            context.Response.Body = new MemoryStream();
            context.Request.Path = "/foo";
            context.Request.Method = "POST";
            context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
            {
                ["id"] = connection.ConnectionToken,
                ["negotiateVersion"] = "1",
            });
            // The POST's carrier principal matches the connection's at admission, so the association check
            // passes before the body is published.
            context.User = admittingUser;

            var postTask = dispatcher.ExecuteAsync(context, options, _ => Task.CompletedTask);

            // Body copy is parked after the admission check and before the invocation bytes are published.
            await bodyPublishSync.WaitForSyncPoint().DefaultTimeout();

            // Simulate an authentication refresh that lands against the same connection and replaces the
            // cached principal while the admitted POST's body is still unpublished. This models the effect
            // of UpdateUserAsync completing between the admission check and body publication, without
            // depending on timing to coordinate the two.
            var refreshedUser = CreateAuthenticatedUserWithStableIdentity("refreshed");
            connection.User = refreshedUser;

            // Release the body so the invocation bytes are published to the application pipe.
            bodyPublishSync.Continue();
            await postTask.DefaultTimeout();
            Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);

            // Drain the published body and observe the principal that a reader of the application pipe
            // would use to authorize the admitted invocation.
            var readResult = await connection.Transport.Input.ReadAsync().AsTask().DefaultTimeout();
            try
            {
                Assert.False(readResult.Buffer.IsEmpty, "the admitted POST did not publish its body to the application pipe.");
                Assert.Equal(payload, readResult.Buffer.ToArray());

                // The reader must see the principal that admitted the POST, not the refreshed one. This is
                // the semantic the admission-principal binding has to preserve, whether the fix snapshots
                // the admitting principal per send or serializes refresh with pending sends.
                var observed = connection.Features.Get<IConnectionUserFeature>()?.User;
                Assert.Same(admittingUser, observed);
            }
            finally
            {
                connection.Transport.Input.AdvanceTo(readResult.Buffer.End);
            }

            await connection.DisposeAsync().DefaultTimeout();
        }
    }
}
