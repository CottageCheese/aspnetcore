// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.Buffers;
using System.IO;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Http.Connections.Internal;
using Microsoft.AspNetCore.Internal;
using Microsoft.AspNetCore.InternalTesting;
using Microsoft.Extensions.Primitives;

namespace Microsoft.AspNetCore.Http.Connections.Tests;

public partial class HttpConnectionDispatcherTests
{
    // A Long Polling POST is admitted against the connection's principal before its body is published to the
    // application pipe. A concurrent refresh must not swap the principal until the admitted send finishes
    // publishing, otherwise the invocation bytes reach the reader under the wrong identity.
    [Fact]
    public async Task LongPollingPostPublicationCompletesBeforeConcurrentAuthenticationRefreshSwapsPrincipal()
    {
        using (StartVerifiableLog())
        {
            var manager = CreateConnectionManager(LoggerFactory);
            var dispatcher = CreateDispatcher(manager, LoggerFactory);
            var options = new HttpConnectionDispatcherOptions
            {
                EnableAuthenticationRefresh = true,
            };
            var connection = manager.CreateConnection(options, negotiateVersion: 1);
            connection.TransportType = HttpTransportType.LongPolling;

            // Same NameIdentifier so IsUserRefreshAcceptedByDefault accepts the swap; distinct instances so
            // the test can tell which principal was in place when the body published.
            var admittingUser = CreateAuthenticatedUserWithStableIdentity("alice");
            connection.User = admittingUser;
            connection.AuthenticationExpiration = DateTimeOffset.UtcNow.AddMinutes(1);

            var bodyPublishSync = new SyncPoint();
            using var requestBody = new ControllableMemoryStream(bodyPublishSync);
            var payload = Encoding.UTF8.GetBytes("invocation-from-admitting-principal");
            requestBody.Write(payload, 0, payload.Length);
            requestBody.Seek(0, SeekOrigin.Begin);

            var context = BuildSendContext(connection, requestBody, admittingUser);
            var postTask = dispatcher.ExecuteAsync(context, options, _ => Task.CompletedTask);

            // Park the body copy after admission, before publication.
            await bodyPublishSync.WaitForSyncPoint().DefaultTimeout();

            // UpdateUserAsync models the path the public /refresh endpoint takes.
            var refreshedUser = CreateAuthenticatedUserWithStableIdentity("alice");
            var refreshTask = connection.UpdateUserAsync(
                refreshedUser,
                DateTimeOffset.UtcNow.AddMinutes(30),
                new DefaultHttpContext());

            await AssertRemainsIncompleteAsync(
                refreshTask,
                "refresh completed before the admitted POST's body was published.");
            Assert.Same(admittingUser, connection.User);

            // Release the body; the drain signals and the refresh is free to publish.
            bodyPublishSync.Continue();
            await postTask.DefaultTimeout();
            Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);

            var refreshResult = await refreshTask.DefaultTimeout();
            Assert.Equal(HttpConnectionContext.UserUpdateResult.Updated, refreshResult);
            Assert.Same(refreshedUser, connection.User);

            // Confirm the admitted POST really did publish its invocation bytes.
            var readResult = await connection.Transport.Input.ReadAsync().AsTask().DefaultTimeout();
            try
            {
                Assert.False(readResult.Buffer.IsEmpty, "admitted POST did not publish its body.");
                Assert.Equal(payload, BuffersExtensions.ToArray(readResult.Buffer));
            }
            finally
            {
                connection.Transport.Input.AdvanceTo(readResult.Buffer.End);
            }

            await connection.DisposeAsync().DefaultTimeout();
        }
    }

    // Every admitted send must drain before the refresh publishes. A regression that drains on the first
    // release would let the refresh swap the principal while a second admitted POST is still unpublished.
    [Fact]
    public async Task ConcurrentAuthenticationRefreshWaitsForEveryPendingAdmittedSendToDrain()
    {
        using (StartVerifiableLog())
        {
            var manager = CreateConnectionManager(LoggerFactory);
            var dispatcher = CreateDispatcher(manager, LoggerFactory);
            var options = new HttpConnectionDispatcherOptions
            {
                EnableAuthenticationRefresh = true,
            };
            var connection = manager.CreateConnection(options, negotiateVersion: 1);
            connection.TransportType = HttpTransportType.LongPolling;

            var admittingUser = CreateAuthenticatedUserWithStableIdentity("alice");
            connection.User = admittingUser;
            connection.AuthenticationExpiration = DateTimeOffset.UtcNow.AddMinutes(1);

            // POSTs serialize behind WriteLock; the second parks waiting for the lock, but its admission
            // already counted it as pending so the refresh must wait for both.
            var firstSync = new SyncPoint();
            using var firstBody = new ControllableMemoryStream(firstSync);
            var firstPayload = Encoding.UTF8.GetBytes("first-invocation");
            firstBody.Write(firstPayload, 0, firstPayload.Length);
            firstBody.Seek(0, SeekOrigin.Begin);
            var firstContext = BuildSendContext(connection, firstBody, admittingUser);
            var firstPostTask = dispatcher.ExecuteAsync(firstContext, options, _ => Task.CompletedTask);
            await firstSync.WaitForSyncPoint().DefaultTimeout();

            var secondSync = new SyncPoint();
            using var secondBody = new ControllableMemoryStream(secondSync);
            var secondPayload = Encoding.UTF8.GetBytes("second-invocation");
            secondBody.Write(secondPayload, 0, secondPayload.Length);
            secondBody.Seek(0, SeekOrigin.Begin);
            var secondContext = BuildSendContext(connection, secondBody, admittingUser);
            var secondPostTask = dispatcher.ExecuteAsync(secondContext, options, _ => Task.CompletedTask);

            var refreshedUser = CreateAuthenticatedUserWithStableIdentity("alice");
            var refreshTask = connection.UpdateUserAsync(
                refreshedUser,
                DateTimeOffset.UtcNow.AddMinutes(30),
                new DefaultHttpContext());

            await AssertRemainsIncompleteAsync(refreshTask, "refresh completed while two POSTs were pending.");
            Assert.Same(admittingUser, connection.User);

            // Release the first; refresh must still wait for the second.
            firstSync.Continue();
            await firstPostTask.DefaultTimeout();
            await secondSync.WaitForSyncPoint().DefaultTimeout();

            await AssertRemainsIncompleteAsync(refreshTask, "refresh completed after only the first POST drained.");
            Assert.Same(admittingUser, connection.User);

            // Release the second; refresh now drains and the principal flips.
            secondSync.Continue();
            await secondPostTask.DefaultTimeout();

            var refreshResult = await refreshTask.DefaultTimeout();
            Assert.Equal(HttpConnectionContext.UserUpdateResult.Updated, refreshResult);
            Assert.Same(refreshedUser, connection.User);

            await connection.DisposeAsync().DefaultTimeout();
        }
    }

    // Fast path: with no pending sends UpdateUserAsync publishes without parking on the drain.
    [Fact]
    public async Task AuthenticationRefreshWithNoPendingAdmittedSendsPublishesWithoutParking()
    {
        using (StartVerifiableLog())
        {
            var manager = CreateConnectionManager(LoggerFactory);
            var options = new HttpConnectionDispatcherOptions
            {
                EnableAuthenticationRefresh = true,
            };
            var connection = manager.CreateConnection(options, negotiateVersion: 1);
            connection.TransportType = HttpTransportType.LongPolling;

            var originalUser = CreateAuthenticatedUserWithStableIdentity("alice");
            connection.User = originalUser;
            connection.AuthenticationExpiration = DateTimeOffset.UtcNow.AddMinutes(1);

            var refreshedUser = CreateAuthenticatedUserWithStableIdentity("alice");
            var refreshResult = await connection.UpdateUserAsync(
                refreshedUser,
                DateTimeOffset.UtcNow.AddMinutes(30),
                new DefaultHttpContext()).DefaultTimeout();

            Assert.Equal(HttpConnectionContext.UserUpdateResult.Updated, refreshResult);
            Assert.Same(refreshedUser, connection.User);

            await connection.DisposeAsync().DefaultTimeout();
        }
    }

    private static DefaultHttpContext BuildSendContext(
        HttpConnectionContext connection,
        Stream requestBody,
        ClaimsPrincipal user)
    {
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
        context.User = user;
        return context;
    }

    // Yields and waits briefly so a drain-blocked task can reach its park point. A regression that lets the
    // task complete early surfaces here.
    private static async Task AssertRemainsIncompleteAsync(Task task, string message)
    {
        for (var i = 0; i < 20; i++)
        {
            await Task.Yield();
        }
        await Task.Delay(50);
        Assert.False(task.IsCompleted, message);
    }
}
