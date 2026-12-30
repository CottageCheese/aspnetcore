// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

namespace Microsoft.AspNetCore.Connections.Features;

/// <summary>
/// A feature that lets the application layer notify the transport when it has finished dispatching
/// bytes that were accepted under an admitted send, so an authentication refresh can safely publish
/// a new principal without racing a concurrent dispatch.
/// </summary>
public interface IConnectionAdmittedDispatchFeature
{
    /// <summary>
    /// Registers that the application layer will drive <see cref="OnAdmittedDispatchComplete"/> once per
    /// admitted send. Transports without a registered dispatcher do not include hub-side draining when
    /// refreshing authentication, so no deadlock occurs when no application layer is attached.
    /// </summary>
    void RegisterHubAdmittedDispatch();

    /// <summary>
    /// Signals that one admitted-send worth of bytes has been dispatched. Transports that serialize
    /// authentication refresh with pending admitted work use this to extend the drain until the
    /// application has finished dispatching under the admitting principal.
    /// </summary>
    void OnAdmittedDispatchComplete();
}
