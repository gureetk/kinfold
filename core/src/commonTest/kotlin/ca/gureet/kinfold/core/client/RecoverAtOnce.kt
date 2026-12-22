// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind

/**
 * For tests: recovers with a kit's code in one step, as if the person agreed to every family it
 * opens. Unless the test is about the wait ([waits]), they also let the phone send at once
 * ([stopWaiting], PROTOCOL.md §10.4).
 */
suspend fun Client.Companion.recover(
    p: Primitives,
    transport: Transport,
    storage: Storage,
    kitCode: String,
    othersLost: Boolean,
    kind: DeviceKind = DeviceKind.PHONE,
    listener: ClientListener = ClientListener.NONE,
    waits: Boolean = false,
    adopted: suspend (Client) -> Unit = {},
): Recovered {
    val r = recover(p, transport, storage, lookIntoKit(p, transport, storage, kitCode), othersLost, kind = kind, listener = listener, adopted = adopted)
    if (!waits) for (id in r.circles) r.client.stopWaiting(id)
    return r
}
