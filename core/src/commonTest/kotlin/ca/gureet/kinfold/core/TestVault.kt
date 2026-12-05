// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.core.client.IdentityUse
import ca.gureet.kinfold.core.client.IdentityVault
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Storage

/**
 * An [IdentityVault] for tests, standing in for a phone's hardware key: it seals by turning the
 * seed around behind a marker, notes each time the person would be asked ([opened]), and acts as
 * a cancelled check, or a phone without a lock, when told to.
 */
class TestVault : IdentityVault {
    val opened = ArrayList<IdentityUse>()

    /** Set to make [open] fail as the person's check would. */
    var refuse: IdentityLockedException.Why? = null

    /** False for a phone without a passcode or screen lock. */
    var canSeal = true

    /** How many more times [seal] works before the phone acts as one whose lock was just turned off. */
    var sealsLeft = Int.MAX_VALUE

    override fun seal(seed: ByteArray): ByteArray? = if (canSeal && sealsLeft-- > 0) byteArrayOf(MARK) + seed.reversedArray() else null

    override suspend fun open(sealed: ByteArray, use: IdentityUse): ByteArray {
        refuse?.let { throw IdentityLockedException(it) }
        check(sealed[0] == MARK) { "not sealed by this vault" }
        opened.add(use)
        return sealed.copyOfRange(1, sealed.size).reversedArray()
    }

    private companion object {
        const val MARK: Byte = 0x5A
    }
}

/** A [MemoryStorage] whose identity key [vault] seals. */
class VaultStorage(override val identityVault: TestVault = TestVault()) : Storage by MemoryStorage()
