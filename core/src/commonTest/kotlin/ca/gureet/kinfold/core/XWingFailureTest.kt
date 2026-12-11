// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.crypto.Crypto
import ca.gureet.kinfold.core.crypto.HpkeKey
import ca.gureet.kinfold.core.crypto.HpkeSealed
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.XWing
import ca.gureet.kinfold.core.crypto.XWingKeyPair
import ca.gureet.kinfold.core.crypto.XWingSelfTest
import ca.gureet.kinfold.core.wire.hexBytes
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/**
 * What the self-test of PROTOCOL.md §4.4 makes of a platform whose X-Wing fails, and what a
 * device does about it: any failure, an error as much as an exception, leaves it classical, and
 * only a cancelled coroutine is let through.
 */
class XWingFailureTest {
    private val crypto = platformCrypto()
    private val known = XWingKeyPair(hexBytes(XWingSelfTest.SEED), hexBytes(XWingSelfTest.PUB))

    /** Whether the platform's X-Wing, if it has one, passes the self-test that decides what a link response is sealed with. */
    @Test
    fun readyOnlyWhereTheSelfTestPasses() = sync {
        val p = Primitives(crypto)
        assertEquals(p.hasXWing, p.xwingReady())
        assertEquals(p.xwingReady(), p.xwingReady(), "decided once")
        assertFalse(Primitives(BrokenXWing(crypto, null)).xwingReady(), "no X-Wing")
    }

    @Test
    fun anyFailureLeavesTheDeviceClassical() = sync {
        val failures = listOf<() -> Throwable>(
            { IllegalStateException("an exception") },
            { RuntimeException("an unchecked one") },
            { Error("an error, such as a class the platform lacks") },
        )
        for (failure in failures) {
            val what = failure().message
            // Every call throws.
            val throwing = BrokenXWing(
                crypto,
                object : XWing {
                    override suspend fun generate(): XWingKeyPair = throw failure()

                    override suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey = throw failure()

                    override suspend fun seal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed = throw failure()
                },
            )
            assertFalse(XWingSelfTest.passes(throwing, known), what)
            assertFalse(Primitives(throwing).xwingReady(), what)
            // The known answer opens, and then the first seal throws, as on a platform that lacks a class that sealing needs.
            val sealFails = BrokenXWing(crypto, xwingThatAnswers(opens = ::isKnownInfo, sealing = { throw failure() }))
            assertFalse(XWingSelfTest.passes(sealFails, known), what)
            assertFalse(Primitives(sealFails).xwingReady(), what)
        }
    }

    /** A platform whose X-Wing throws when first asked for, as a probe that fails with an error does: classical too. */
    @Test
    fun aPlatformThatThrowsWhenAskedForItsXWingIsClassical() = sync {
        for (failure in listOf<() -> Throwable>({ IllegalStateException("an exception") }, { AssertionError("an error") })) {
            val throwing = object : Crypto by crypto {
                override val xwing: XWing? get() = throw failure()
            }
            assertFalse(XWingSelfTest.passes(throwing, known), failure().message)
            assertFalse(Primitives(throwing).xwingReady(), failure().message)
        }
    }

    /** What the self-test is for: an X-Wing that follows another version, and one that ignores `info`. */
    @Test
    fun theKnownAnswerMustOpenUnderItsInfoAndNoOther() = sync {
        val sealing = { throw IllegalStateException("never reached") }
        assertFalse(XWingSelfTest.passes(BrokenXWing(crypto, xwingThatAnswers(opens = { false }, sealing = sealing)), known), "another version: nothing opens")
        assertFalse(XWingSelfTest.passes(BrokenXWing(crypto, xwingThatAnswers(opens = { true }, sealing = sealing)), known), "ignores info: opens under any")
    }

    @Test
    fun cancellationIsNotAFailure() = sync {
        val cancel = { throw CancellationException("cancelled") }
        // Cancelled while the key is made, and while the first seal runs.
        for (x in listOf(xwingThatAnswers(opens = ::isKnownInfo, sealing = cancel, keyFails = cancel), xwingThatAnswers(opens = ::isKnownInfo, sealing = cancel))) {
            val cancelling = BrokenXWing(crypto, x)
            assertFailsWith<CancellationException> { XWingSelfTest.passes(cancelling, known) }
            assertFailsWith<CancellationException> { Primitives(cancelling).xwingReady() }
        }
    }

    private fun isKnownInfo(info: ByteArray): Boolean = info.contentEquals(hexBytes(XWingSelfTest.INFO))
}

/** [base] with [xwing] in place of its own: a platform whose X-Wing does what a test says. */
class BrokenXWing(base: Crypto, override val xwing: XWing?) : Crypto by base

/**
 * An X-Wing whose only key is the self-test's. That key opens to the self-test's secret under
 * every `info` for which [opens] says yes, and to nothing under any other; sealing is [sealing],
 * and [keyFails] runs first when a key is made.
 */
fun xwingThatAnswers(opens: (ByteArray) -> Boolean, sealing: () -> Nothing, keyFails: () -> Unit = {}): XWing = object : XWing {
    override suspend fun generate(): XWingKeyPair = XWingKeyPair(hexBytes(XWingSelfTest.SEED), hexBytes(XWingSelfTest.PUB))

    override suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey {
        keyFails()
        return object : HpkeKey {
            override val publicKey: ByteArray get() = hexBytes(XWingSelfTest.PUB)

            override suspend fun open(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? =
                if (opens(info)) hexBytes(XWingSelfTest.SECRET) else null
        }
    }

    override suspend fun seal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed = sealing()
}
