// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.JdkTransport
import ca.gureet.kinfold.core.crypto.Crypto
import ca.gureet.kinfold.core.crypto.TinkCrypto
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.runBlocking
import org.junit.Assume
import java.io.File

/** spec/vectors/kinfold-v0.json, which the build names in the system property `kinfold.vectors`. */
private val vectorsFile: File by lazy { File(checkNotNull(System.getProperty("kinfold.vectors")) { "kinfold.vectors is not set" }) }

actual fun platformCrypto(): Crypto = TinkCrypto()

actual fun vectorsText(): String = vectorsFile.readText()

actual fun protocolText(): String = vectorsFile.parentFile.parentFile.resolve("PROTOCOL.md").readText()

actual fun testServer(): TestServer? {
    val url = System.getProperty("kinfold.server") ?: return null
    val code = System.getProperty("kinfold.setup") ?: return null
    val cert = System.getProperty("kinfold.cacert") ?: return null
    return TestServer(
        url,
        code,
        JdkTransport.trusting(File(cert).readBytes()),
        System.getProperty("kinfold.setup.spare")?.takeIf { it.isNotEmpty() },
        makeOperator = adminCommand()?.let { (bin, data) -> { account -> admin(bin, data, "operator", "add", account) } },
    )
}

/** The server's command and its data directory, which `test-with-server.sh` names in `kinfold.bin` and `kinfold.data`. */
private fun adminCommand(): Pair<String, String>? {
    val bin = System.getProperty("kinfold.bin")?.takeIf { it.isNotEmpty() } ?: return null
    val data = System.getProperty("kinfold.data")?.takeIf { it.isNotEmpty() } ?: return null
    return bin to data
}

/** Runs one of the operator's commands on the test server's admin socket. */
private fun admin(bin: String, data: String, vararg args: String) {
    val p = ProcessBuilder(bin, *args, "--data", data).redirectErrorStream(true).start()
    val out = p.inputStream.bufferedReader().readText()
    check(p.waitFor() == 0) { "kinfold ${args.joinToString(" ")}: $out" }
}

actual fun <T> blocking(block: suspend CoroutineScope.() -> T): T = runBlocking(block = block)

actual fun skip(why: String) = Assume.assumeTrue(why, false)
