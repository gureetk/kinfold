// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.JdkTransport
import ca.gureet.kinfold.core.crypto.Crypto
import ca.gureet.kinfold.core.crypto.TinkCrypto
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.runBlocking
import org.junit.Assume
import java.io.File
import java.nio.file.Files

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
        admin = adminCommand()?.let { (bin, data) -> { args -> admin(bin, data, *args.toTypedArray()) } },
        backup = adminCommand()?.let { (bin, data) ->
            {
                // The server makes the file and won't write over one.
                val file = File(Files.createTempDirectory("kinfold-backup").toFile(), "backup.tar").path
                admin(bin, data, "backup", file)
                file
            }
        },
        restore = System.getProperty("kinfold.restore")?.takeIf { it.isNotEmpty() }?.let { script -> { file -> run(script, file) } },
    )
}

/** The server's command and its data directory, which `test-with-server.sh` names in `kinfold.bin` and `kinfold.data`. */
private fun adminCommand(): Pair<String, String>? {
    val bin = System.getProperty("kinfold.bin")?.takeIf { it.isNotEmpty() } ?: return null
    val data = System.getProperty("kinfold.data")?.takeIf { it.isNotEmpty() } ?: return null
    return bin to data
}

/** Runs one of the operator's commands on the test server's admin socket; what it printed. */
private fun admin(bin: String, data: String, vararg args: String): String = run(bin, *args, "--data", data)

/** Runs a command to its end; what it printed. */
private fun run(vararg command: String): String {
    val p = ProcessBuilder(*command).redirectErrorStream(true).start()
    val out = p.inputStream.bufferedReader().readText()
    check(p.waitFor() == 0) { "${command.joinToString(" ")}: $out" }
    return out
}

actual fun <T> blocking(block: suspend CoroutineScope.() -> T): T = runBlocking(block = block)

actual fun skip(why: String) = Assume.assumeTrue(why, false)
