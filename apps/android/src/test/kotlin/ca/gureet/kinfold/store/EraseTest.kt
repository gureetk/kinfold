// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.store

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class EraseTest {
    @Test
    fun anEraseCutShortIsKnownUntilNothingIsLeft() {
        val dir = Files.createTempDirectory("data").toFile()
        File(dir, "lib").mkdir()
        File(dir, "files/kinfold").mkdirs()
        File(dir, "files/kinfold/device").writeText("sealed")
        File(dir, "shared_prefs").mkdir()
        File(dir, "shared_prefs/kinfold.xml").writeText("settings")
        assertFalse(DataDirectory(dir).marked, "an app in use isn't half erased")

        DataDirectory(dir).mark()
        // The app goes down here. The next start sees the mark, with what was left.
        val next = DataDirectory(dir)
        assertTrue(next.marked)
        assertTrue(File(dir, "files/kinfold/device").exists())
        next.empty()
        assertEquals(listOf("lib"), dir.list()!!.toList(), "only the app's own code is left")
        assertFalse(DataDirectory(dir).marked, "the start after that erases nothing")
    }
}
