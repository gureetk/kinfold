// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.payload

/**
 * Text that someone else wrote, as the screens and alerts show it: a name, a note, a message. Left
 * out is what can't be seen and changes how the text around it reads: control characters, line and
 * paragraph separators, and the characters that turn or isolate the writing direction. A name with a
 * line break or a turned direction could otherwise put words of its own into the app's. Arabic and
 * Hebrew letters carry their direction themselves.
 */
object PlainText {
    /** The longest name of a person or a device that is shown, in characters. */
    const val MAX_NAME = 60

    /** The longest name a family can have, in bytes (PROTOCOL.md §5.5), and so in characters. */
    const val MAX_CIRCLE_NAME = 128

    /** [text] on one line, trimmed and at most [most] characters long; null if nothing is left. */
    fun line(text: String?, most: Int = MAX_NAME): String? = text?.filterNot { it.breaksLine || it.hides }?.cut(most)

    /** [text] with its line breaks, as `\n`, trimmed and at most [most] characters long; null if nothing is left. */
    fun lines(text: String?, most: Int): String? =
        text?.map { if (it == '\u2028' || it == '\u2029') '\n' else it }?.filterNot { it != '\n' && it.hides }?.joinToString("")?.cut(most)

    private val Char.breaksLine: Boolean get() = this == '\n' || this == '\u2028' || this == '\u2029'

    private val Char.hides: Boolean
        get() = isISOControl() || this == '\u061C' || this == '\u200E' || this == '\u200F' || this in '\u202A'..'\u202E' || this in '\u2066'..'\u2069'

    /** An emoji can be two characters: the cut leaves no half of one. */
    private fun String.cut(most: Int): String? {
        val s = trim().take(most)
        return (if (s.lastOrNull()?.isHighSurrogate() == true) s.dropLast(1) else s).trim().takeIf { it.isNotEmpty() }
    }
}
