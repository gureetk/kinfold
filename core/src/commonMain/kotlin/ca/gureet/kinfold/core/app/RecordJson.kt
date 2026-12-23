// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes

// Reading and writing the values of the app's records and of payloads. A value that is missing, or
// of another kind than the one asked for, reads as null: a record leaves out what isn't set, and a
// payload holds whatever its sender put there.

internal val Json?.str: String? get() = (this as? Json.Str)?.value

internal val Json?.num: Long? get() = (this as? Json.Num)?.value

internal val Json?.int: Int? get() = num?.toInt()

/** An envelope's number, kept as text: it may be past what a number in JSON holds exactly. */
internal val Json?.ulong: ULong? get() = str?.toULongOrNull()

internal val Json?.bool: Boolean? get() = (this as? Json.Bool)?.value

internal val Json?.items: List<Json>? get() = (this as? Json.Arr)?.items

internal val Json?.fields: Map<String, Json>? get() = (this as? Json.Obj)?.fields

/** An ID or key, kept as [b64]. */
internal val Json?.bytes: Bytes? get() = str?.let { idOf(it) }

/** [b] as records, payloads and the log write an ID: base64url, without padding (PROTOCOL.md §2). */
internal fun b64(b: Bytes): String = Base64Url.encode(b.toByteArray())

/** The ID that [b64] wrote as [text], or null if [text] isn't one. */
internal fun idOf(text: String): Bytes? = Base64Url.decode(text)?.let { Bytes.of(it) }

/** A record of the fields that [build] sets. */
internal inline fun record(build: RecordFields.() -> Unit): Json.Obj = Json.Obj(RecordFields().apply(build).fields)

/** The fields of a [record]. One that is null isn't written, so that it reads as null again. */
internal class RecordFields {
    val fields = LinkedHashMap<String, Json>()

    infix fun String.set(v: Json?) {
        if (v != null) fields[this] = v
    }

    infix fun String.set(v: String?) = set(v?.let { Json.Str(it) })

    infix fun String.set(v: Long?) = set(v?.let { Json.Num(it) })

    infix fun String.set(v: Int?) = set(v?.toLong())

    infix fun String.set(v: ULong?) = set(v?.toString())

    infix fun String.set(v: Boolean?) = set(v?.let { Json.Bool(it) })

    infix fun String.set(v: Bytes?) = set(v?.let { b64(it) })
}

internal fun orNull(v: String?): Json = v?.let { Json.Str(it) } ?: Json.Null

internal fun orNull(v: Long?): Json = v?.let { Json.Num(it) } ?: Json.Null

internal fun orNull(v: Boolean?): Json = v?.let { Json.Bool(it) } ?: Json.Null

/** The text in this list, added to [to]. */
internal fun Json?.stringsInto(to: MutableCollection<String>) {
    items?.forEach { v -> v.str?.let { to.add(it) } }
}

/** The numbers of this object, put into [to] by their names. */
internal fun Json?.numbersInto(to: MutableMap<String, Long>) {
    fields?.forEach { (k, v) -> v.num?.let { to[k] = it } }
}

/** What [read] makes of each record in this list, added to [to], but for those it can't read. */
internal inline fun <T : Any> Json?.recordsInto(to: MutableCollection<T>, read: (Json.Obj) -> T?) {
    items?.forEach { v -> (v as? Json.Obj)?.let(read)?.let { to.add(it) } }
}

/** What [read] makes of each record in this object, put into [to] by their names, but for those it can't read. */
internal inline fun <T : Any> Json?.recordsInto(to: MutableMap<String, T>, read: (Json.Obj) -> T?) {
    fields?.forEach { (k, v) -> (v as? Json.Obj)?.let(read)?.let { to[k] = it } }
}

internal fun strings(v: Collection<String>): Json = Json.Arr(v.map { Json.Str(it) })

internal fun numbers(v: Map<String, Long>): Json = Json.Obj(v.mapValues { Json.Num(it.value) })
