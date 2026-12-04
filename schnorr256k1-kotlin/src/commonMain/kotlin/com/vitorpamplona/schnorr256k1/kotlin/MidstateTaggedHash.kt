/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.schnorr256k1.kotlin

/**
 * [TaggedHash] on Kotlin/Native, Kotlin/JS and Kotlin/Wasm, whose SHA-256 is pure Kotlin
 * ([Sha256Kotlin]): it starts from the state after the tag prefix, so each call compresses one
 * 64-byte block fewer. TaggedHashTest checks it against plain SHA-256 at every length from 64 to
 * 330 bytes, on every platform.
 */
internal class MidstateTaggedHash(
    prefix: ByteArray,
) {
    private val midstate = Sha256Kotlin.midstate(prefix)

    fun hashInto(
        out: ByteArray,
        buf: ByteArray,
        len: Int,
    ): ByteArray = Sha256Kotlin.hashIntoFrom(midstate, out, buf, len)
}
