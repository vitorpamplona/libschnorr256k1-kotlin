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

import java.security.MessageDigest

/**
 * The platform's SHA-256, one MessageDigest per thread: HotSpot compiles it to the CPU's SHA
 * instructions (SHA-NI, ARMv8 SHA2), well ahead of any Kotlin version.
 */
private val digest = ScratchLocal { MessageDigest.getInstance("SHA-256") }

internal actual fun sha256(data: ByteArray): ByteArray = digest.get().digest(data)

internal actual fun sha256Into(
    out: ByteArray,
    buf: ByteArray,
    len: Int,
): ByteArray {
    // Checked before update: a digest that throws after it keeps the bytes, and this thread's next
    // hash would start from them.
    require(len >= 0 && len <= buf.size && out.size >= 32)
    val md = digest.get()
    md.update(buf, 0, len)
    md.digest(out, 0, 32)
    return out
}
