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
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals

/**
 * The pure-Kotlin SHA-256 that Kotlin/Native, Kotlin/JS and Kotlin/Wasm run, against the JDK's
 * (and on a device, Android's) MessageDigest, at every length that pads within a block, needs a
 * second one, or fills whole blocks.
 */
class Sha256KotlinReferenceTest {
    private fun reference(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data)

    @Test
    fun matchesMessageDigestAtEveryLength() {
        val r = Random(0x5A3)
        for (len in 0..330) {
            val buf = r.nextBytes(len) + r.nextBytes(5)
            assertContentEquals(reference(buf.copyOf(len)), Sha256Kotlin.hashInto(ByteArray(32), buf, len), "length $len")
        }
    }

    @Test
    fun midstateMatchesMessageDigestAtEveryLength() {
        val r = Random(0x5A4)
        val prefix = r.nextBytes(64)
        val hash = MidstateTaggedHash(prefix)
        for (len in 64..330) {
            val buf = prefix + r.nextBytes(len - 64) + r.nextBytes(5)
            assertContentEquals(reference(buf.copyOf(len)), hash.hashInto(ByteArray(32), buf, len), "length $len")
        }
    }
}
