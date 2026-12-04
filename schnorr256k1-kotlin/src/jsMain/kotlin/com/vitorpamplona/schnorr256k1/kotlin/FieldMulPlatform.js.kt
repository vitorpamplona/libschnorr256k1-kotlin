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
 * Kotlin/JS field multiply/square: the unfused path (mulWide + reduceWide), as on the JVM. The fused
 * path that wasmJs takes (FieldMulPlatform.wasmJs.kt) is slower here: on Node.js 22, sign took
 * 12.6-12.8 ms with it against 11.1-11.3 ms without, verify 17.6-19.1 ms against 16.8-17.0 ms.
 */
internal actual fun fieldMulReduce(
    out: Fe4,
    a: Fe4,
    b: Fe4,
    w: Wide8,
) {
    U256.mulWide(w, a, b)
    FieldP.reduceWide(out, w)
}

internal actual fun fieldSqrReduce(
    out: Fe4,
    a: Fe4,
    w: Wide8,
) {
    U256.sqrWide(w, a)
    FieldP.reduceWide(out, w)
}
