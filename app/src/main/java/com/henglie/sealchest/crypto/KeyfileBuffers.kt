package com.henglie.sealchest.crypto

import java.io.Closeable
import java.io.IOException
import java.io.InputStream

/** Owns all selected keyfile prefixes until the synchronous credential operation completes. */
class KeyfileBuffers : Closeable {
    class ReadFailure(val index: Int, cause: Exception) : IOException("Cannot read keyfile " + (index + 1), cause)
    private val owned = mutableListOf<ByteArray>()
    private var closed = false

    fun <T> readAll(sources: List<T>, open: (T) -> InputStream?): List<ByteArray> {
        check(!closed)
        val result = mutableListOf<ByteArray>()
        for ((index, source) in sources.withIndex()) {
            try {
                val bytes = readPrefix(open(source) ?: throw IOException("No readable stream"))
                owned += bytes
                result += bytes
            } catch (failure: Exception) {
                close()
                throw ReadFailure(index, failure)
            }
        }
        return result
    }

    private fun readPrefix(input: InputStream): ByteArray {
        val buffer = ByteArray(KeyfileMixer.KEYFILE_MAX_READ_LEN)
        try {
            var size = 0
            input.use {
                while (size < buffer.size) {
                    val count = it.read(buffer, size, minOf(64 * 1024, buffer.size - size))
                    if (count < 0) break
                    if (count == 0) {
                        val value = it.read()
                        if (value < 0) break
                        buffer[size++] = value.toByte()
                    } else {
                        size += count
                    }
                }
                // VeraCrypt KeyFileProcess rejects a zero-byte keyfile.
                if (size == 0) throw IOException("Empty keyfile")
            }
            return buffer.copyOf(size)
        } finally {
            buffer.fill(0)
        }
    }

    override fun close() {
        owned.forEach { it.fill(0) }
        owned.clear()
        closed = true
    }
}
