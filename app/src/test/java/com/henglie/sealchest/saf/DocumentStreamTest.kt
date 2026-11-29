package com.henglie.sealchest.saf

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class DocumentStreamTest {
    @Test fun copiesPartialReadsExactlyAndWipesChunks() {
        val expected = ByteArray(150_123) { (it % 251).toByte() }
        val output = ByteArrayOutputStream()
        val chunks = mutableListOf<ByteArray>()
        copyDocumentContent(expected.size.toLong(), output, {}) { offset, count ->
            expected.copyOfRange(offset.toInt(), minOf(expected.size, offset.toInt() + minOf(count, 997)))
                .also { chunks += it }
        }
        assertArrayEquals(expected, output.toByteArray())
        assertTrue(chunks.all { chunk -> chunk.all { it == 0.toByte() } })
    }

    @Test fun prematureEofIsAnError() {
        val output = ByteArrayOutputStream()
        assertThrows(EOFException::class.java) {
            copyDocumentContent(10, output, {}) { offset, _ ->
                if (offset == 0L) byteArrayOf(1, 2, 3) else byteArrayOf()
            }
        }
        assertEquals(3, output.size())
    }

    @Test fun cancellationStopsBeforeAnotherRead() {
        var cancelled = false
        var reads = 0
        assertThrows(IOException::class.java) {
            copyDocumentContent(10, ByteArrayOutputStream(), {
                if (cancelled) throw IOException("Cancelled")
            }) { _, _ ->
                reads++
                cancelled = true
                byteArrayOf(1)
            }
        }
        assertEquals(1, reads)
    }

    @Test fun changedMountPropagatesFailure() {
        assertThrows(IOException::class.java) {
            copyDocumentContent(10, ByteArrayOutputStream(), {}) { _, _ ->
                throw IOException("Mount closed")
            }
        }
    }

    @Test fun writeFailureStillWipesPlaintext() {
        val bytes = byteArrayOf(1, 2, 3)
        val output = object : java.io.OutputStream() {
            override fun write(value: Int) { throw IOException("Receiver closed") }
        }
        assertThrows(IOException::class.java) {
            copyDocumentContent(3, output, {}) { _, _ -> bytes }
        }
        assertArrayEquals(ByteArray(3), bytes)
    }

    @Test fun oversizedChunkCannotExposeExtraBytes() {
        val bytes = byteArrayOf(1, 2)
        val output = ByteArrayOutputStream()
        assertThrows(IOException::class.java) {
            copyDocumentContent(1, output, {}) { _, _ -> bytes }
        }
        assertEquals(0, output.size())
        assertArrayEquals(ByteArray(2), bytes)
    }
}
