package com.henglie.sealchest.crypto

import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import org.junit.Assert.*
import org.junit.Test

class KeyfileBuffersTest {
    @Test fun readsOnlyTheFirstMebibyteWithoutReadingAhead() {
        var count = 0
        var closed = false
        val stream = object : InputStream() {
            override fun read(): Int {
                check(count < KeyfileMixer.KEYFILE_MAX_READ_LEN) { "Read past upstream limit" }
                return (count++ % 251)
            }
            override fun close() { closed = true }
        }
        var captured = byteArrayOf()
        KeyfileBuffers().use {
            captured = it.readAll(listOf(1)) { stream }.single()
            assertEquals(KeyfileMixer.KEYFILE_MAX_READ_LEN, count)
            assertArrayEquals(ByteArray(count) { (it % 251).toByte() }, captured)
            assertTrue(closed)
        }
        assertTrue(captured.all { it == 0.toByte() })
    }

    @Test fun failureInNewKeyfilesClearsOldSetAndPreventsOperation() {
        val buffers = KeyfileBuffers()
        val old = buffers.readAll(listOf(1)) { ByteArrayInputStream(byteArrayOf(9, 8)) }.single()
        var operationInvoked = false
        val failure = assertThrows(KeyfileBuffers.ReadFailure::class.java) {
            buffers.use {
                it.readAll(listOf(1, 2)) { source ->
                    if (source == 1) ByteArrayInputStream(byteArrayOf(7)) else throw IOException("Revoked")
                }
                operationInvoked = true
            }
        }
        assertEquals(1, failure.index)
        assertFalse(operationInvoked)
        assertArrayEquals(byteArrayOf(0, 0), old)
    }

    @Test fun noStreamAndEmptyStreamAreErrors() {
        assertThrows(KeyfileBuffers.ReadFailure::class.java) {
            KeyfileBuffers().use { it.readAll(listOf(1)) { null } }
        }
        assertThrows(KeyfileBuffers.ReadFailure::class.java) {
            KeyfileBuffers().use { it.readAll(listOf(1)) { ByteArrayInputStream(byteArrayOf()) } }
        }
    }

    @Test fun readFailureWipesScratchAndClosesStream() {
        var scratch: ByteArray? = null
        var closed = false
        val stream = object : InputStream() {
            override fun read() = throw IOException()
            override fun read(bytes: ByteArray, offset: Int, len: Int): Int {
                scratch = bytes
                bytes[offset] = 19
                throw IOException("Disconnected")
            }
            override fun close() { closed = true }
        }
        assertThrows(KeyfileBuffers.ReadFailure::class.java) {
            KeyfileBuffers().use { it.readAll(listOf(1)) { stream } }
        }
        assertTrue(closed)
        assertTrue(requireNotNull(scratch).all { it == 0.toByte() })
    }

    @Test fun closeFailureDoesNotReturnKeyMaterial() {
        val stream = object : ByteArrayInputStream(byteArrayOf(1)) {
            override fun close() { throw IOException("Failed close") }
        }
        assertThrows(KeyfileBuffers.ReadFailure::class.java) {
            KeyfileBuffers().use { it.readAll(listOf(1)) { stream } }
        }
    }

    @Test fun callbackFailureStillClearsAllPrefixes() {
        val captured = mutableListOf<ByteArray>()
        assertThrows(IOException::class.java) {
            KeyfileBuffers().use {
                captured += it.readAll(listOf(1, 2)) { source -> ByteArrayInputStream(byteArrayOf(source.toByte())) }
                throw IOException("Credential operation failed")
            }
        }
        assertEquals(2, captured.size)
        assertTrue(captured.all { bytes -> bytes.all { it == 0.toByte() } })
    }

    @Test fun noSelectedKeyfilesDoesNotOpenAnySource() {
        KeyfileBuffers().use {
            assertTrue(it.readAll(emptyList<Int>()) { error("Unexpected open") }.isEmpty())
        }
    }

    @Test fun zeroLengthReadMakesProgressWithoutSpinning() {
        var zero = true
        val stream = object : ByteArrayInputStream(byteArrayOf(4, 5)) {
            override fun read(buffer: ByteArray, offset: Int, len: Int): Int {
                if (zero) { zero = false; return 0 }
                return super.read(buffer, offset, len)
            }
        }
        KeyfileBuffers().use {
            assertArrayEquals(byteArrayOf(4, 5), it.readAll(listOf(1)) { stream }.single())
        }
    }
}
