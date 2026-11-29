package com.henglie.sealchest.core

import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.henglie.sealchest.R
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.CancellationException
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class KeyfileAccessTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun ungrantedKeyfileAbortsCredentialOperationAndWipesPassword() = runBlocking {
        val password = byteArrayOf(1, 2, 3)
        var invoked = false
        val result = credentialOperation(app, password) {
            // Real provider in the separate test APK UID; this URI has never been granted.
            it.read(listOf(Uri.parse("content://com.henglie.sealchest.debug.test.entry/ungranted-keyfile.key")))
            invoked = true
        }
        assertFalse(invoked)
        assertTrue(result.isFailure)
        assertEquals(app.getString(R.string.keyfile_read_failed, 1), result.exceptionOrNull()?.message)
        assertArrayEquals(ByteArray(3), password)
    }

    @Test fun cancellationIsPropagatedAndWipesPassword() = runBlocking {
        val password = byteArrayOf(3, 2, 1)
        try {
            credentialOperation(app, password) { throw CancellationException("Test cancellation") }
            fail("Cancellation must not become an ordinary failure result")
        } catch (_: CancellationException) {
            assertArrayEquals(ByteArray(3), password)
        }
    }
}
