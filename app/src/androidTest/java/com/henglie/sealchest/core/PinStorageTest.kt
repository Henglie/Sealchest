package com.henglie.sealchest.core

import android.content.SharedPreferences
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.IOException
import java.security.MessageDigest

@RunWith(AndroidJUnit4::class)
class PinStorageTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var prefs: SharedPreferences
    private fun storage(open: () -> SharedPreferences = { prefs }) =
        PinStorage({ open() }) { password, salt -> MessageDigest.getInstance("SHA-256").digest(password + salt) }

    @Before fun setup() {
        prefs = app.getSharedPreferences("credential-storage-test-only", 0)
        assertTrue(prefs.edit().clear().commit())
    }
    @After fun cleanup() { assertTrue(prefs.edit().clear().commit()) }

    @Test fun normalSetVerifyAndClearAreConfirmed() {
        val store = storage()
        assertEquals(PinState.NOT_SET, store.state(app))
        store.set(app, "2418")
        assertEquals(PinState.SET, store.state(app))
        assertFalse(store.verify(app, "9999"))
        assertTrue(store.verify(app, "2418"))
        store.clear(app)
        assertEquals(PinState.NOT_SET, store.state(app))
    }

    @Test fun keyStoreOpenFailureNeverMeansNotSetAndCanRecover() {
        var failing = true
        val store = storage { if (failing) throw IOException("Keystore offline") else prefs }
        assertEquals(PinState.UNAVAILABLE, store.state(app))
        assertThrows(PinStorage.Failure::class.java) { store.verify(app, "2418") }
        assertThrows(PinStorage.Failure::class.java) { store.set(app, "2418") }
        failing = false
        assertEquals(PinState.NOT_SET, store.state(app))
    }

    @Test fun corruptedCredentialsBlockVerificationAndReplacement() {
        val store = storage()
        store.set(app, "2418")
        val hash = prefs.getString("pin_hash", null)
        prefs.edit().remove("pin_salt").commit()
        assertEquals(PinState.UNAVAILABLE, store.state(app))
        assertThrows(PinStorage.Failure::class.java) { store.verify(app, "2418") }
        assertThrows(PinStorage.Failure::class.java) { store.set(app, "new") }
        assertEquals(hash, prefs.getString("pin_hash", null))
    }

    @Test fun malformedAndPartialStatesAreUnavailable() {
        prefs.edit().putBoolean("pin_set", false).putString("pin_hash", "remaining").commit()
        assertEquals(PinState.UNAVAILABLE, storage().state(app))
        prefs.edit().clear().putBoolean("pin_set", true).putString("pin_salt", "bad")
            .putString("pin_hash", Base64.encodeToString(ByteArray(32), Base64.NO_WRAP)).commit()
        assertEquals(PinState.UNAVAILABLE, storage().state(app))
    }

    private fun failedWrites(): SharedPreferences = object : SharedPreferences by prefs {
        override fun edit(): SharedPreferences.Editor {
            val delegate = prefs.edit()
            return object : SharedPreferences.Editor by delegate {
                // Keep fluent calls on this wrapper.
                override fun putString(key: String?, value: String?): SharedPreferences.Editor { delegate.putString(key, value); return this }
                override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor { delegate.putBoolean(key, value); return this }
                override fun remove(key: String?): SharedPreferences.Editor { delegate.remove(key); return this }
                override fun commit(): Boolean { delegate.commit(); return false }
            }
        }
    }

    @Test fun failedClearCannotBypassGateViaUpdatedPreferenceCache() {
        storage().set(app, "2418")
        val store = storage { failedWrites() }
        assertThrows(PinStorage.Failure::class.java) { store.clear(app) }
        assertFalse(prefs.contains("pin_set")) // Model commit(false) with updated memory.
        assertEquals(PinState.UNAVAILABLE, store.state(app))
        assertThrows(PinStorage.Failure::class.java) { store.verify(app, "2418") }
    }

    @Test fun failedSetIsReportedAndQuarantined() {
        val store = storage { failedWrites() }
        assertThrows(PinStorage.Failure::class.java) { store.set(app, "2418") }
        assertEquals(PinState.UNAVAILABLE, store.state(app))
    }

    @Test fun successfulSetAndVerifyWipeDerivedAndInputArrays() {
        val seen = mutableListOf<ByteArray>()
        val store = PinStorage({ prefs }) { password, salt ->
            seen += password
            seen += salt
            MessageDigest.getInstance("SHA-256").digest(password + salt).also { seen += it }
        }
        store.set(app, "2418")
        assertTrue(seen.all { bytes -> bytes.all { it == 0.toByte() } })
        seen.clear()
        assertTrue(store.verify(app, "2418"))
        assertTrue(seen.all { bytes -> bytes.all { it == 0.toByte() } })
    }
}
