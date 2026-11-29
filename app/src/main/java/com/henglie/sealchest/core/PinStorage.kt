package com.henglie.sealchest.core

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import java.io.Closeable
import java.security.MessageDigest
import java.security.SecureRandom

enum class PinState { NOT_SET, SET, UNAVAILABLE }

/** Validates the existing encrypted preference schema; never treats IO/crypto failure as no PIN. */
internal class PinStorage(
    private val open: (Context) -> SharedPreferences,
    private val derive: (ByteArray, ByteArray) -> ByteArray,
) {
    class Failure(cause: Exception? = null) : IllegalStateException("PIN storage is unavailable", cause)

    // SharedPreferences.commit(false) can still update its in-process cache.
    // Quarantine this process after a failed write instead of trusting that cache.
    private var writeFailed = false

    private class Credential(val salt: ByteArray, val hash: ByteArray) : Closeable {
        override fun close() { salt.fill(0); hash.fill(0) }
    }

    @Synchronized
    fun state(context: Context): PinState = try {
        checked {
            read(open(context))?.use { PinState.SET } ?: PinState.NOT_SET
        }
    } catch (_: Failure) {
        PinState.UNAVAILABLE
    }

    @Synchronized
    fun set(context: Context, pin: String) = checked {
        require(pin.isNotEmpty())
        val preferences = open(context)
        read(preferences)?.close() // Invalid existing state must be recovered, never overwritten silently.
        val password = pin.toByteArray(Charsets.UTF_8)
        val salt = ByteArray(16)
        var hash: ByteArray? = null
        try {
            SecureRandom().nextBytes(salt)
            hash = derive(password, salt)
            check(hash.size == 32)
            persist(preferences.edit()
                .putString("pin_hash", Base64.encodeToString(hash, Base64.NO_WRAP))
                .putString("pin_salt", Base64.encodeToString(salt, Base64.NO_WRAP))
                .putBoolean("pin_set", true))
        } finally {
            password.fill(0)
            salt.fill(0)
            hash?.fill(0)
        }
    }

    @Synchronized
    fun verify(context: Context, pin: String): Boolean = checked {
        val credential = read(open(context)) ?: return@checked false
        credential.use {
            val password = pin.toByteArray(Charsets.UTF_8)
            var candidate: ByteArray? = null
            try {
                candidate = derive(password, credential.salt)
                MessageDigest.isEqual(candidate, credential.hash)
            } finally {
                password.fill(0)
                candidate?.fill(0)
            }
        }
    }

    @Synchronized
    fun clear(context: Context) = checked {
        val preferences = open(context)
        read(preferences)?.close()
        persist(preferences.edit().remove("pin_hash").remove("pin_salt").remove("pin_set"))
    }

    private fun read(preferences: SharedPreferences): Credential? {
        val configured = preferences.getBoolean("pin_set", false)
        if (!configured) {
            check(!preferences.contains("pin_hash") && !preferences.contains("pin_salt"))
            return null
        }
        var salt: ByteArray? = null
        var hash: ByteArray? = null
        try {
            salt = Base64.decode(requireNotNull(preferences.getString("pin_salt", null)), Base64.DEFAULT)
            hash = Base64.decode(requireNotNull(preferences.getString("pin_hash", null)), Base64.DEFAULT)
            check(salt.size == 16 && hash.size == 32)
            return Credential(salt, hash)
        } catch (failure: Exception) {
            salt?.fill(0)
            hash?.fill(0)
            throw failure
        }
    }

    private fun persist(editor: SharedPreferences.Editor) {
        try {
            if (!editor.commit()) throw Failure()
        } catch (failure: Exception) {
            writeFailed = true
            throw Failure(failure)
        }
    }

    private fun <T> checked(operation: () -> T): T {
        if (writeFailed) throw Failure()
        return try { operation() } catch (failure: Failure) {
            throw failure
        } catch (failure: Exception) {
            throw Failure(failure)
        }
    }
}
