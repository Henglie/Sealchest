package com.henglie.sealchest.core

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/**
 * PIN 锁管理器。Argon2id 派生 PIN 哈希存 EncryptedSharedPreferences。
 *
 * 对标 Arcanum：Argon2id(t=2, m=64MB, p=1)，PIN 不明文存储，只存哈希+盐。
 *
 * PIN 与容器密码独立——PIN 是 app 启动门禁，不参与容器解锁。
 * 容器解锁仍用各自的密码/keyfile。
 *
 * EncryptedSharedPreferences 用 AndroidKeyStore 托管的主密钥（AES256_GCM）加密整份
 * prefs 文件，密钥不入盘、不进代码。即使 root 抓盘也拿不到 PIN 哈希明文。
 */
object PinManager {
    private const val PREFS_NAME = "sealchest_pin"

    // Argon2id 参数（对标 Arcanum）
    private const val ARGON_ITERATIONS = 2
    private const val ARGON_MEMORY_KB = 65536 // 64 MB
    private const val ARGON_PARALLELISM = 1
    private const val ARGON_HASH_LEN = 32

    // The existing preference name, keys and Argon2id parameters remain unchanged.
    private val storage = PinStorage(::prefs, ::argon2id)

    private fun prefs(context: Context): android.content.SharedPreferences {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        return EncryptedSharedPreferences.create(
            context,
            PREFS_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    fun state(context: Context): PinState = storage.state(context)

    /** Compatibility helper: unknown storage state must never bypass the PIN gate. */
    fun isPinSet(context: Context): Boolean = state(context) != PinState.NOT_SET

    /** Writes synchronously; storage failure is reported instead of claiming success. */
    fun setPin(context: Context, pin: String) = storage.set(context, pin)

    fun verifyPin(context: Context, pin: String): Boolean = storage.verify(context, pin)

    fun clearPin(context: Context) = storage.clear(context)

    /** Argon2id 派生。用 [Argon2BytesGenerator] + ARGON2_id 参数。 */
    private fun argon2id(pin: ByteArray, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withMemoryAsKB(ARGON_MEMORY_KB)
            .withIterations(ARGON_ITERATIONS)
            .withParallelism(ARGON_PARALLELISM)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val output = ByteArray(ARGON_HASH_LEN)
        gen.generateBytes(pin, output, 0, ARGON_HASH_LEN)
        return output
    }
}
