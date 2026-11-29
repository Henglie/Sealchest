package com.henglie.sealchest.core

import android.content.Context
import android.net.Uri
import com.henglie.sealchest.R
import com.henglie.sealchest.crypto.KeyfileBuffers
import java.io.Closeable
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Reject the complete operation if any selected keyfile is missing, empty or unreadable. */
class KeyfileAccess(private val context: Context) : Closeable {
    private val buffers = KeyfileBuffers()
    fun read(uris: List<Uri>): List<ByteArray> = try {
        buffers.readAll(uris) { context.contentResolver.openInputStream(it) }
    } catch (failure: KeyfileBuffers.ReadFailure) {
        throw IOException(context.getString(R.string.keyfile_read_failed, failure.index + 1), failure)
    }
    override fun close() = buffers.close()
}

/** Keeps password/keyfile cleanup outside the cancellable IO dispatch boundary. */
suspend fun <T> credentialOperation(
    context: Context,
    vararg passwords: ByteArray,
    operation: (KeyfileAccess) -> T,
): Result<T> = try {
    withContext(Dispatchers.IO) {
        try {
            Result.success(KeyfileAccess(context).use(operation))
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            Result.failure(failure)
        }
    }
} finally {
    passwords.forEach { it.fill(0) }
}
