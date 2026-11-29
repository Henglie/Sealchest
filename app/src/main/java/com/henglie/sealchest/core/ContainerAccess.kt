package com.henglie.sealchest.core

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.henglie.sealchest.R
import java.io.FileNotFoundException
import java.io.IOException

/** Probes capabilities without writing, truncating or copying the encrypted container. */
object ContainerAccess {
    data class Selection(
        val uri: Uri,
        val name: String,
        val writable: Boolean,
        val temporary: Boolean,
    )

    class StreamOnly : IOException()
    class InvalidSource : IOException()

    fun inspect(context: Context, uri: Uri, offeredFlags: Int): Selection {
        if (uri.scheme != "content" || uri.authority.isNullOrBlank() ||
            uri.authority == context.packageName + ".documents" ||
            uri.authority == context.packageName + ".fileprovider") {
            throw InvalidSource()
        }
        val resolver = context.contentResolver
        resolver.openFileDescriptor(uri, "r")?.use { descriptor ->
            requireSeekable(descriptor)
            if (descriptor.statSize in 0L..511L) throw InvalidSource()
        } ?: throw FileNotFoundException()

        // Persistability and current write access are independent. "rw" never truncates.
        val writable = try {
            resolver.openFileDescriptor(uri, "rw")?.use { requireSeekable(it); true } ?: false
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        } catch (_: UnsupportedOperationException) {
            false
        } catch (_: IllegalArgumentException) {
            // Some file providers reject unsupported modes with this exception.
            false
        }

        if (offeredFlags and Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION != 0) {
            for (mode in listOf(Intent.FLAG_GRANT_READ_URI_PERMISSION, Intent.FLAG_GRANT_WRITE_URI_PERMISSION)) {
                if (offeredFlags and mode != 0 && (mode != Intent.FLAG_GRANT_WRITE_URI_PERMISSION || writable)) {
                    runCatching { resolver.takePersistableUriPermission(uri, mode) }
                }
            }
        }
        val retained = runCatching { resolver.persistedUriPermissions.firstOrNull { it.uri == uri } }.getOrNull()
        val temporary = retained?.isReadPermission != true || (writable && retained?.isWritePermission != true)
        val name = runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
        }.getOrNull()?.takeIf { it.isNotBlank() } ?: uri.lastPathSegment.orEmpty().ifBlank {
            context.getString(R.string.mount_default_container)
        }
        return Selection(uri, name.take(255), writable, temporary)
    }

    private fun requireSeekable(descriptor: ParcelFileDescriptor) {
        try {
            Os.lseek(descriptor.fileDescriptor, 0L, OsConstants.SEEK_SET)
        } catch (error: ErrnoException) {
            if (error.errno == OsConstants.ESPIPE) throw StreamOnly()
            throw IOException(error)
        }
    }
}
