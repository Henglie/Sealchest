package com.henglie.sealchest.core

import android.content.Intent
import android.net.Uri
import androidx.core.content.IntentCompat

/** Only file URIs granted by another document provider are accepted. */
object ContainerIntents {
    data class Request(val id: Long, val uri: Uri, val grantFlags: Int)

    fun isOpenAction(intent: Intent): Boolean =
        intent.action == Intent.ACTION_VIEW || intent.action == Intent.ACTION_SEND

    fun fileUri(intent: Intent): Uri? {
        val uri = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data ?: singleClipUri(intent)
            Intent.ACTION_SEND -> IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                ?: singleClipUri(intent)
            else -> null
        }
        return uri?.takeIf { it.scheme == "content" && !it.authority.isNullOrBlank() }
    }

    private fun singleClipUri(intent: Intent): Uri? =
        intent.clipData?.takeIf { it.itemCount == 1 }?.getItemAt(0)?.uri

    fun picker(otherFileManager: Boolean): Intent =
        Intent(if (otherFileManager) Intent.ACTION_GET_CONTENT else Intent.ACTION_OPEN_DOCUMENT).apply {
            type = "*/*"
            addCategory(Intent.CATEGORY_OPENABLE)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            if (!otherFileManager) addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        }
}
