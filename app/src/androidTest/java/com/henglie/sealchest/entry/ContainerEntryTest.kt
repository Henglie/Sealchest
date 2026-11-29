package com.henglie.sealchest.entry

import android.content.ClipData
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import com.henglie.sealchest.R
import com.henglie.sealchest.core.ContainerAccess
import com.henglie.sealchest.core.ContainerIntents
import com.henglie.sealchest.core.PinManager
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class ContainerEntryTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private var pinCreated = false

    @Before fun dedicatedTestInstallOnly() {
        assertFalse("Run on a dedicated emulator without a user PIN", PinManager.isPinSet(app))
        finishActivities()
    }

    @After fun cleanup() {
        finishActivities()
        if (pinCreated) PinManager.clearPin(app)
    }

    private fun finishActivities() = instrumentation.runOnMainSync {
        val monitor = ActivityLifecycleMonitorRegistry.getInstance()
        for (stage in listOf(Stage.RESUMED, Stage.STARTED, Stage.PAUSED, Stage.STOPPED)) {
            monitor.getActivitiesInStage(stage).toList().forEach { it.finish() }
        }
    }

    private fun send(name: String, action: String = Intent.ACTION_VIEW, write: Boolean = false,
                     read: Boolean = true, clipOnly: Boolean = false, noMime: Boolean = false) {
        val sender = Intent().setClassName(instrumentation.context.packageName, EntrySenderActivity::class.java.name)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .putExtra("name", name).putExtra("action", action).putExtra("write", write)
            .putExtra("read", read).putExtra("clipOnly", clipOnly).putExtra("noMime", noMime)
        instrumentation.context.startActivity(sender)
    }

    private fun allText(node: AccessibilityNodeInfo?): String {
        if (node == null) return ""
        return buildString {
            append(node.text ?: "")
            append(' ')
            append(node.contentDescription ?: "")
            for (i in 0 until node.childCount) append(allText(node.getChild(i)))
        }
    }

    private fun awaitText(value: String) {
        val deadline = SystemClock.uptimeMillis() + TimeUnit.SECONDS.toMillis(15)
        while (SystemClock.uptimeMillis() < deadline) {
            if (allText(instrumentation.uiAutomation.rootInActiveWindow).contains(value)) return
            SystemClock.sleep(100)
        }
        fail("Missing UI text: " + value + "; actual: " + allText(instrumentation.uiAutomation.rootInActiveWindow))
    }

    private fun uri(name: String) = Uri.parse("content://com.henglie.sealchest.debug.test.entry/" + name)

    @Test fun viewWithTemporaryReadWriteGrantSelectsWithoutPersistablePermission() {
        val name = "temporary-rw.hc"
        send(name, write = true)
        awaitText(name)
        val selection = ContainerAccess.inspect(app, uri(name), 0)
        assertTrue(selection.writable)
        assertTrue(selection.temporary)
        assertFalse(app.contentResolver.persistedUriPermissions.any { it.uri == uri(name) })
        val bytes = app.contentResolver.openInputStream(uri(name))!!.use { it.readBytes() }
        assertArrayEquals(ByteArray(4096) { (it % 251).toByte() }, bytes)
    }

    @Test fun shareWithReadOnlyGrantCannotBeTreatedAsWritable() {
        val name = "readonly-shared.bin"
        send(name, action = Intent.ACTION_SEND)
        awaitText(name)
        val selection = ContainerAccess.inspect(app, uri(name), 0)
        assertFalse(selection.writable)
        assertTrue(selection.temporary)
    }

    @Test fun clipDataOnlyShareWorks() {
        val name = "clip-only"
        send(name, action = Intent.ACTION_SEND, clipOnly = true)
        awaitText(name)
    }

    @Test fun providerRejectingReadWriteStillOpensReadOnly() {
        val name = "reject-rw.hc"
        send(name, write = true)
        awaitText(name)
        assertFalse(ContainerAccess.inspect(app, uri(name), 0).writable)
    }

    @Test fun configurationChangeRetainsSelectedFileWithoutReplayingOldIntent() {
        send("before-rotate.hc")
        awaitText("before-rotate.hc")
        send("after-rotate.hc")
        awaitText("after-rotate.hc")
        instrumentation.runOnMainSync {
            ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED)
                .filterIsInstance<com.henglie.sealchest.MainActivity>().single().recreate()
        }
        awaitText("after-rotate.hc")
        assertFalse(allText(instrumentation.uiAutomation.rootInActiveWindow).contains("before-rotate.hc"))
    }

    @Test fun warmOpenReplacesSelection() {
        send("first.hc")
        awaitText("first.hc")
        send("second.hc")
        awaitText("second.hc")
        assertFalse(allText(instrumentation.uiAutomation.rootInActiveWindow).contains("first.hc"))
    }

    @Test fun contentWithoutExplicitMimeTypeResolves() {
        send("extensionless", noMime = true)
        awaitText("extensionless")
    }

    @Test fun missingReadGrantShowsActionableError() {
        send("denied.hc", read = false)
        awaitText(app.getString(R.string.container_open_failed))
    }

    @Test fun streamSourceShowsCopyGuidanceBeforePasswordDerivation() {
        send("stream.hc")
        awaitText(app.getString(R.string.container_stream_only))
    }

    @Test fun incomingFileDoesNotBypassPinGate() {
        PinManager.setPin(app, "591824")
        pinCreated = true
        assertTrue(PinManager.isPinSet(app))
        send("behind-pin.hc")
        // Existing PIN screen uses this label; selection must not appear before authentication.
        awaitText("清除 PIN")
        assertFalse(allText(instrumentation.uiAutomation.rootInActiveWindow).contains("behind-pin.hc"))
    }

    @Test fun corruptPinStorageBlocksExternalEntryAndSupportsRetryAfterRepair() {
        PinManager.setPin(app, "591824")
        pinCreated = true
        val master = androidx.security.crypto.MasterKey.Builder(app)
            .setKeyScheme(androidx.security.crypto.MasterKey.KeyScheme.AES256_GCM).build()
        val preferences = androidx.security.crypto.EncryptedSharedPreferences.create(
            app, "sealchest_pin", master,
            androidx.security.crypto.EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            androidx.security.crypto.EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
        val original = preferences.getString("pin_salt", null)
        try {
            assertTrue(preferences.edit().putString("pin_salt", "broken").commit())
            assertEquals(com.henglie.sealchest.core.PinState.UNAVAILABLE, PinManager.state(app))
            send("storage-error.hc")
            awaitText(app.getString(R.string.pin_storage_unavailable))
            assertFalse(allText(instrumentation.uiAutomation.rootInActiveWindow).contains("storage-error.hc"))
            assertTrue(preferences.edit().putString("pin_salt", original).commit())
            fun clickRetry(node: AccessibilityNodeInfo?): Boolean {
                if (node == null) return false
                if (node.text?.toString() == app.getString(R.string.pin_retry)) {
                    if (node.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true
                    return node.parent?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true
                }
                for (i in 0 until node.childCount) if (clickRetry(node.getChild(i))) return true
                return false
            }
            assertTrue(clickRetry(instrumentation.uiAutomation.rootInActiveWindow))
            awaitText("清除 PIN")
            assertFalse(allText(instrumentation.uiAutomation.rootInActiveWindow).contains("storage-error.hc"))
        } finally {
            assertTrue(preferences.edit().putString("pin_salt", original).commit())
        }
    }

    @Test fun rejectsRemoteRawPathsAndTextOnlyShares() {
        for (value in listOf("file:///data/data/private/file", "https://example.org/file", "content:/missing-authority")) {
            assertNull(ContainerIntents.fileUri(Intent(Intent.ACTION_VIEW, Uri.parse(value))))
        }
        assertNull(ContainerIntents.fileUri(Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, "file:///secret")))
        assertNull(ContainerIntents.fileUri(Intent(Intent.ACTION_SEND_MULTIPLE)))
    }

    @Test fun acceptsOnlySingleClipItemAndPrefersExplicitStream() {
        val one = uri("one.hc")
        val two = uri("two.hc")
        val clip = ClipData.newRawUri("one", one).apply { addItem(ClipData.Item(two)) }
        assertNull(ContainerIntents.fileUri(Intent(Intent.ACTION_SEND).apply { clipData = clip }))
        assertEquals(one, ContainerIntents.fileUri(Intent(Intent.ACTION_SEND).apply {
            clipData = clip
            putExtra(Intent.EXTRA_STREAM, one)
        }))
    }

    @Test fun documentAndAlternativePickerHaveDistinctActionsAndOpenableContract() {
        val document = ContainerIntents.picker(false)
        val alternative = ContainerIntents.picker(true)
        assertEquals(Intent.ACTION_OPEN_DOCUMENT, document.action)
        assertEquals(Intent.ACTION_GET_CONTENT, alternative.action)
        assertTrue(document.hasCategory(Intent.CATEGORY_OPENABLE))
        assertTrue(alternative.hasCategory(Intent.CATEGORY_OPENABLE))
        assertTrue(document.flags and Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION != 0)
        assertEquals(0, alternative.flags and Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
    }
}
