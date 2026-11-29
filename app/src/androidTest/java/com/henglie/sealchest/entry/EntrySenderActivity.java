package com.henglie.sealchest.entry;

import android.app.Activity;
import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

/** Runs as the test APK UID, without the target APK's Kotlin runtime. */
public final class EntrySenderActivity extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        String name = getIntent().getStringExtra("name");
        Uri uri = Uri.parse("content://com.henglie.sealchest.debug.test.entry/" + name);
        String action = getIntent().getStringExtra("action");
        Intent outgoing = new Intent(action).setPackage("com.henglie.sealchest.debug");
        if (Intent.ACTION_VIEW.equals(action)) {
            outgoing.setDataAndType(uri, getIntent().getBooleanExtra("noMime", false) ? null : "application/octet-stream");
        } else {
            outgoing.setType("application/octet-stream");
            outgoing.setClipData(ClipData.newRawUri("container", uri));
            if (!getIntent().getBooleanExtra("clipOnly", false)) outgoing.putExtra(Intent.EXTRA_STREAM, uri);
        }
        if (getIntent().getBooleanExtra("read", true)) outgoing.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        if (getIntent().getBooleanExtra("write", false)) outgoing.addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        startActivity(outgoing);
        finish();
    }
}
