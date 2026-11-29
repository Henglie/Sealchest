package com.henglie.sealchest.entry;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;

public final class EntryFixtureProvider extends ContentProvider {
    @Override public boolean onCreate() { return true; }
    @Override public String getType(Uri uri) { return "application/octet-stream"; }
    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sort) {
        MatrixCursor cursor = new MatrixCursor(new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
        cursor.addRow(new Object[]{uri.getLastPathSegment(), 4096});
        return cursor;
    }
    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        try {
            if ("reject-rw.hc".equals(uri.getLastPathSegment()) && !"r".equals(mode)) {
                throw new IllegalArgumentException("Read-only provider");
            }
            if ("stream.hc".equals(uri.getLastPathSegment())) {
                ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                pipe[1].close();
                return pipe[0];
            }
            String name = uri.getLastPathSegment();
            if (name == null || !name.matches("[a-zA-Z0-9.-]+")) throw new FileNotFoundException();
            File file = new File(getContext().getFilesDir(), name);
            if (!file.exists()) {
                byte[] bytes = new byte[4096];
                for (int i = 0; i < bytes.length; i++) bytes[i] = (byte)(i % 251);
                try (FileOutputStream output = new FileOutputStream(file)) { output.write(bytes); }
            }
            return ParcelFileDescriptor.open(file, "r".equals(mode) ?
                    ParcelFileDescriptor.MODE_READ_ONLY : ParcelFileDescriptor.MODE_READ_WRITE);
        } catch (IOException failure) {
            throw new FileNotFoundException(failure.getMessage());
        }
    }
    @Override public Uri insert(Uri uri, ContentValues values) { return null; }
    @Override public int delete(Uri uri, String selection, String[] args) { return 0; }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] args) { return 0; }
}
