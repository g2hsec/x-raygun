package com.example.demoapp;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;

public class LegacyAccountProvider extends ContentProvider {
    private UserDatabaseHelper dbHelper;

    @Override
    public boolean onCreate() {
        dbHelper = new UserDatabaseHelper(getContext());
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        String table = uri.getLastPathSegment();
        return dbHelper.getReadableDatabase().rawQuery("SELECT * FROM " + table + " WHERE " + selection, null);
    }

    @Override
    public String getType(Uri uri) {
        return "vnd.android.cursor.dir/vnd.demoapp.account";
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
