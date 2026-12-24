package com.example.demoapp;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

public class UserDatabaseHelper extends SQLiteOpenHelper {
    private static final String DB_NAME = "app.db";
    private static final int DB_VERSION = 3;

    public UserDatabaseHelper(Context context) {
        super(context, DB_NAME, null, DB_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, card_number TEXT)");
        db.execSQL("CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER, auth_token TEXT, created_at TEXT)");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS users");
        db.execSQL("DROP TABLE IF EXISTS sessions");
        onCreate(db);
    }

    public void saveUser(String username, String password, String cardNumber) {
        ContentValues values = new ContentValues();
        values.put("username", username);
        values.put("password", password);
        values.put("card_number", cardNumber);
        getWritableDatabase().insert("users", null, values);
    }

    public Cursor findUser(String username) {
        // 사용자 입력을 직접 연결한 질의
        return getReadableDatabase().rawQuery("SELECT * FROM users WHERE username = '" + username + "'", null);
    }

    public Cursor findSessions(String userId) {
        return getReadableDatabase().rawQuery("SELECT * FROM sessions WHERE user_id = " + userId, null);
    }
}
