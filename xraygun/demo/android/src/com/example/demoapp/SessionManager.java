package com.example.demoapp;

import android.content.Context;
import android.content.SharedPreferences;

public class SessionManager {
    private static final String PREFS_NAME = "auth";
    private static SharedPreferences prefs;

    public static void init(Context context) {
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static void saveCredentials(Context context, String username, String password, String token) {
        SharedPreferences.Editor editor = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit();
        editor.putString("user_id", username);
        editor.putString("user_pw", password);
        editor.putString("auth_token", token);
        editor.putString("refresh_token", SessionTokenGenerator.newRefreshToken());
        editor.apply();
    }

    @SuppressWarnings("deprecation")
    public static SharedPreferences legacyPrefs(Context context) {
        // 구버전 호환을 위해 남겨진 world-readable 설정 파일
        return context.getSharedPreferences("legacy_session", Context.MODE_WORLD_READABLE);
    }

    public static String getToken() {
        return prefs == null ? null : prefs.getString("auth_token", null);
    }

    public static void clear() {
        if (prefs != null) {
            prefs.edit().clear().apply();
        }
    }
}
