package com.example.demoapp;

import android.app.Application;
import android.os.StrictMode;
import android.util.Log;
import android.webkit.WebView;

public class DemoApplication extends Application {
    private static final String TAG = "DemoApplication";

    @Override
    public void onCreate() {
        super.onCreate();
        if (BuildConfig.DEBUG) {
            // 디버그 빌드 전용 설정이 릴리스 빌드에도 그대로 포함됨
            StrictMode.setThreadPolicy(new StrictMode.ThreadPolicy.Builder().permitAll().build());
            WebView.setWebContentsDebuggingEnabled(true);
            Log.d(TAG, "debug build: verbose logging enabled, api=" + BuildConfig.API_BASE_URL);
        }
        SessionManager.init(this);
    }
}
