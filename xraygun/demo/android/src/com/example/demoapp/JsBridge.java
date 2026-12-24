package com.example.demoapp;

import android.content.Context;
import android.webkit.JavascriptInterface;

public class JsBridge {
    private final Context context;

    public JsBridge(Context context) {
        this.context = context;
    }

    @JavascriptInterface
    public String getAuthToken() {
        return SessionManager.getToken();
    }

    @JavascriptInterface
    public String getDeviceId() {
        return DeviceIdentifierCollector.collect(context);
    }

    @JavascriptInterface
    public void transfer(String account, String amount) {
        // 웹 콘텐츠에서 송금 기능 직접 호출 가능
        new UserDatabaseHelper(context).findUser(account);
    }
}
