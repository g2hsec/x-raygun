package com.example.demoapp;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;

public class SyncService extends Service {
    private static final String TAG = "SyncService";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String token = intent != null ? intent.getStringExtra("token") : null;
        Log.d(TAG, "sync started with token=" + token);
        ApiClient.fetchLegacyNotice();
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
