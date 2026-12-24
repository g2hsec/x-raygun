package com.example.demoapp;

import android.os.Bundle;
import android.util.Log;
import android.view.WindowManager;
import androidx.appcompat.app.AppCompatActivity;

public class MainActivity extends AppCompatActivity {
    private static final String TAG = "MainActivity";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // 메인 화면에만 화면 캡처 방지 플래그 적용
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        setContentView(R.layout.activity_main);

        if (RootCheck.isDeviceRooted()) {
            Log.w(TAG, "rooted device detected, continuing anyway");
        }
        if (FridaCheck.isInstrumented()) {
            Log.w(TAG, "instrumentation framework detected");
        }
        if (EmulatorCheck.isEmulator()) {
            Log.w(TAG, "running on emulator");
        }
        DeviceIdentifierCollector.collect(this);
    }
}
