package com.example.demoapp;

import android.annotation.SuppressLint;
import android.content.Context;
import android.provider.Settings;
import android.telephony.TelephonyManager;
import android.util.Log;

public class DeviceIdentifierCollector {
    private static final String TAG = "DeviceIdentifierCollector";

    @SuppressLint({"HardwareIds", "MissingPermission"})
    public static String collect(Context context) {
        String androidId = Settings.Secure.getString(context.getContentResolver(), Settings.Secure.ANDROID_ID);
        TelephonyManager telephony = (TelephonyManager) context.getSystemService(Context.TELEPHONY_SERVICE);
        String imei = null;
        String imsi = null;
        try {
            imei = telephony.getDeviceId();
            imsi = telephony.getSubscriberId();
        } catch (SecurityException ignored) {
        }
        Log.d(TAG, "android_id=" + androidId + " imei=" + imei + " imsi=" + imsi);
        return imei != null ? imei : androidId;
    }
}
