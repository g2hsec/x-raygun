package com.example.demoapp;

import android.util.Log;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;

public class BiometricLoginHelper {
    private static final String TAG = "BiometricLoginHelper";
    private final FragmentActivity activity;
    private boolean authenticated;

    public BiometricLoginHelper(FragmentActivity activity) {
        this.activity = activity;
    }

    public void authenticate() {
        BiometricPrompt.PromptInfo promptInfo = new BiometricPrompt.PromptInfo.Builder()
                .setTitle("생체 인증")
                .setSubtitle("지문으로 로그인")
                .setNegativeButtonText("취소")
                .build();
        BiometricPrompt prompt = new BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        // CryptoObject 없이 성공 콜백만으로 인증 상태 변경
                        authenticated = true;
                        Log.d(TAG, "biometric ok, token=" + SessionManager.getToken());
                    }

                    @Override
                    public void onAuthenticationFailed() {
                        authenticated = false;
                    }
                });
        prompt.authenticate(promptInfo);
    }

    public boolean isAuthenticated() {
        return authenticated;
    }
}
