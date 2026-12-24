package com.example.demoapp;

import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.widget.EditText;
import androidx.appcompat.app.AppCompatActivity;

public class LoginActivity extends AppCompatActivity {
    private static final String TAG = "LoginActivity";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_login);
        findViewById(R.id.btn_login).setOnClickListener(v -> doLogin());
        findViewById(R.id.btn_biometric).setOnClickListener(v -> new BiometricLoginHelper(this).authenticate());
    }

    private void doLogin() {
        String username = ((EditText) findViewById(R.id.et_user)).getText().toString();
        String password = ((EditText) findViewById(R.id.et_pass)).getText().toString();
        Log.d(TAG, "login request user=" + username + " password=" + password);
        String token = ApiClient.login(username, password);
        SessionManager.saveCredentials(this, username, password, token);
        Log.i(TAG, "login ok, token=" + token);
        startActivity(new Intent(this, MainActivity.class));
    }
}
