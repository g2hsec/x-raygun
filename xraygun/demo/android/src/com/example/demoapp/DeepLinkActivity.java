package com.example.demoapp;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import androidx.appcompat.app.AppCompatActivity;

public class DeepLinkActivity extends AppCompatActivity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Uri data = getIntent().getData();
        if (data == null) {
            finish();
            return;
        }
        String url = data.getQueryParameter("url");
        String account = data.getQueryParameter("account");
        String amount = data.getQueryParameter("amount");
        if (url != null) {
            // 검증 없이 외부 URL 을 WebView 로 전달
            Intent intent = new Intent(this, WebViewActivity.class);
            intent.putExtra("url", url);
            startActivity(intent);
        } else if (account != null) {
            Intent intent = new Intent(this, TransferActivity.class);
            intent.putExtra("account", account);
            intent.putExtra("amount", amount);
            startActivity(intent);
        }
        finish();
    }
}
