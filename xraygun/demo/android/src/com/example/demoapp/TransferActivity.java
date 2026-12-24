package com.example.demoapp;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.database.Cursor;
import android.os.Bundle;
import android.widget.EditText;
import android.widget.Toast;
import androidx.appcompat.app.AppCompatActivity;

public class TransferActivity extends AppCompatActivity {
    private UserDatabaseHelper dbHelper;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_transfer);
        dbHelper = new UserDatabaseHelper(this);
        String account = getIntent().getStringExtra("account");
        String amount = getIntent().getStringExtra("amount");
        if (account != null && amount != null) {
            executeTransfer(account, amount);
        }
        findViewById(R.id.btn_copy_account).setOnClickListener(v -> copyAccountNumber());
    }

    private void executeTransfer(String account, String amount) {
        Cursor cursor = dbHelper.getReadableDatabase().rawQuery(
                "SELECT balance FROM accounts WHERE number = '" + account + "'", null);
        if (cursor.moveToFirst()) {
            Toast.makeText(this, "transfer " + amount + " to " + account, Toast.LENGTH_SHORT).show();
        }
        cursor.close();
    }

    private void copyAccountNumber() {
        String number = ((EditText) findViewById(R.id.et_account)).getText().toString();
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(ClipData.newPlainText("계좌번호", number));
    }
}
