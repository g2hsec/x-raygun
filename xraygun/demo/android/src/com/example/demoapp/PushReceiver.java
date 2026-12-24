package com.example.demoapp;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class PushReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent.getStringExtra("action");
        if ("transfer".equals(action)) {
            // 외부 브로드캐스트의 extras 를 검증 없이 송금 화면으로 전달
            Intent transfer = new Intent(context, TransferActivity.class);
            transfer.putExtras(intent);
            transfer.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(transfer);
        }
    }
}
