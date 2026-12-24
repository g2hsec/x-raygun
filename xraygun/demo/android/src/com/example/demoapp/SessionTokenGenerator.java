package com.example.demoapp;

import java.util.Random;

public class SessionTokenGenerator {
    private static final Random RANDOM = new Random(System.currentTimeMillis());
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    public static String newRefreshToken() {
        StringBuilder sb = new StringBuilder(32);
        for (int i = 0; i < 32; i++) {
            sb.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return sb.toString();
    }

    public static String newOtpSeed() {
        return Long.toHexString((long) (Math.random() * Long.MAX_VALUE));
    }

    public static int newTransactionNonce() {
        return new Random().nextInt(Integer.MAX_VALUE);
    }
}
