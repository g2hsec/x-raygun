package com.example.demoapp;

import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class LegacyCryptoHelper {
    // 하드코딩된 대칭키와 IV
    private static final byte[] KEY_BYTES = "demo-secret-key1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] IV_BYTES = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
    private static final String DES_KEY = "12345678";

    public static String encryptPin(String pin) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(DES_KEY.getBytes(StandardCharsets.UTF_8), "DES");
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return Base64.encodeToString(cipher.doFinal(pin.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
    }

    public static byte[] encryptAccount(byte[] plain) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(KEY_BYTES, "AES");
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(IV_BYTES));
        return cipher.doFinal(plain);
    }

    public static byte[] encryptLegacy(byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY_BYTES, "AES"));
        return cipher.doFinal(plain);
    }

    public static String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static String hashLegacy(String data) throws Exception {
        return Base64.encodeToString(MessageDigest.getInstance("SHA-1").digest(data.getBytes()), Base64.NO_WRAP);
    }
}
