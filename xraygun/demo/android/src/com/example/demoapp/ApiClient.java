package com.example.demoapp;

import java.security.SecureRandom;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import okhttp3.CertificatePinner;
import okhttp3.FormBody;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

public class ApiClient {
    private static final String BASE_URL = BuildConfig.API_BASE_URL;
    private static final String LEGACY_URL = "http://legacy.example.com/api/v1/";
    private static OkHttpClient client;

    private static OkHttpClient client() {
        if (client == null) {
            OkHttpClient.Builder builder = new OkHttpClient.Builder();
            if (BuildConfig.DEBUG) {
                try {
                    SSLContext sslContext = SSLContext.getInstance("TLS");
                    sslContext.init(null, new TrustManager[]{new UnsafeTrustManager()}, new SecureRandom());
                    builder.sslSocketFactory(sslContext.getSocketFactory(), new UnsafeTrustManager());
                    builder.hostnameVerifier(UnsafeTrustManager.ALLOW_ALL);
                } catch (Exception ignored) {
                }
            } else {
                CertificatePinner pinner = new CertificatePinner.Builder()
                        .add("api.example.com", "sha256/7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=")
                        .add("api.example.com", "sha256/fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE=")
                        .build();
                builder.certificatePinner(pinner);
            }
            client = builder.build();
        }
        return client;
    }

    public static String login(String username, String password) {
        FormBody body = new FormBody.Builder().add("username", username).add("password", password).build();
        Request request = new Request.Builder().url(BASE_URL + "auth/login").post(body).build();
        try (Response response = client().newCall(request).execute()) {
            return response.header("X-Auth-Token");
        } catch (Exception e) {
            return null;
        }
    }

    public static String fetchLegacyNotice() {
        Request request = new Request.Builder().url(LEGACY_URL + "notice").build();
        try (Response response = client().newCall(request).execute()) {
            return response.body() != null ? response.body().string() : "";
        } catch (Exception e) {
            return "";
        }
    }
}
