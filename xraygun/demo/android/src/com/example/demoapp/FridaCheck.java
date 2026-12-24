package com.example.demoapp;

import java.io.BufferedReader;
import java.io.FileReader;
import java.net.InetSocketAddress;
import java.net.Socket;

public class FridaCheck {
    private static final int FRIDA_DEFAULT_PORT = 27042;
    private static final String[] SUSPICIOUS_LIBS = {
            "frida-agent", "frida-gadget", "libfrida", "gum-js-loop", "linjector", "xposed"
    };

    public static boolean isInstrumented() {
        return isFridaPortOpen() || hasSuspiciousMaps();
    }

    private static boolean isFridaPortOpen() {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", FRIDA_DEFAULT_PORT), 200);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean hasSuspiciousMaps() {
        try (BufferedReader reader = new BufferedReader(new FileReader("/proc/self/maps"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                for (String lib : SUSPICIOUS_LIBS) {
                    if (line.contains(lib) || line.contains("frida")) {
                        return true;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }
}
