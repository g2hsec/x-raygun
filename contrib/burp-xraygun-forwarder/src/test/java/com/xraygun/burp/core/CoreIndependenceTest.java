package com.xraygun.burp.core;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** core 패키지는 Montoya 를 참조하지 않는다 (java -jar 연결 시험·단위 시험이 Burp 없이 동작). */
class CoreIndependenceTest {
    @Test
    void corePackageNeverImportsMontoya() throws IOException {
        Path core = Path.of("src", "main", "java", "com", "xraygun", "burp", "core");
        assertTrue(Files.isDirectory(core), core.toAbsolutePath().toString());
        List<Path> offenders;
        try (Stream<Path> files = Files.list(core)) {
            offenders = files.filter(p -> p.toString().endsWith(".java")).filter(p -> {
                try {
                    return Files.readString(p, StandardCharsets.UTF_8).contains("import burp.");
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }).toList();
        }
        assertEquals(List.of(), offenders);
    }
}
