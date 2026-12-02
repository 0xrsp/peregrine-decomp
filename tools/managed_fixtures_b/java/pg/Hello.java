// Java exe-wrapper fixture (docs/MANAGED.md 3.4: Launch4j-style jar appended to a native stub). Never run.
package pg;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public final class Hello {
    static final String MARKER = "PG_JAVA_FIXTURE_MARKER_b804";

    static int checksum(String s) {
        int h = 0x811c9dc5;
        for (int i = 0; i < s.length(); i++) { h ^= s.charAt(i); h *= 16777619; }
        return h;
    }

    public static void main(String[] args) throws Exception {
        String data = "";
        try (InputStream in = Hello.class.getResourceAsStream("/pg/data.txt")) {
            if (in != null) data = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        System.out.println(MARKER + " " + Integer.toHexString(checksum(data)) + " " + args.length);
    }
}
