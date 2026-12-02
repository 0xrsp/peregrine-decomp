package org.springframework.boot.loader.launch;

/** Stand-in for the Spring Boot launcher class name in the nested-jar fixture (layout only, no Spring code). */
public class JarLauncher {
    public static void main(String[] args) throws Exception {
        Class.forName("com.peregrine.fx17.Modern17");
    }
}
