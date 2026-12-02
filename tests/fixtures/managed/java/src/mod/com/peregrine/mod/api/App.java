package com.peregrine.mod.api;

import com.peregrine.mod.spi.Plugin;
import java.util.ServiceLoader;
import java.util.logging.Logger;

public class App {
    public static void main(String[] args) {
        Logger log = Logger.getLogger("app");
        for (Plugin p : ServiceLoader.load(Plugin.class)) log.info(p.name());
    }
}
