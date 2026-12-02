/** Modular jar fixture: requires / exports / opens / uses / provides (Module, ModulePackages, ModuleMainClass). */
@Deprecated(since = "1.0")
module com.peregrine.mod {
    requires java.logging;
    requires transitive java.sql;
    requires static java.compiler;
    exports com.peregrine.mod.api;
    exports com.peregrine.mod.spi to java.logging;
    opens com.peregrine.mod.impl;
    uses com.peregrine.mod.spi.Plugin;
    provides com.peregrine.mod.spi.Plugin with com.peregrine.mod.impl.DefaultPlugin;
}
