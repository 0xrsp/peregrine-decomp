package com.peregrine.mod.impl;

import com.peregrine.mod.spi.Plugin;

public class DefaultPlugin implements Plugin {
    @Override
    public String name() { return "default"; }
}
