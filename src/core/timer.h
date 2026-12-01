#pragma once
#include "core/types.h"

// QueryPerformanceCounter based wall clock.
u64 timer_ticks();          // raw QPC ticks
f64 timer_tick_seconds();   // seconds per tick
inline f64 timer_now() { return (f64)timer_ticks() * timer_tick_seconds(); }   // seconds since boot
