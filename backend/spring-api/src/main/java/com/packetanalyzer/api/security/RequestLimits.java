package com.packetanalyzer.api.security;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

// One process per job disk. Windows start with the first request, not the wall-clock minute.
final class RequestLimits {
    private static final int MAX_CLIENTS = 4096;
    private static final long MINUTE = TimeUnit.MINUTES.toNanos(1);
    private final Map<String, Window> windows = new HashMap<>();
    private long lastSweep = System.nanoTime();

    private static final class Window {
        final long start;
        int used;

        Window(long start) { this.start = start; }
    }

    synchronized long retryAfter(String client, int limit) {
        long now = System.nanoTime();
        if (now - lastSweep >= MINUTE) {
            windows.values().removeIf(w -> now - w.start >= MINUTE);
            lastSweep = now;
        }
        Window window = windows.get(client);
        if (window == null || now - window.start >= MINUTE) {
            if (window == null && windows.size() >= MAX_CLIENTS) return 60;
            window = new Window(now);
            windows.put(client, window);
        }
        if (window.used >= limit) {
            return 1 + TimeUnit.NANOSECONDS.toSeconds(MINUTE - (now - window.start) - 1);
        }
        window.used++;
        return 0;
    }
}
