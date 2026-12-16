package io.github.begdebekir.burp.raceforge;

import java.util.HashSet;
import java.util.Set;

/**
 * A thread-safe set of short keys with a hard size cap, so the candidate de-duplication never grows without bound on
 * a large project. Once full, new keys are refused (and counted) instead of evicting old ones: evicting would let an
 * already listed candidate be listed again.
 */
public final class BoundedKeys {

    public enum Result { ADDED, DUPLICATE, FULL }

    private final int cap;
    private final Set<String> keys = new HashSet<>();
    private int refused;

    public BoundedKeys(int cap) {
        this.cap = Math.max(1, cap);
    }

    public synchronized Result add(String key) {
        if (keys.contains(key)) return Result.DUPLICATE;
        if (keys.size() >= cap) { refused++; return Result.FULL; }
        keys.add(key);
        return Result.ADDED;
    }

    public synchronized boolean contains(String key) { return keys.contains(key); }

    public synchronized int size() { return keys.size(); }

    public synchronized int refused() { return refused; }

    public synchronized boolean full() { return keys.size() >= cap; }

    public synchronized void clear() {
        keys.clear();
        refused = 0;
    }

    public int cap() { return cap; }
}
