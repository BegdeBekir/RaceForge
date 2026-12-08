package io.github.begdebekir.burp.test;

/** Tiny assertion harness so tests run with plain `java` (no JUnit download needed). */
public final class T {
    private static int passed;
    private static int failed;

    private T() {}

    public static void check(String name, boolean condition) {
        if (condition) {
            passed++;
            System.out.println("  PASS  " + name);
        } else {
            failed++;
            System.out.println("  FAIL  " + name);
        }
    }

    public static void eq(String name, Object expected, Object actual) {
        boolean ok = expected == null ? actual == null : expected.equals(actual);
        if (!ok) System.out.println("        expected: " + expected + "\n        actual:   " + actual);
        check(name, ok);
    }

    /** Prints a summary and exits non-zero when anything failed. */
    public static void done() {
        System.out.println();
        System.out.println(passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
