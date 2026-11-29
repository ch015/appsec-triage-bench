package org.example.sample.helpers;

public final class Digests {
    private final String alg;

    private Digests(String alg) {
        this.alg = alg;
    }

    public static Digests of(String alg) {
        return new Digests(alg);
    }

    public byte[] digest(byte[] data) throws Exception {
        return java.security.MessageDigest.getInstance(alg).digest(data);
    }
}
