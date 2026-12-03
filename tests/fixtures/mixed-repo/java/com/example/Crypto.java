package com.example;

import java.security.KeyPairGenerator;
import java.security.Signature;

public class Crypto {
    public static void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        Signature sig = Signature.getInstance("SHA256withRSA");
    }
}
