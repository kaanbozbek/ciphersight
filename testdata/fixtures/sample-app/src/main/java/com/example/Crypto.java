package com.example;

import javax.crypto.Cipher;
import java.security.MessageDigest;

public class Crypto {
    // Cipher.getInstance("RC4") in a comment must be ignored
    Cipher legacy() throws Exception { return Cipher.getInstance("DESede/CBC/PKCS5Padding"); }
    Cipher modern() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }
    byte[] label() throws Exception { return MessageDigest.getInstance("SHA-256").digest("<script>alert(1)</script>".getBytes()); }
}
