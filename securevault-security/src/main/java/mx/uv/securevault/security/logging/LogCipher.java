package mx.uv.securevault.security.logging;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import mx.uv.securevault.security.encryption.AesGcmCipher;

final class LogCipher implements AutoCloseable
{
    private static final String VERSION = "SV1:";
    private static final String KEY_DERIVATION = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 600000;
    private static final int KEY_BITS = 128;
    private static final int SALT_BYTES = 16;
    private static final int ENCODED_SALT_LENGTH = 24;
    private static final int GCM_OVERHEAD_BYTES = 28;
    private static final int MAX_RECORD_BYTES = 256 * 1024;
    private static final int MAX_ENCODED_RECORD_LENGTH = 4 * ((MAX_RECORD_BYTES + GCM_OVERHEAD_BYTES + 2) / 3);
    private final AesGcmCipher cipher = new AesGcmCipher();
    private final byte[] key;
    private final String prefix;
    private final byte[] associatedData;

    LogCipher(char[] password, byte[] salt) throws GeneralSecurityException
    {
        PBEKeySpec specification = new PBEKeySpec(password, salt, ITERATIONS, KEY_BITS);
        try
        {
            key = SecretKeyFactory.getInstance(KEY_DERIVATION).generateSecret(specification).getEncoded();
        }
        finally
        {
            specification.clearPassword();
        }
        prefix = VERSION + Base64.getEncoder().encodeToString(salt) + ":";
        associatedData = prefix.getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] createSalt()
    {
        byte[] salt = new byte[SALT_BYTES];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    static byte[] readSalt(String record)
    {
        byte[] salt = null;
        if (record != null && record.startsWith(VERSION))
        {
            int separator = record.indexOf(':', VERSION.length());
            if (separator > VERSION.length() && separator - VERSION.length() == ENCODED_SALT_LENGTH)
            {
                try
                {
                    byte[] decoded = Base64.getDecoder().decode(record.substring(VERSION.length(), separator));
                    if (decoded.length == SALT_BYTES)
                    {
                        salt = decoded;
                    }
                }
                catch (IllegalArgumentException exception)
                {
                    salt = null;
                }
            }
        }
        return salt;
    }

    String encrypt(String message) throws GeneralSecurityException
    {
        byte[] plaintext = message.getBytes(StandardCharsets.UTF_8);
        try
        {
            if (plaintext.length > MAX_RECORD_BYTES)
            {
                throw new GeneralSecurityException("El registro supera el tamaño permitido.");
            }
            Optional<byte[]> encrypted = cipher.encrypt(plaintext, key, associatedData);
            if (!encrypted.isPresent())
            {
                throw new GeneralSecurityException("No fue posible cifrar el registro.");
            }
            return prefix + Base64.getEncoder().encodeToString(encrypted.get()) + "\n";
        }
        finally
        {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    String decrypt(String record) throws GeneralSecurityException
    {
        String message = null;
        if (record.startsWith(prefix) && record.length() <= prefix.length() + MAX_ENCODED_RECORD_LENGTH)
        {
            byte[] encrypted = decodeRecord(record.substring(prefix.length()));
            if (encrypted != null)
            {
                Optional<byte[]> decrypted = cipher.decrypt(encrypted, key, associatedData);
                if (decrypted.isPresent())
                {
                    byte[] plaintext = decrypted.get();
                    try
                    {
                        if (plaintext.length <= MAX_RECORD_BYTES)
                        {
                            message = new String(plaintext, StandardCharsets.UTF_8);
                        }
                    }
                    finally
                    {
                        Arrays.fill(plaintext, (byte) 0);
                    }
                }
            }
        }
        return message;
    }

    @Override
    public void close()
    {
        Arrays.fill(key, (byte) 0);
    }

    private byte[] decodeRecord(String encoded)
    {
        byte[] encrypted = null;
        try
        {
            byte[] decoded = Base64.getDecoder().decode(encoded);
            if (Base64.getEncoder().encodeToString(decoded).equals(encoded))
            {
                encrypted = decoded;
            }
        }
        catch (IllegalArgumentException exception)
        {
            encrypted = null;
        }
        return encrypted;
    }
}
