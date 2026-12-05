package mx.uv.securevault.security.encryption;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import mx.uv.securevault.security.exceptions.CryptographyException;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AesGcmCipherTest
{
    private static final int KEY_LENGTH = 16;
    private static final int IV_LENGTH = 12;
    private static final int OVERHEAD = 28;
    private final AesGcmCipher cipher = new AesGcmCipher();

    @Test
    void encryptAndDecryptValidData() throws CryptographyException
    {
        byte[] key = cipher.generateKey();
        byte[] plaintext = "Orden financiera".getBytes(StandardCharsets.UTF_8);
        byte[] associatedData = "ORDER".getBytes(StandardCharsets.UTF_8);
        byte[] packet = cipher.encrypt(plaintext, key, associatedData).get();

        assertEquals(KEY_LENGTH, key.length);
        assertEquals(plaintext.length + OVERHEAD, packet.length);
        assertArrayEquals(plaintext, cipher.decrypt(packet, key, associatedData).get());
    }

    @Test
    void generateDifferentInitializationVectors() throws CryptographyException
    {
        byte[] key = cipher.generateKey();
        byte[] plaintext = {1, 2, 3};
        byte[] associatedData = new byte[0];
        byte[] first = cipher.encrypt(plaintext, key, associatedData).get();
        byte[] second = cipher.encrypt(plaintext, key, associatedData).get();

        assertFalse(Arrays.equals(Arrays.copyOf(first, IV_LENGTH), Arrays.copyOf(second, IV_LENGTH)));
        assertArrayEquals(plaintext, cipher.decrypt(second, key, associatedData).get());
    }

    @Test
    void rejectTamperedDataAndIncorrectKey() throws CryptographyException
    {
        byte[] key = cipher.generateKey();
        byte[] plaintext = {1, 2, 3};
        byte[] associatedData = {4};
        byte[] packet = cipher.encrypt(plaintext, key, associatedData).get();
        byte[] incorrectKey = Arrays.copyOf(key, key.length);
        incorrectKey[0] ^= 1;

        assertFalse(cipher.decrypt(packet, incorrectKey, associatedData).isPresent());
        assertFalse(cipher.decrypt(packet, key, new byte[] {5}).isPresent());
        assertFalse(cipher.decrypt(alter(packet, 0), key, associatedData).isPresent());
        assertFalse(cipher.decrypt(alter(packet, IV_LENGTH), key, associatedData).isPresent());
        assertFalse(cipher.decrypt(alter(packet, packet.length - 1), key, associatedData).isPresent());
    }

    @Test
    void rejectInvalidInputsAndSupportEmptyPlaintext() throws CryptographyException
    {
        byte[] key = cipher.generateKey();
        byte[] empty = new byte[0];
        byte[] packet = cipher.encrypt(empty, key, empty).get();

        assertEquals(OVERHEAD, packet.length);
        assertTrue(cipher.decrypt(packet, key, empty).isPresent());
        assertArrayEquals(empty, cipher.decrypt(packet, key, empty).get());
        assertFalse(cipher.encrypt(null, key, empty).isPresent());
        assertFalse(cipher.encrypt(empty, new byte[1], empty).isPresent());
        assertFalse(cipher.encrypt(empty, key, null).isPresent());
        assertFalse(cipher.decrypt(new byte[OVERHEAD - 1], key, empty).isPresent());
    }

    @Test
    void decryptKnownReferenceVector() throws CryptographyException
    {
        byte[] key = new byte[KEY_LENGTH];
        byte[] packet = decodeHex("0000000000000000000000000388dace60b6a392f328c2b971b2fe78"
            + "ab6e47d42cec13bdf53a67b21257bddf");

        assertArrayEquals(new byte[KEY_LENGTH], cipher.decrypt(packet, key, new byte[0]).get());
    }

    private byte[] alter(byte[] packet, int index)
    {
        byte[] altered = Arrays.copyOf(packet, packet.length);
        altered[index] ^= 1;
        return altered;
    }

    private byte[] decodeHex(String hexadecimal)
    {
        byte[] result = new byte[hexadecimal.length() / 2];

        for (int index = 0; index < result.length; index++)
        {
            int start = index * 2;
            result[index] = (byte) Integer.parseInt(hexadecimal.substring(start, start + 2), 16);
        }

        return result;
    }
}
