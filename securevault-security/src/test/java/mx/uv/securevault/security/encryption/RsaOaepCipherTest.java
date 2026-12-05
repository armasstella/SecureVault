package mx.uv.securevault.security.encryption;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Optional;
import mx.uv.securevault.security.exceptions.CryptographyException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RsaOaepCipherTest
{
    private static final int AES_KEY_LENGTH = 16;
    private static final int RSA_KEY_BITS = 2048;
    private static final int ENCRYPTED_KEY_LENGTH = RSA_KEY_BITS / Byte.SIZE;
    private static KeyPair keyPair;
    private static KeyPair differentKeyPair;
    private final RsaOaepCipher cipher = new RsaOaepCipher();

    @BeforeAll
    static void generateKeyPairs() throws NoSuchAlgorithmException
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_KEY_BITS);
        keyPair = generator.generateKeyPair();
        differentKeyPair = generator.generateKeyPair();
    }

    @Test
    void encryptAndDecryptAesKey() throws CryptographyException
    {
        byte[] aesKey = new AesGcmCipher().generateKey();
        Optional<byte[]> encryptedKey = cipher.encryptKey(aesKey, keyPair.getPublic());
        assertTrue(encryptedKey.isPresent());
        assertEquals(ENCRYPTED_KEY_LENGTH, encryptedKey.get().length);

        Optional<byte[]> decryptedKey = cipher.decryptKey(encryptedKey.get(), keyPair.getPrivate());
        assertTrue(decryptedKey.isPresent());
        assertArrayEquals(aesKey, decryptedKey.get());
        Arrays.fill(aesKey, (byte) 0);
        Arrays.fill(decryptedKey.get(), (byte) 0);
    }

    @Test
    void encryptSameKeyWithDifferentRandomness() throws CryptographyException
    {
        byte[] aesKey = new byte[AES_KEY_LENGTH];
        Optional<byte[]> first = cipher.encryptKey(aesKey, keyPair.getPublic());
        Optional<byte[]> second = cipher.encryptKey(aesKey, keyPair.getPublic());

        assertTrue(first.isPresent());
        assertTrue(second.isPresent());
        assertFalse(Arrays.equals(first.get(), second.get()));
    }

    @Test
    void rejectTamperedCiphertextAndWrongPrivateKey() throws CryptographyException
    {
        byte[] aesKey = new byte[AES_KEY_LENGTH];
        Optional<byte[]> encryptedKey = cipher.encryptKey(aesKey, keyPair.getPublic());
        assertTrue(encryptedKey.isPresent());
        assertFalse(cipher.decryptKey(encryptedKey.get(), differentKeyPair.getPrivate()).isPresent());

        byte[] modifiedKey = Arrays.copyOf(encryptedKey.get(), encryptedKey.get().length);
        modifiedKey[0] ^= 1;
        assertFalse(cipher.decryptKey(modifiedKey, keyPair.getPrivate()).isPresent());
    }

    @Test
    void rejectInvalidInputs() throws CryptographyException, NoSuchAlgorithmException
    {
        byte[] aesKey = new byte[AES_KEY_LENGTH];
        byte[] encryptedKey = new byte[ENCRYPTED_KEY_LENGTH];
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        KeyPair weakKeyPair = generator.generateKeyPair();

        assertFalse(cipher.encryptKey(null, keyPair.getPublic()).isPresent());
        assertFalse(cipher.encryptKey(new byte[0], keyPair.getPublic()).isPresent());
        assertFalse(cipher.encryptKey(aesKey, null).isPresent());
        assertFalse(cipher.encryptKey(aesKey, weakKeyPair.getPublic()).isPresent());
        assertFalse(cipher.decryptKey(null, keyPair.getPrivate()).isPresent());
        assertFalse(cipher.decryptKey(new byte[0], keyPair.getPrivate()).isPresent());
        assertFalse(cipher.decryptKey(encryptedKey, null).isPresent());
        assertFalse(cipher.decryptKey(encryptedKey, weakKeyPair.getPrivate()).isPresent());
    }
}
