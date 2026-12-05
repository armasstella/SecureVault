package mx.uv.securevault.security.encryption;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import mx.uv.securevault.security.exceptions.CryptographyException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class HybridCipherTest
{
    private static final int RSA_KEY_BITS = 2048;
    private static final int ENCRYPTED_KEY_LENGTH = RSA_KEY_BITS / Byte.SIZE;
    private static final int IV_LENGTH = 12;
    private static final int PACKET_OVERHEAD = ENCRYPTED_KEY_LENGTH + IV_LENGTH + 16;
    private static KeyPair keyPair;
    private static KeyPair otherKeyPair;
    private final HybridCipher cipher = new HybridCipher();
    private final byte[] plaintext = "Orden de prueba".getBytes(StandardCharsets.UTF_8);
    private final byte[] associatedData = "SecureVault:test".getBytes(StandardCharsets.UTF_8);

    @BeforeAll
    static void generateKeys() throws NoSuchAlgorithmException
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_KEY_BITS);
        keyPair = generator.generateKeyPair();
        otherKeyPair = generator.generateKeyPair();
    }

    @Test
    void shouldRecoverAuthenticatedMessage() throws CryptographyException
    {
        byte[] packet = cipher.encrypt(plaintext, keyPair.getPublic(), associatedData).get();
        byte[] recovered = cipher.decrypt(packet, keyPair.getPrivate(), associatedData).get();
        assertEquals(plaintext.length + PACKET_OVERHEAD, packet.length);
        assertArrayEquals(plaintext, recovered);
        Arrays.fill(recovered, (byte) 0);
    }

    @Test
    void shouldGenerateDifferentPackets() throws CryptographyException
    {
        byte[] first = cipher.encrypt(plaintext, keyPair.getPublic(), associatedData).get();
        byte[] second = cipher.encrypt(plaintext, keyPair.getPublic(), associatedData).get();
        assertFalse(Arrays.equals(first, second));
        assertFalse(Arrays.equals(Arrays.copyOf(first, ENCRYPTED_KEY_LENGTH),
            Arrays.copyOf(second, ENCRYPTED_KEY_LENGTH)));
    }

    @Test
    void shouldRejectAlteredPacketAndWrongContext() throws CryptographyException
    {
        byte[] packet = cipher.encrypt(plaintext, keyPair.getPublic(), associatedData).get();
        int[] positions = {0, ENCRYPTED_KEY_LENGTH, ENCRYPTED_KEY_LENGTH + IV_LENGTH, packet.length - 1};

        for (int position : positions)
        {
            byte[] altered = Arrays.copyOf(packet, packet.length);
            altered[position] ^= 1;
            assertFalse(cipher.decrypt(altered, keyPair.getPrivate(), associatedData).isPresent());
        }

        assertFalse(cipher.decrypt(packet, otherKeyPair.getPrivate(), associatedData).isPresent());
        assertFalse(cipher.decrypt(packet, keyPair.getPrivate(), new byte[0]).isPresent());
    }

    @Test
    void shouldRejectInvalidInputsAndAcceptEmptyMessage() throws CryptographyException
    {
        assertFalse(cipher.encrypt(null, keyPair.getPublic(), associatedData).isPresent());
        assertFalse(cipher.encrypt(plaintext, null, associatedData).isPresent());
        assertFalse(cipher.encrypt(plaintext, keyPair.getPublic(), null).isPresent());
        assertFalse(cipher.decrypt(null, keyPair.getPrivate(), associatedData).isPresent());
        assertFalse(cipher.decrypt(new byte[PACKET_OVERHEAD - 1], keyPair.getPrivate(), associatedData).isPresent());

        byte[] packet = cipher.encrypt(new byte[0], keyPair.getPublic(), new byte[0]).get();
        assertFalse(cipher.decrypt(packet, null, associatedData).isPresent());
        assertFalse(cipher.decrypt(packet, keyPair.getPrivate(), null).isPresent());
        assertArrayEquals(new byte[0], cipher.decrypt(packet, keyPair.getPrivate(), new byte[0]).get());
    }
}
