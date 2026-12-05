package mx.uv.securevault.security.signature;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.security.SignatureException;
import java.security.InvalidKeyException;
import java.util.Arrays;
import java.util.Optional;
import mx.uv.securevault.security.exceptions.CryptographyException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RsaDigitalSignatureTest
{
    private static final int RSA_KEY_BITS = 2048;
    private static final int SIGNATURE_LENGTH = RSA_KEY_BITS / Byte.SIZE;
    private static final String ALGORITHM = "SHA256withRSA";
    private static KeyPair signingKeyPair;
    private static KeyPair otherKeyPair;
    private final RsaDigitalSignature digitalSignature = new RsaDigitalSignature();

    @BeforeAll
    static void generateKeys() throws NoSuchAlgorithmException
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_KEY_BITS);
        signingKeyPair = generator.generateKeyPair();
        otherKeyPair = generator.generateKeyPair();
    }

    @Test
    void signsAndVerifiesData() throws CryptographyException, NoSuchAlgorithmException,
        InvalidKeyException, SignatureException
    {
        byte[] data = "Orden de prueba".getBytes(StandardCharsets.UTF_8);
        Optional<byte[]> result = digitalSignature.sign(data, signingKeyPair.getPrivate());

        assertTrue(result.isPresent());
        assertEquals(SIGNATURE_LENGTH, result.get().length);
        assertTrue(digitalSignature.verify(data, result.get(), signingKeyPair.getPublic()));

        Signature verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(signingKeyPair.getPublic());
        verifier.update(data);
        assertTrue(verifier.verify(result.get()));
    }

    @Test
    void rejectsAlteredDataAndSignature() throws CryptographyException
    {
        byte[] data = "Orden de prueba".getBytes(StandardCharsets.UTF_8);
        Optional<byte[]> result = digitalSignature.sign(data, signingKeyPair.getPrivate());
        assertTrue(result.isPresent());

        byte[] alteredData = Arrays.copyOf(data, data.length);
        alteredData[0] ^= 1;
        assertFalse(digitalSignature.verify(alteredData, result.get(), signingKeyPair.getPublic()));

        byte[] alteredSignature = Arrays.copyOf(result.get(), result.get().length);
        alteredSignature[alteredSignature.length - 1] ^= 1;
        assertFalse(digitalSignature.verify(data, alteredSignature, signingKeyPair.getPublic()));
    }

    @Test
    void rejectsWrongPublicKey() throws CryptographyException
    {
        byte[] data = "Orden de prueba".getBytes(StandardCharsets.UTF_8);
        Optional<byte[]> result = digitalSignature.sign(data, signingKeyPair.getPrivate());
        assertTrue(result.isPresent());
        assertFalse(digitalSignature.verify(data, result.get(), otherKeyPair.getPublic()));
    }

    @Test
    void rejectsInvalidInputs() throws CryptographyException, NoSuchAlgorithmException
    {
        byte[] data = "Orden de prueba".getBytes(StandardCharsets.UTF_8);
        Optional<byte[]> result = digitalSignature.sign(data, signingKeyPair.getPrivate());
        assertTrue(result.isPresent());
        assertFalse(digitalSignature.sign(null, signingKeyPair.getPrivate()).isPresent());
        assertFalse(digitalSignature.sign(data, null).isPresent());
        assertFalse(digitalSignature.verify(null, result.get(), signingKeyPair.getPublic()));
        assertFalse(digitalSignature.verify(data, null, signingKeyPair.getPublic()));
        assertFalse(digitalSignature.verify(data, result.get(), null));
        assertFalse(digitalSignature.verify(data, new byte[1], signingKeyPair.getPublic()));

        byte[] outOfRangeSignature = new byte[SIGNATURE_LENGTH];
        Arrays.fill(outOfRangeSignature, (byte) 0xff);
        assertFalse(digitalSignature.verify(data, outOfRangeSignature, signingKeyPair.getPublic()));

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        KeyPair shortKeyPair = generator.generateKeyPair();
        assertFalse(digitalSignature.sign(data, shortKeyPair.getPrivate()).isPresent());
        assertFalse(digitalSignature.verify(data, result.get(), shortKeyPair.getPublic()));
    }
}
