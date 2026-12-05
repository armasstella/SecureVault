package mx.uv.securevault.security.integrity;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import mx.uv.securevault.security.exceptions.CryptographyException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class Sha256HasherTest
{
    private final Sha256Hasher hasher = new Sha256Hasher();

    @Test
    void hashShouldMatchReference() throws CryptographyException
    {
        byte[] data = "abc".getBytes(StandardCharsets.UTF_8);
        byte[] expected = Base64.getDecoder().decode("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");

        assertArrayEquals(expected, hasher.hash(data).get());
    }

    @Test
    void hashShouldAcceptEmptyDataAndRejectNull() throws CryptographyException
    {
        byte[] expected = Base64.getDecoder().decode("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");

        assertArrayEquals(expected, hasher.hash(new byte[0]).get());
        assertFalse(hasher.hash(null).isPresent());
    }
}
