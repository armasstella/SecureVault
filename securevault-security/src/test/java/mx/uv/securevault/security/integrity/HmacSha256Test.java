package mx.uv.securevault.security.integrity;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import mx.uv.securevault.security.exceptions.CryptographyException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HmacSha256Test
{
    private final HmacSha256 hmac = new HmacSha256();

    @Test
    void generateShouldMatchReference() throws CryptographyException
    {
        byte[] key = new byte[131];
        Arrays.fill(key, (byte) 0xaa);
        byte[] data = "Test Using Larger Than Block-Size Key - Hash Key First".getBytes(StandardCharsets.UTF_8);
        byte[] expected = Base64.getDecoder().decode("YOQxWR7gtn8Niiaqy/W3f44LxiE3KMUUBUYEDw7jf1Q=");

        byte[] actual = hmac.generate(data, key).get();
        assertArrayEquals(expected, actual);
        assertTrue(hmac.verify(data, key, expected));
        Arrays.fill(key, (byte) 0);
        Arrays.fill(actual, (byte) 0);
    }

    @Test
    void verifyShouldRejectModifiedDataKeyAndMac() throws CryptographyException
    {
        byte[] key = new byte[32];
        byte[] wrongKey = new byte[32];
        Arrays.fill(key, (byte) 1);
        Arrays.fill(wrongKey, (byte) 2);
        byte[] data = "Original".getBytes(StandardCharsets.UTF_8);
        byte[] modified = "Modified".getBytes(StandardCharsets.UTF_8);
        byte[] mac = hmac.generate(data, key).get();

        assertTrue(hmac.verify(data, key, mac));
        assertFalse(hmac.verify(modified, key, mac));
        assertFalse(hmac.verify(data, wrongKey, mac));

        mac[0] = (byte) (mac[0] ^ 1);
        assertFalse(hmac.verify(data, key, mac));
        Arrays.fill(key, (byte) 0);
        Arrays.fill(wrongKey, (byte) 0);
        Arrays.fill(mac, (byte) 0);
    }

    @Test
    void invalidInputsShouldBeRejected() throws CryptographyException
    {
        byte[] data = "Test".getBytes(StandardCharsets.UTF_8);
        byte[] key = new byte[32];
        byte[] shortKey = new byte[31];
        Arrays.fill(key, (byte) 1);
        Arrays.fill(shortKey, (byte) 1);

        assertFalse(hmac.generate(data, shortKey).isPresent());
        assertFalse(hmac.generate(data, null).isPresent());
        assertFalse(hmac.generate(null, key).isPresent());
        assertFalse(hmac.verify(data, key, new byte[31]));
        assertFalse(hmac.verify(data, key, null));
        Arrays.fill(key, (byte) 0);
        Arrays.fill(shortKey, (byte) 0);
    }
}
