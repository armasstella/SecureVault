package mx.uv.securevault.domain.primitives;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class ReadOnceBytesTest
{
    @Test
    void readOnceShouldReturnOriginalValueAndClearSource()
    {
        byte[] source = {1, 2, 3, 4};
        byte[] expected = Arrays.copyOf(source, source.length);
        ReadOnceBytes secret = new ReadOnceBytes(source);

        assertArrayEquals(new byte[source.length], source);
        byte[] actual = secret.readOnce();

        assertArrayEquals(expected, actual);
        Arrays.fill(actual, (byte) 0);
        Arrays.fill(expected, (byte) 0);
    }

    @Test
    void secondReadShouldReturnEmptyArray()
    {
        ReadOnceBytes secret = new ReadOnceBytes(new byte[]{1, 2, 3, 4});
        byte[] actual = secret.readOnce();
        Arrays.fill(actual, (byte) 0);

        assertEquals(0, secret.readOnce().length);
    }

    @Test
    void closeShouldPreventReadAndAllowRepeatedClose()
    {
        ReadOnceBytes secret = new ReadOnceBytes(new byte[]{1, 2, 3, 4});
        secret.close();
        secret.close();

        assertEquals(0, secret.readOnce().length);
    }

    @Test
    void nullAndEmptySourcesShouldReturnEmptyArray()
    {
        ReadOnceBytes nullSecret = new ReadOnceBytes(null);
        ReadOnceBytes emptySecret = new ReadOnceBytes(new byte[0]);

        assertEquals(0, nullSecret.readOnce().length);
        assertEquals(0, emptySecret.readOnce().length);
    }

    @Test
    void toStringShouldNotExposeSecret()
    {
        ReadOnceBytes secret = new ReadOnceBytes(new byte[]{1, 2, 3, 4});
        String representation = secret.toString();
        secret.close();

        assertEquals("[REDACTED]", representation);
    }
}
