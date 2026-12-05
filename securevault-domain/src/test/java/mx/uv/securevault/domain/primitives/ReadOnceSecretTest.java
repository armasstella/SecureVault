package mx.uv.securevault.domain.primitives;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class ReadOnceSecretTest
{
    @Test
    void readOnceShouldReturnOriginalValueAndClearSource()
    {
        char[] source = {'A', 'b', '1', '!'};
        char[] expected = Arrays.copyOf(source, source.length);
        ReadOnceSecret secret = new ReadOnceSecret(source);

        assertArrayEquals(new char[source.length], source);
        char[] actual = secret.readOnce();

        assertArrayEquals(expected, actual);
        Arrays.fill(actual, '\0');
        Arrays.fill(expected, '\0');
    }

    @Test
    void secondReadShouldReturnEmptyArray()
    {
        ReadOnceSecret secret = new ReadOnceSecret(new char[]{'A', 'b', '1', '!'});
        char[] actual = secret.readOnce();
        Arrays.fill(actual, '\0');

        assertEquals(0, secret.readOnce().length);
    }

    @Test
    void closeShouldPreventReadAndAllowRepeatedClose()
    {
        ReadOnceSecret secret = new ReadOnceSecret(new char[]{'A', 'b', '1', '!'});
        secret.close();
        secret.close();

        assertEquals(0, secret.readOnce().length);
    }

    @Test
    void nullAndEmptySourcesShouldReturnEmptyArray()
    {
        ReadOnceSecret nullSecret = new ReadOnceSecret(null);
        ReadOnceSecret emptySecret = new ReadOnceSecret(new char[0]);

        assertEquals(0, nullSecret.readOnce().length);
        assertEquals(0, emptySecret.readOnce().length);
    }

    @Test
    void toStringShouldNotExposeSecret()
    {
        ReadOnceSecret secret = new ReadOnceSecret(new char[]{'A', 'b', '1', '!'});
        String representation = secret.toString();
        secret.close();

        assertEquals("[REDACTED]", representation);
    }
}
