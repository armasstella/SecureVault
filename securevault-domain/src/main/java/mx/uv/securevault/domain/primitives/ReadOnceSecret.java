package mx.uv.securevault.domain.primitives;

import java.util.Arrays;

public final class ReadOnceSecret implements AutoCloseable
{
    private transient char[] value;

    public ReadOnceSecret(char[] source)
    {
        if (source != null && source.length > 0)
        {
            value = Arrays.copyOf(source, source.length);
            Arrays.fill(source, '\0');
        }
    }

    public synchronized char[] readOnce()
    {
        char[] secret = new char[0];

        if (value != null)
        {
            secret = Arrays.copyOf(value, value.length);
            close();
        }

        return secret;
    }

    @Override
    public synchronized void close()
    {
        if (value != null)
        {
            Arrays.fill(value, '\0');
            value = null;
        }
    }

    @Override
    public String toString()
    {
        return "[REDACTED]";
    }
}
