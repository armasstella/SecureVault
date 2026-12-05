package mx.uv.securevault.domain.primitives;

import java.util.Arrays;

public final class ReadOnceBytes implements AutoCloseable
{
    private transient byte[] value;

    public ReadOnceBytes(byte[] source)
    {
        if (source != null && source.length > 0)
        {
            value = Arrays.copyOf(source, source.length);
            Arrays.fill(source, (byte) 0);
        }
    }

    public synchronized byte[] readOnce()
    {
        byte[] secret = new byte[0];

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
            Arrays.fill(value, (byte) 0);
            value = null;
        }
    }

    @Override
    public String toString()
    {
        return "[REDACTED]";
    }
}
