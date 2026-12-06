package mx.uv.securevault.contracts.communication;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public final class ConnectionRateLimiter
{
    private static final long WINDOW_NANOS = TimeUnit.MINUTES.toNanos(1);
    private static final int MAX_TRACKED_ADDRESSES = 4096;

    private final Map<InetAddress, Window> windows = new HashMap<>();
    private final int maxConnections;

    public ConnectionRateLimiter(int maxConnections)
    {
        this.maxConnections = maxConnections;
    }

    public boolean allow(InetAddress address)
    {
        boolean allowed = allowAt(address, System.nanoTime());

        return allowed;
    }

    synchronized boolean allowAt(InetAddress address, long now)
    {
        boolean allowed = false;
        if (address != null && maxConnections > 0)
        {
            Window window = windows.get(address);
            if (window == null)
            {
                if (windows.size() >= MAX_TRACKED_ADDRESSES)
                {
                    removeExpired(now);
                }
                if (windows.size() < MAX_TRACKED_ADDRESSES)
                {
                    window = new Window(now);
                    windows.put(address, window);
                }
            }
            if (window != null)
            {
                if (isExpired(window, now))
                {
                    window.startedAt = now;
                    window.connections = 0;
                }
                if (window.connections < maxConnections)
                {
                    window.connections++;
                    allowed = true;
                }
            }
        }

        return allowed;
    }

    private void removeExpired(long now)
    {
        Iterator<Window> iterator = windows.values().iterator();
        while (iterator.hasNext())
        {
            Window window = iterator.next();
            if (isExpired(window, now))
            {
                iterator.remove();
            }
        }
    }

    private boolean isExpired(Window window, long now)
    {
        boolean expired = now - window.startedAt >= WINDOW_NANOS;

        return expired;
    }

    private static final class Window
    {
        private long startedAt;
        private int connections;

        private Window(long startedAt)
        {
            this.startedAt = startedAt;
        }
    }
}
