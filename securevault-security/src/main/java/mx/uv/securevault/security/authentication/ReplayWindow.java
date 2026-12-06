package mx.uv.securevault.security.authentication;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;

public final class ReplayWindow
{
    private static final long WINDOW_MS = 60000L;
    private static final int MAX_ENTRIES = 10000;
    private final Map<UUID, Long> accepted = new HashMap<>();

    public synchronized boolean accept(UUID nonce, long timestamp)
    {
        boolean valid = false;
        long now = System.currentTimeMillis();
        if (nonce != null && timestamp >= now - WINDOW_MS && timestamp <= now + WINDOW_MS)
        {
            removeExpired(now);
            if (accepted.size() < MAX_ENTRIES && !accepted.containsKey(nonce))
            {
                accepted.put(nonce, timestamp + WINDOW_MS);
                valid = true;
            }
        }

        return valid;
    }

    private void removeExpired(long now)
    {
        Iterator<Map.Entry<UUID, Long>> iterator = accepted.entrySet().iterator();
        while (iterator.hasNext())
        {
            Map.Entry<UUID, Long> entry = iterator.next();
            if (entry.getValue() < now)
            {
                iterator.remove();
            }
        }
    }
}
