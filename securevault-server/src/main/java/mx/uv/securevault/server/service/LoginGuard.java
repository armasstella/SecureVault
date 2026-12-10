package mx.uv.securevault.server.service;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import mx.uv.securevault.domain.authentication.UserIdentity;

public final class LoginGuard
{
    private static final int MAX_ATTEMPTS = 5;
    private static final int MAX_ENTRIES = 4096;
    private static final long ATTEMPT_WINDOW_NANOS = TimeUnit.SECONDS.toNanos(60);
    private static final long CHALLENGE_LIFETIME_NANOS = TimeUnit.SECONDS.toNanos(90);
    private final Map<String, AttemptWindow> attempts = new HashMap<String, AttemptWindow>();
    private final Map<UUID, Challenge> challenges = new HashMap<UUID, Challenge>();

    public synchronized boolean allowLogin(String username)
    {
        boolean allowed = allowLoginAt(username, System.nanoTime());
        return allowed;
    }

    synchronized boolean allowLoginAt(String username, long now)
    {
        boolean allowed = false;
        AttemptWindow window = attempts.get(username);
        if (window != null && now - window.startedAt >= ATTEMPT_WINDOW_NANOS)
        {
            attempts.remove(username);
            window = null;
        }
        if (window == null)
        {
            if (attempts.size() >= MAX_ENTRIES)
            {
                removeExpiredAttempts(now);
            }
            if (attempts.size() < MAX_ENTRIES)
            {
                window = new AttemptWindow(now);
                attempts.put(username, window);
            }
        }
        if (window != null && window.count < MAX_ATTEMPTS)
        {
            window.count++;
            allowed = true;
        }
        return allowed;
    }

    public synchronized UUID createChallenge(UserIdentity identity)
    {
        UUID challenge = createChallengeAt(identity, System.nanoTime());
        return challenge;
    }

    synchronized UUID createChallengeAt(UserIdentity identity, long now)
    {
        UUID id = null;
        removeExpiredChallenges(now);
        if (challenges.size() < MAX_ENTRIES)
        {
            UUID candidate = UUID.randomUUID();
            if (!challenges.containsKey(candidate))
            {
                challenges.put(candidate, new Challenge(identity, now));
                id = candidate;
            }
        }
        return id;
    }

    public synchronized UserIdentity consumeChallenge(UUID id)
    {
        UserIdentity identity = consumeChallengeAt(id, System.nanoTime());
        return identity;
    }

    synchronized UserIdentity consumeChallengeAt(UUID id, long now)
    {
        UserIdentity identity = null;
        Challenge challenge = challenges.remove(id);
        if (challenge != null && now - challenge.createdAt < CHALLENGE_LIFETIME_NANOS)
        {
            identity = challenge.identity;
        }
        return identity;
    }

    private void removeExpiredAttempts(long now)
    {
        Iterator<AttemptWindow> iterator = attempts.values().iterator();
        while (iterator.hasNext())
        {
            if (now - iterator.next().startedAt >= ATTEMPT_WINDOW_NANOS)
            {
                iterator.remove();
            }
        }
    }

    private void removeExpiredChallenges(long now)
    {
        Iterator<Challenge> iterator = challenges.values().iterator();
        while (iterator.hasNext())
        {
            if (now - iterator.next().createdAt >= CHALLENGE_LIFETIME_NANOS)
            {
                iterator.remove();
            }
        }
    }

    private static final class AttemptWindow
    {
        private final long startedAt;
        private int count;

        private AttemptWindow(long startedAt)
        {
            this.startedAt = startedAt;
        }
    }

    private static final class Challenge
    {
        private final UserIdentity identity;
        private final long createdAt;

        private Challenge(UserIdentity identity, long createdAt)
        {
            this.identity = identity;
            this.createdAt = createdAt;
        }
    }
}
