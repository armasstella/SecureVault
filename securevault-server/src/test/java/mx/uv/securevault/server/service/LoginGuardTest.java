package mx.uv.securevault.server.service;

import java.util.UUID;
import java.util.concurrent.TimeUnit;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LoginGuardTest
{
    private static final int MAX_ATTEMPTS = 5;
    private static final long ATTEMPT_WINDOW_NANOS = TimeUnit.SECONDS.toNanos(60);
    private static final long CHALLENGE_LIFETIME_NANOS = TimeUnit.SECONDS.toNanos(90);
    private final LoginGuard guard = new LoginGuard();

    @Test
    void loginShouldLimitAttemptsAndResetWindow()
    {
        for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++)
        {
            assertTrue(guard.allowLoginAt("operator", 0));
        }
        assertFalse(guard.allowLoginAt("operator", 0));
        assertTrue(guard.allowLoginAt("authorizer", 0));
        assertTrue(guard.allowLoginAt("operator", ATTEMPT_WINDOW_NANOS));
    }

    @Test
    void challengeShouldBeBoundToIdentityAndConsumedOnce()
    {
        UserIdentity identity = new UserIdentity(1, Role.OPERATOR);
        UUID challenge = guard.createChallengeAt(identity, 0);
        assertNotNull(challenge);
        assertSame(identity, guard.consumeChallengeAt(challenge, 1));
        assertNull(guard.consumeChallengeAt(challenge, 2));
    }

    @Test
    void challengeShouldExpire()
    {
        UserIdentity identity = new UserIdentity(1, Role.OPERATOR);
        UUID challenge = guard.createChallengeAt(identity, 0);
        assertNotNull(challenge);
        assertNull(guard.consumeChallengeAt(challenge, CHALLENGE_LIFETIME_NANOS));
    }
}
