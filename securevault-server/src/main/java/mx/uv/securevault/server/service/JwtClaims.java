package mx.uv.securevault.server.service;

import mx.uv.securevault.domain.authentication.UserIdentity;

public final class JwtClaims
{
    private final UserIdentity identity;
    private final long expiresAtMs;

    JwtClaims(UserIdentity identity, long expiresAtMs)
    {
        this.identity = identity;
        this.expiresAtMs = expiresAtMs;
    }

    public UserIdentity getIdentity()
    {
        return identity;
    }

    public long getExpiresAtMs()
    {
        return expiresAtMs;
    }
}
