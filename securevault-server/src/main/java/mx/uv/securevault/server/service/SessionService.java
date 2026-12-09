package mx.uv.securevault.server.service;

import java.security.GeneralSecurityException;
import mx.uv.securevault.dataaccess.repository.RevokedTokenRepository;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.Sha256Hasher;

public final class SessionService
{
    private final JwtTokenService tokens;
    private final RevokedTokenRepository revocations;
    private final Sha256Hasher hasher = new Sha256Hasher();

    public SessionService(JwtTokenService tokens, RevokedTokenRepository revocations)
    {
        this.tokens = tokens;
        this.revocations = revocations;
    }

    public String issue(UserIdentity identity) throws GeneralSecurityException
    {
        String token = tokens.issue(identity);
        return token;
    }

    public UserIdentity validate(String token)
        throws GeneralSecurityException, CryptographyException, PersistenceException
    {
        UserIdentity identity = null;
        JwtClaims claims = tokens.verify(token);
        if (claims != null)
        {
            byte[] fingerprint = fingerprint(token);
            if (revocations.isSessionAllowed(claims.getIdentity(), fingerprint)
                && System.currentTimeMillis() < claims.getExpiresAtMs())
            {
                identity = claims.getIdentity();
            }
        }
        return identity;
    }

    public boolean revoke(String token)
        throws GeneralSecurityException, CryptographyException, PersistenceException
    {
        boolean revoked = false;
        JwtClaims claims = tokens.verify(token);
        if (claims != null)
        {
            byte[] fingerprint = fingerprint(token);
            if (revocations.isSessionAllowed(claims.getIdentity(), fingerprint))
            {
                revoked = revocations.revoke(claims.getIdentity(), fingerprint, claims.getExpiresAtMs());
            }
        }
        return revoked;
    }

    private byte[] fingerprint(String token) throws CryptographyException
    {
        byte[] fingerprint = hasher.hashUtf8(token);
        if (fingerprint == null)
        {
            throw new CryptographyException("No fue posible calcular la huella del token.");
        }
        return fingerprint;
    }
}
