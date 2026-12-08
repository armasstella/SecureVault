package mx.uv.securevault.server.service;

import mx.uv.securevault.domain.authentication.UserIdentity;

public final class PasswordVerification
{
    public enum Status
    {
        FIRST_FACTOR_VERIFIED,
        REJECTED,
        ERROR
    }

    private final Status status;
    private final UserIdentity identity;

    private PasswordVerification(Status status, UserIdentity identity)
    {
        this.status = status;
        this.identity = identity;
    }

    static PasswordVerification verified(UserIdentity identity)
    {
        PasswordVerification verification = new PasswordVerification(Status.FIRST_FACTOR_VERIFIED, identity);

        return verification;
    }

    static PasswordVerification rejected()
    {
        PasswordVerification verification = new PasswordVerification(Status.REJECTED, null);

        return verification;
    }

    static PasswordVerification failed()
    {
        PasswordVerification verification = new PasswordVerification(Status.ERROR, null);

        return verification;
    }

    public Status getStatus()
    {
        return status;
    }

    public UserIdentity getIdentity()
    {
        return identity;
    }
}
