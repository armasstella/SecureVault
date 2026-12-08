package mx.uv.securevault.domain.authentication;

public final class UserCredentials
{
    private final UserIdentity identity;
    private final String passwordHash;
    private final boolean active;

    public UserCredentials(UserIdentity identity, String passwordHash, boolean active)
    {
        this.identity = identity;
        this.passwordHash = passwordHash;
        this.active = active;
    }

    public UserIdentity getIdentity()
    {
        return identity;
    }

    public String getPasswordHash()
    {
        return passwordHash;
    }

    public boolean isActive()
    {
        return active;
    }
}
