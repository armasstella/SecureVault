package mx.uv.securevault.domain.authentication;

public final class UserIdentity
{
    private final long id;
    private final Role role;

    public UserIdentity(long id, Role role)
    {
        this.id = id;
        this.role = role;
    }

    public long getId()
    {
        return id;
    }

    public Role getRole()
    {
        return role;
    }
}
