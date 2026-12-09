package mx.uv.securevault.dataaccess.repository;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.util.logging.Logger;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;

public final class RevokedTokenRepository
{
    private static final int QUERY_TIMEOUT_SECONDS = 5;
    private static final int DUPLICATE_KEY = 1062;
    private static final String CHECK_SESSION = "SELECT 1 FROM users WHERE id = ? "
        + "AND role_code = ? AND active = TRUE AND NOT EXISTS "
        + "(SELECT 1 FROM revoked_tokens WHERE token_fingerprint = ?)";
    private static final String REVOKE = "INSERT INTO revoked_tokens "
        + "(token_fingerprint, user_id, revoked_at_ms, expires_at_ms) "
        + "SELECT ?, id, ?, ? FROM users WHERE id = ? AND role_code = ? AND active = TRUE";
    private static final Logger LOGGER = Logger.getLogger(RevokedTokenRepository.class.getName());
    private final MySqlConnectionFactory connectionFactory;

    public RevokedTokenRepository(MySqlConnectionFactory connectionFactory)
    {
        this.connectionFactory = connectionFactory;
    }

    public boolean isSessionAllowed(UserIdentity identity, byte[] fingerprint) throws PersistenceException
    {
        boolean allowed;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(CHECK_SESSION);
             ResultSet rows = querySession(statement, identity, fingerprint))
        {
            allowed = rows.next();
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible comprobar la sesión. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible comprobar la sesión.", exception);
        }
        return allowed;
    }

    public boolean revoke(UserIdentity identity, byte[] fingerprint, long expiresAtMs)
        throws PersistenceException
    {
        boolean revoked = false;
        long revokedAtMs = System.currentTimeMillis();
        if (revokedAtMs < expiresAtMs)
        {
            try (Connection connection = connectionFactory.open();
                 PreparedStatement statement = connection.prepareStatement(REVOKE))
            {
                statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
                statement.setBytes(1, fingerprint);
                statement.setLong(2, revokedAtMs);
                statement.setLong(3, expiresAtMs);
                statement.setLong(4, identity.getId());
                statement.setString(5, identity.getRole().name());
                revoked = statement.executeUpdate() == 1;
            }
            catch (SQLIntegrityConstraintViolationException exception)
            {
                if (exception.getErrorCode() == DUPLICATE_KEY)
                {
                    revoked = false;
                }
                else
                {
                    LOGGER.severe("No fue posible persistir la revocación por una restricción de integridad.");
                    throw new PersistenceException("No fue posible revocar la sesión.", exception);
                }
            }
            catch (SQLException exception)
            {
                LOGGER.severe("No fue posible revocar la sesión. Tipo: " + exception.getClass().getSimpleName());
                throw new PersistenceException("No fue posible revocar la sesión.", exception);
            }
        }
        return revoked;
    }

    private ResultSet querySession(PreparedStatement statement, UserIdentity identity, byte[] fingerprint)
        throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        statement.setLong(1, identity.getId());
        statement.setString(2, identity.getRole().name());
        statement.setBytes(3, fingerprint);
        ResultSet rows = statement.executeQuery();
        return rows;
    }
}
