package mx.uv.securevault.dataaccess.repository;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.logging.Logger;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;

public final class MfaRepository
{
    private static final int QUERY_TIMEOUT_SECONDS = 5;
    private static final String FIND_SECRET = "SELECT encrypted_mfa_secret FROM users "
        + "WHERE id = ? AND role_code = ? AND active = TRUE";
    private static final String CONSUME_STEP = "UPDATE users SET last_mfa_step = ? "
        + "WHERE id = ? AND role_code = ? AND active = TRUE AND last_mfa_step < ? "
        + "AND encrypted_mfa_secret = ?";
    private static final Logger LOGGER = Logger.getLogger(MfaRepository.class.getName());
    private final MySqlConnectionFactory connectionFactory;

    public MfaRepository(MySqlConnectionFactory connectionFactory)
    {
        this.connectionFactory = connectionFactory;
    }

    public byte[] findEncryptedSecret(UserIdentity identity) throws PersistenceException
    {
        byte[] encryptedSecret = null;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(FIND_SECRET);
             ResultSet rows = querySecret(statement, identity))
        {
            if (rows.next())
            {
                encryptedSecret = rows.getBytes("encrypted_mfa_secret");
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar la configuración MFA. Tipo: "
                + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar la configuración MFA.", exception);
        }

        return encryptedSecret;
    }

    public boolean consumeStep(UserIdentity identity, long step, byte[] encryptedSecret)
        throws PersistenceException
    {
        boolean consumed;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(CONSUME_STEP))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.setLong(1, step);
            statement.setLong(2, identity.getId());
            statement.setString(3, identity.getRole().name());
            statement.setLong(4, step);
            statement.setBytes(5, encryptedSecret);
            consumed = statement.executeUpdate() == 1;
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consumir el intervalo MFA. Tipo: "
                + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consumir el intervalo MFA.", exception);
        }

        return consumed;
    }

    private ResultSet querySecret(PreparedStatement statement, UserIdentity identity) throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        statement.setLong(1, identity.getId());
        statement.setString(2, identity.getRole().name());
        ResultSet rows = statement.executeQuery();

        return rows;
    }
}
