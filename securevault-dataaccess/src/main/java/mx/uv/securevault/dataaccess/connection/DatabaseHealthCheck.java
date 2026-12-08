package mx.uv.securevault.dataaccess.connection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.logging.Logger;

public final class DatabaseHealthCheck
{
    private static final String SESSION_QUERY = "SELECT CURRENT_USER(), DATABASE(), @@session.sql_mode, "
        + "@@session.max_allowed_packet, (SELECT COUNT(*) FROM roles WHERE code IN (?, ?, ?))";
    private static final String TLS_QUERY = "SHOW SESSION STATUS LIKE 'Ssl_cipher'";
    private static final String EXPECTED_ACCOUNT = "securevault_app@localhost";
    private static final String EXPECTED_DATABASE = "securevault";
    private static final int EXPECTED_ROLES = 3;
    private static final int MIN_PACKET_BYTES = 8 * 1024 * 1024;
    private static final int QUERY_TIMEOUT_SECONDS = 5;
    private static final Logger LOGGER = Logger.getLogger(DatabaseHealthCheck.class.getName());

    private final MySqlConnectionFactory connectionFactory;

    public DatabaseHealthCheck(MySqlConnectionFactory connectionFactory)
    {
        this.connectionFactory = connectionFactory;
    }

    public boolean verify()
    {
        boolean valid = false;
        try (Connection connection = connectionFactory.open();
             PreparedStatement session = connection.prepareStatement(SESSION_QUERY);
             PreparedStatement tls = connection.prepareStatement(TLS_QUERY);
             ResultSet sessionResult = querySession(session);
             ResultSet tlsResult = queryTransport(tls))
        {
            valid = isValidSession(sessionResult) && isEncrypted(tlsResult);
            if (!valid)
            {
                LOGGER.severe("La sesión MySQL no cumple la configuración de seguridad requerida.");
            }
        }
        catch (SQLException exception)
        {
            valid = false;
            LOGGER.severe("No fue posible establecer o comprobar la conexión JDBC. Tipo: "
                + exception.getClass().getSimpleName());
        }

        if (valid)
        {
            LOGGER.info("Conexión JDBC verificada: cuenta, esquema, modo estricto, roles y TLS.");
        }

        return valid;
    }

    private ResultSet querySession(PreparedStatement statement) throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        statement.setString(1, "OPERATOR");
        statement.setString(2, "AUTHORIZER");
        statement.setString(3, "AUDITOR");
        ResultSet result = statement.executeQuery();

        return result;
    }

    private ResultSet queryTransport(PreparedStatement statement) throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        ResultSet result = statement.executeQuery();

        return result;
    }

    private boolean isValidSession(ResultSet result) throws SQLException
    {
        boolean valid = false;
        if (result.next())
        {
            valid = EXPECTED_ACCOUNT.equals(result.getString(1))
                && EXPECTED_DATABASE.equals(result.getString(2))
                && Arrays.asList(result.getString(3).split(",")).contains("STRICT_ALL_TABLES")
                && result.getLong(4) >= MIN_PACKET_BYTES
                && result.getInt(5) == EXPECTED_ROLES;
        }

        return valid;
    }

    private boolean isEncrypted(ResultSet result) throws SQLException
    {
        boolean valid = false;
        if (result.next())
        {
            String cipher = result.getString(2);
            valid = cipher != null && !cipher.isEmpty();
        }

        return valid;
    }
}
