package mx.uv.securevault.dataaccess.repository;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.logging.Logger;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserCredentials;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.primitives.Username;
import mx.uv.securevault.domain.repository.IUserRepository;

public final class UserRepository implements IUserRepository
{
    private static final int QUERY_TIMEOUT_SECONDS = 5;
    private static final String FIND_BY_USERNAME =
        "SELECT id, role_code, password_hash, active FROM users WHERE username = ?";
    private static final Logger LOGGER = Logger.getLogger(UserRepository.class.getName());
    private final MySqlConnectionFactory connectionFactory;

    public UserRepository(MySqlConnectionFactory connectionFactory)
    {
        this.connectionFactory = connectionFactory;
    }

    @Override
    public UserCredentials findByUsername(Username username) throws PersistenceException
    {
        UserCredentials credentials = null;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(FIND_BY_USERNAME);
             ResultSet rows = executeQuery(statement, username))
        {
            if (rows.next())
            {
                credentials = mapCredentials(rows);
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar las credenciales. Tipo: "
                + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar las credenciales.", exception);
        }

        return credentials;
    }

    private ResultSet executeQuery(PreparedStatement statement, Username username) throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        statement.setString(1, username.getValue());
        ResultSet rows = statement.executeQuery();

        return rows;
    }

    private UserCredentials mapCredentials(ResultSet rows) throws SQLException, PersistenceException
    {
        long id = rows.getLong("id");
        Role role = findRole(rows.getString("role_code"));
        if (id <= 0 || role == null)
        {
            LOGGER.severe("La identidad almacenada no cumple las reglas del dominio.");
            throw new PersistenceException("La identidad almacenada no es válida.");
        }
        UserIdentity identity = new UserIdentity(id, role);
        UserCredentials credentials = new UserCredentials(identity, rows.getString("password_hash"),
            rows.getBoolean("active"));

        return credentials;
    }
    private Role findRole(String roleCode)
    {
        Role matchedRole = null;
        for (Role role : Role.values())
        {
            if (role.name().equals(roleCode))
            {
                matchedRole = role;
            }
        }

        return matchedRole;
    }
}
