package mx.uv.securevault.dataaccess.repository;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.util.logging.Logger;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.order.Order;
import mx.uv.securevault.domain.order.OrderSignatureEncoder;
import mx.uv.securevault.domain.order.SignedOrder;
import mx.uv.securevault.domain.order.SigningKey;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class OrderRepository
{
    private static final int QUERY_TIMEOUT_SECONDS = 5;
    private static final int DUPLICATE_KEY = 1062;
    private static final String FIND_KEY = "SELECT signing_public_key, signing_key_fingerprint FROM users "
        + "WHERE id = ? AND role_code = ? AND active = TRUE";
    private static final String INSERT_ORDER = "INSERT INTO orders (id, operator_id, created_at_ms, format_version, "
        + "encrypted_data, encrypted_document, document_hash, operator_signature, operator_key_fingerprint) "
        + "SELECT ?, id, ?, ?, ?, ?, ?, ?, ? FROM users WHERE id = ? AND role_code = ? "
        + "AND active = TRUE AND signing_key_fingerprint = ?";
    private static final Logger LOGGER = Logger.getLogger(OrderRepository.class.getName());
    private final MySqlConnectionFactory connectionFactory;
    private final AuditChainRepository audit;

    public OrderRepository(MySqlConnectionFactory connectionFactory, AuditChainRepository audit)
    {
        this.connectionFactory = connectionFactory;
        this.audit = audit;
    }

    public SigningKey findSigningKey(UserIdentity identity) throws PersistenceException
    {
        SigningKey key = null;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(FIND_KEY);
             ResultSet rows = queryKey(statement, identity))
        {
            if (rows.next())
            {
                key = SigningKey.create(rows.getBytes("signing_public_key"), rows.getBytes("signing_key_fingerprint"));
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar la llave pública registrada. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar la llave pública.", exception);
        }
        return key;
    }

    public Registration store(EncryptedOrder encrypted) throws PersistenceException
    {
        Registration registration;
        try (Connection connection = connectionFactory.open())
        {
            connection.setAutoCommit(false);
            registration = storeTransaction(connection, encrypted);
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible utilizar la conexión para registrar la orden. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible registrar la orden.", exception);
        }
        return registration;
    }

    private ResultSet queryKey(PreparedStatement statement, UserIdentity identity) throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        statement.setLong(1, identity.getId());
        statement.setString(2, identity.getRole().name());
        ResultSet rows = statement.executeQuery();
        return rows;
    }

    private Registration storeTransaction(Connection connection, EncryptedOrder encrypted)
    {
        Registration registration = Registration.ERROR;
        try
        {
            registration = insert(connection, encrypted);
            if (registration == Registration.STORED)
            {
                if (audit.appendRegistration(connection, encrypted.getSignedOrder().getOrder()))
                {
                    connection.commit();
                }
                else
                {
                    connection.rollback();
                    registration = Registration.ERROR;
                }
            }
            else
            {
                connection.rollback();
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible completar la transacción de registro. Tipo: " + exception.getClass().getSimpleName());
            rollback(connection);
            registration = Registration.ERROR;
        }
        catch (PersistenceException exception)
        {
            rollback(connection);
            registration = Registration.ERROR;
        }
        catch (CryptographyException exception)
        {
            rollback(connection);
            registration = Registration.ERROR;
        }
        return registration;
    }

    private Registration insert(Connection connection, EncryptedOrder encrypted) throws PersistenceException
    {
        Registration registration;
        SignedOrder signed = encrypted.getSignedOrder();
        Order order = signed.getOrder();
        try (PreparedStatement statement = connection.prepareStatement(INSERT_ORDER))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.setBytes(1, order.getId().toBytes());
            statement.setLong(2, order.getCreatedAtMs());
            statement.setInt(3, OrderSignatureEncoder.FORMAT_VERSION);
            statement.setBytes(4, encrypted.getEncryptedData());
            statement.setBytes(5, encrypted.getEncryptedDocument());
            statement.setBytes(6, order.getDocumentHash());
            statement.setBytes(7, signed.getSignature());
            statement.setBytes(8, signed.getKeyFingerprint());
            statement.setLong(9, order.getOperatorId());
            statement.setString(10, Role.OPERATOR.name());
            statement.setBytes(11, signed.getKeyFingerprint());
            registration = Registration.REJECTED;
            if (statement.executeUpdate() == 1)
            {
                registration = Registration.STORED;
            }
        }
        catch (SQLIntegrityConstraintViolationException exception)
        {
            if (exception.getErrorCode() == DUPLICATE_KEY)
            {
                registration = Registration.CONFLICT;
            }
            else
            {
                LOGGER.severe("Una restricción de integridad impidió registrar la orden.");
                throw new PersistenceException("No fue posible insertar la orden.", exception);
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible insertar la orden. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible insertar la orden.", exception);
        }
        return registration;
    }

    private void rollback(Connection connection)
    {
        try
        {
            connection.rollback();
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No se pudo confirmar la reversión de la transacción. Tipo: " + exception.getClass().getSimpleName());
        }
    }

    public enum Registration
    {
        STORED,
        CONFLICT,
        REJECTED,
        ERROR
    }
}
