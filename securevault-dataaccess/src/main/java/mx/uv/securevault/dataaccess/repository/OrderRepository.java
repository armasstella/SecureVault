package mx.uv.securevault.dataaccess.repository;

import java.sql.Connection;
import java.util.ArrayList;
import java.util.List;
import mx.uv.securevault.dataaccess.model.OrderPersistenceResult;
import mx.uv.securevault.dataaccess.model.StoredOrder;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.domain.order.OrderDecision;
import mx.uv.securevault.domain.order.SignedDecision;
import mx.uv.securevault.domain.primitives.OrderId;
import mx.uv.securevault.dataaccess.model.EncryptedOrder;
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
    private static final String FIND_HISTORICAL_KEY = "SELECT signing_public_key, signing_key_fingerprint FROM users "
        + "WHERE id = ? AND role_code = ?";
    private static final String LIST_PENDING = "SELECT id FROM orders WHERE status = ? AND operator_id <> ? "
        + "ORDER BY created_at_ms, id LIMIT ?";
    private static final String FIND_PENDING = "SELECT id, operator_id, created_at_ms, format_version, encrypted_data, "
        + "encrypted_document, document_hash, operator_signature, operator_key_fingerprint "
        + "FROM orders WHERE id = ? AND status = ?";
    private static final String UPDATE_DECISION = "UPDATE orders SET status = ?, authorizer_id = ?, decided_at_ms = ?, "
        + "authorizer_signature = ?, authorizer_key_fingerprint = ? WHERE id = ? AND status = ? "
        + "AND operator_id <> ? AND operator_id = ? AND created_at_ms = ? AND format_version = ? "
        + "AND encrypted_data = ? AND encrypted_document = ? AND document_hash = ? "
        + "AND operator_signature = ? AND operator_key_fingerprint = ? "
        + "AND EXISTS (SELECT 1 FROM users WHERE id = ? AND role_code = ? AND active = TRUE AND signing_key_fingerprint = ?)";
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
        SigningKey key = findKey(identity, FIND_KEY);
        return key;
    }

    public SigningKey findHistoricalSigningKey(UserIdentity identity) throws PersistenceException
    {
        SigningKey key = findKey(identity, FIND_HISTORICAL_KEY);
        return key;
    }

    public OrderPersistenceResult store(EncryptedOrder encrypted) throws PersistenceException
    {
        OrderPersistenceResult registration;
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

    public List<byte[]> listPending(long authorizerId, int maximum) throws PersistenceException
    {
        List<byte[]> ids = new ArrayList<byte[]>();
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(LIST_PENDING))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.setString(1, OrderStatus.PENDING.name());
            statement.setLong(2, authorizerId);
            statement.setInt(3, maximum);
            readPendingIds(statement, ids);
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar las órdenes pendientes. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar las órdenes pendientes.", exception);
        }
        return ids;
    }

    public StoredOrder findPending(OrderId id) throws PersistenceException
    {
        StoredOrder order = null;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(FIND_PENDING))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.setBytes(1, id.toBytes());
            statement.setString(2, OrderStatus.PENDING.name());
            order = readPendingOrder(statement, id);
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar el detalle de la orden. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar la orden.", exception);
        }
        return order;
    }

    public OrderPersistenceResult decide(StoredOrder original, SignedDecision signedDecision) throws PersistenceException
    {
        OrderPersistenceResult registration;
        try (Connection connection = connectionFactory.open())
        {
            connection.setAutoCommit(false);
            registration = decideTransaction(connection, original, signedDecision);
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible utilizar la conexión para registrar la decisión. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible registrar la decisión.", exception);
        }
        return registration;
    }

    private SigningKey findKey(UserIdentity identity, String query) throws PersistenceException
    {
        SigningKey key = null;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(query);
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

    private void readPendingIds(PreparedStatement statement, List<byte[]> ids) throws PersistenceException
    {
        try (ResultSet rows = statement.executeQuery())
        {
            while (rows.next())
            {
                ids.add(rows.getBytes("id"));
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible leer los identificadores de las órdenes pendientes.");
            throw new PersistenceException("No fue posible consultar las órdenes pendientes.", exception);
        }
    }

    private StoredOrder readPendingOrder(PreparedStatement statement, OrderId id) throws PersistenceException
    {
        StoredOrder order = null;
        try (ResultSet rows = statement.executeQuery())
        {
            if (rows.next())
            {
                StoredOrder.Metadata metadata = new StoredOrder.Metadata(rows.getLong("operator_id"),
                    rows.getLong("created_at_ms"), rows.getInt("format_version"));
                StoredOrder.Proof proof = new StoredOrder.Proof(rows.getBytes("document_hash"),
                    rows.getBytes("operator_signature"), rows.getBytes("operator_key_fingerprint"));
                StoredOrder.Content content = new StoredOrder.Content(rows.getBytes("encrypted_data"),
                    rows.getBytes("encrypted_document"), proof);
                order = new StoredOrder(id, metadata, content);
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible leer los datos de la orden almacenada.");
            throw new PersistenceException("No fue posible consultar la orden.", exception);
        }
        return order;
    }

    private OrderPersistenceResult decideTransaction(Connection connection, StoredOrder original, SignedDecision signedDecision)
    {
        OrderPersistenceResult registration = OrderPersistenceResult.ERROR;
        try
        {
            registration = updateDecision(connection, original, signedDecision);
            if (registration == OrderPersistenceResult.STORED)
            {
                if (audit.appendDecision(connection, original.getId(), signedDecision.getDecision()))
                {
                    connection.commit();
                }
                else
                {
                    connection.rollback();
                    registration = OrderPersistenceResult.ERROR;
                }
            }
            else
            {
                connection.rollback();
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible completar la transacción de decisión. Tipo: " + exception.getClass().getSimpleName());
            rollback(connection);
            registration = OrderPersistenceResult.ERROR;
        }
        catch (PersistenceException exception)
        {
            rollback(connection);
            registration = OrderPersistenceResult.ERROR;
        }
        catch (CryptographyException exception)
        {
            rollback(connection);
            registration = OrderPersistenceResult.ERROR;
        }
        return registration;
    }

    private OrderPersistenceResult updateDecision(Connection connection, StoredOrder original, SignedDecision signedDecision)
        throws PersistenceException
    {
        OrderPersistenceResult registration = OrderPersistenceResult.CONFLICT;
        try (PreparedStatement statement = connection.prepareStatement(UPDATE_DECISION))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            OrderDecision decision = signedDecision.getDecision();
            statement.setString(1, decision.getStatus().name());
            statement.setLong(2, decision.getAuthorizerId());
            statement.setLong(3, decision.getDecidedAtMs());
            statement.setBytes(4, signedDecision.getSignature());
            statement.setBytes(5, signedDecision.getKeyFingerprint());
            bindOriginal(statement, original, decision.getAuthorizerId());
            statement.setLong(17, decision.getAuthorizerId());
            statement.setString(18, Role.AUTHORIZER.name());
            statement.setBytes(19, signedDecision.getKeyFingerprint());
            if (statement.executeUpdate() == 1)
            {
                registration = OrderPersistenceResult.STORED;
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible actualizar la decisión de la orden. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible registrar la decisión.", exception);
        }
        return registration;
    }

    private void bindOriginal(PreparedStatement statement, StoredOrder original, long authorizerId) throws SQLException
    {
        StoredOrder.Metadata metadata = original.getMetadata();
        StoredOrder.Content content = original.getContent();
        StoredOrder.Proof proof = content.getProof();
        statement.setBytes(6, original.getId().toBytes());
        statement.setString(7, OrderStatus.PENDING.name());
        statement.setLong(8, authorizerId);
        statement.setLong(9, metadata.getOperatorId());
        statement.setLong(10, metadata.getCreatedAtMs());
        statement.setInt(11, metadata.getFormatVersion());
        statement.setBytes(12, content.getEncryptedOrderData());
        statement.setBytes(13, content.getEncryptedDocument());
        statement.setBytes(14, proof.getDocumentHash());
        statement.setBytes(15, proof.getOperatorSignature());
        statement.setBytes(16, proof.getOperatorKeyFingerprint());
    }

    private ResultSet queryKey(PreparedStatement statement, UserIdentity identity) throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        statement.setLong(1, identity.getId());
        statement.setString(2, identity.getRole().name());
        ResultSet rows = statement.executeQuery();
        return rows;
    }

    private OrderPersistenceResult storeTransaction(Connection connection, EncryptedOrder encrypted)
    {
        OrderPersistenceResult registration = OrderPersistenceResult.ERROR;
        try
        {
            registration = insert(connection, encrypted);
            if (registration == OrderPersistenceResult.STORED)
            {
                if (audit.appendRegistration(connection, encrypted.getSignedOrder().getOrder()))
                {
                    connection.commit();
                }
                else
                {
                    connection.rollback();
                    registration = OrderPersistenceResult.ERROR;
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
            registration = OrderPersistenceResult.ERROR;
        }
        catch (PersistenceException exception)
        {
            rollback(connection);
            registration = OrderPersistenceResult.ERROR;
        }
        catch (CryptographyException exception)
        {
            rollback(connection);
            registration = OrderPersistenceResult.ERROR;
        }
        return registration;
    }

    private OrderPersistenceResult insert(Connection connection, EncryptedOrder encrypted) throws PersistenceException
    {
        OrderPersistenceResult registration;
        SignedOrder signed = encrypted.getSignedOrder();
        Order order = signed.getOrder();
        try (PreparedStatement statement = connection.prepareStatement(INSERT_ORDER))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.setBytes(1, order.getId().toBytes());
            statement.setLong(2, order.getCreatedAtMs());
            statement.setInt(3, OrderSignatureEncoder.FORMAT_VERSION);
            statement.setBytes(4, encrypted.getEncryptedOrderData());
            statement.setBytes(5, encrypted.getEncryptedDocument());
            statement.setBytes(6, order.getDocumentHash());
            statement.setBytes(7, signed.getSignature());
            statement.setBytes(8, signed.getKeyFingerprint());
            statement.setLong(9, order.getOperatorId());
            statement.setString(10, Role.OPERATOR.name());
            statement.setBytes(11, signed.getKeyFingerprint());
            registration = OrderPersistenceResult.REJECTED;
            if (statement.executeUpdate() == 1)
            {
                registration = OrderPersistenceResult.STORED;
            }
        }
        catch (SQLIntegrityConstraintViolationException exception)
        {
            if (exception.getErrorCode() == DUPLICATE_KEY)
            {
                registration = OrderPersistenceResult.CONFLICT;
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

}
