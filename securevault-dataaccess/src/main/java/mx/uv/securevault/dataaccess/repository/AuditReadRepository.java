package mx.uv.securevault.dataaccess.repository;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.dataaccess.model.AuditableOrder;
import mx.uv.securevault.dataaccess.model.AuditEventRecord;
import mx.uv.securevault.dataaccess.model.AuditEventType;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.dataaccess.model.StoredOrder;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.primitives.OrderId;

public final class AuditReadRepository
{
    private static final int QUERY_TIMEOUT_SECONDS = 5;
    private static final String FIRST_ORDERS = "SELECT id FROM orders ORDER BY id LIMIT ?";
    private static final String NEXT_ORDERS = "SELECT id FROM orders WHERE id > ? ORDER BY id LIMIT ?";
    private static final String FIND_ORDER = "SELECT o.operator_id, o.created_at_ms, o.format_version, o.encrypted_data, "
        + "o.encrypted_document, o.document_hash, o.operator_signature, o.operator_key_fingerprint, o.status, "
        + "o.authorizer_id, o.decided_at_ms, o.authorizer_signature, o.authorizer_key_fingerprint, "
        + "(SELECT COUNT(*) FROM security_audit_log a WHERE a.order_id = o.id) AS event_count, "
        + "(SELECT COUNT(*) FROM security_audit_log a WHERE a.order_id = o.id AND a.event_code = ? "
        + "AND a.result = ? AND a.user_id = o.operator_id) AS registration_count, "
        + "(SELECT COUNT(*) FROM security_audit_log a WHERE a.order_id = o.id AND a.event_code = "
        + "CASE o.status WHEN ? THEN ? WHEN ? THEN ? ELSE NULL END AND a.result = ? "
        + "AND a.user_id = o.authorizer_id) AS decision_count FROM orders o WHERE o.id = ?";
    private static final String LIST_EVENTS = "SELECT id, event_at_ms, event_code, result FROM security_audit_log "
        + "WHERE id > ? ORDER BY id LIMIT ?";
    private static final Logger LOGGER = Logger.getLogger(AuditReadRepository.class.getName());
    private final MySqlConnectionFactory connectionFactory;

    public AuditReadRepository(MySqlConnectionFactory connectionFactory)
    {
        this.connectionFactory = connectionFactory;
    }

    public List<byte[]> listOrderIds(byte[] afterId, int maximum) throws PersistenceException
    {
        List<byte[]> ids = new ArrayList<byte[]>();
        String query = FIRST_ORDERS;
        if (afterId.length != 0)
        {
            query = NEXT_ORDERS;
        }
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(query))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            int limitIndex = 1;
            if (afterId.length != 0)
            {
                statement.setBytes(1, afterId);
                limitIndex = 2;
            }
            statement.setInt(limitIndex, maximum);
            try (ResultSet rows = statement.executeQuery())
            {
                while (rows.next())
                {
                    ids.add(rows.getBytes("id"));
                }
            }
            catch (SQLException exception)
            {
                LOGGER.severe("No fue posible leer los identificadores de auditoría.");
                throw new PersistenceException("No fue posible leer los identificadores de auditoría.", exception);
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar los identificadores de auditoría. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar las órdenes.", exception);
        }
        return ids;
    }

    public AuditableOrder findOrder(byte[] id) throws PersistenceException
    {
        AuditableOrder auditableOrder = null;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(FIND_ORDER))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            bindOrderQuery(statement, id);
            try (ResultSet rows = statement.executeQuery())
            {
                if (rows.next())
                {
                    auditableOrder = readOrder(rows, id);
                }
            }
            catch (SQLException exception)
            {
                LOGGER.severe("No fue posible leer la orden de auditoría.");
                throw new PersistenceException("No fue posible leer la orden.", exception);
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar la orden de auditoría. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar la orden.", exception);
        }
        return auditableOrder;
    }

    public List<AuditEventRecord> listEvents(long afterId, int maximum) throws PersistenceException
    {
        List<AuditEventRecord> events = new ArrayList<AuditEventRecord>();
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(LIST_EVENTS))
        {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.setLong(1, afterId);
            statement.setInt(2, maximum);
            try (ResultSet rows = statement.executeQuery())
            {
                while (rows.next())
                {
                    AuditEventRecord.EventDetails details = new AuditEventRecord.EventDetails(
                        rows.getString("event_code"), rows.getString("result"));
                    events.add(new AuditEventRecord(rows.getLong("id"), rows.getLong("event_at_ms"), details));
                }
            }
            catch (SQLException exception)
            {
                LOGGER.severe("No fue posible leer los eventos de auditoría.");
                throw new PersistenceException("No fue posible leer los eventos.", exception);
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar los eventos de auditoría. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar la bitácora.", exception);
        }
        return events;
    }

    private AuditableOrder readOrder(ResultSet rows, byte[] id) throws SQLException
    {
        StoredOrder.Metadata metadata = new StoredOrder.Metadata(rows.getLong("operator_id"),
            rows.getLong("created_at_ms"), rows.getInt("format_version"));
        StoredOrder.Proof proof = new StoredOrder.Proof(rows.getBytes("document_hash"),
            rows.getBytes("operator_signature"), rows.getBytes("operator_key_fingerprint"));
        StoredOrder.Content content = new StoredOrder.Content(rows.getBytes("encrypted_data"),
            rows.getBytes("encrypted_document"), proof);
        StoredOrder order = new StoredOrder(OrderId.fromBytes(id), metadata, content);
        AuditableOrder.Proof decisionProof = new AuditableOrder.Proof(rows.getBytes("authorizer_signature"),
            rows.getBytes("authorizer_key_fingerprint"));
        AuditableOrder.DecisionEvidence decision = new AuditableOrder.DecisionEvidence(
            readNullableLong(rows, "authorizer_id"), readNullableLong(rows, "decided_at_ms"), decisionProof);
        String status = rows.getString("status");
        AuditableOrder.State state = new AuditableOrder.State(status, matchesHistory(rows, status));
        AuditableOrder auditableOrder = new AuditableOrder(order, state, decision);
        return auditableOrder;
    }

    private void bindOrderQuery(PreparedStatement statement, byte[] id) throws SQLException
    {
        statement.setString(1, AuditEventType.ORDER_REGISTERED.name());
        statement.setString(2, AuditEventType.ORDER_REGISTERED.getOutcome());
        statement.setString(3, OrderStatus.APPROVED.name());
        statement.setString(4, AuditEventType.ORDER_APPROVED.name());
        statement.setString(5, OrderStatus.REJECTED.name());
        statement.setString(6, AuditEventType.ORDER_REJECTED.name());
        statement.setString(7, AuditEventType.ORDER_APPROVED.getOutcome());
        statement.setBytes(8, id);
    }

    private boolean matchesHistory(ResultSet rows, String status) throws SQLException
    {
        long eventCount = rows.getLong("event_count");
        long registrationCount = rows.getLong("registration_count");
        long decisionCount = rows.getLong("decision_count");
        boolean matches = registrationCount == 1 && OrderStatus.PENDING.name().equals(status)
            && eventCount == 1 && decisionCount == 0;
        if (registrationCount == 1 && (OrderStatus.APPROVED.name().equals(status)
            || OrderStatus.REJECTED.name().equals(status)))
        {
            matches = eventCount == 2 && decisionCount == 1;
        }
        return matches;
    }

    private Long readNullableLong(ResultSet rows, String column) throws SQLException
    {
        Long value = rows.getLong(column);
        if (rows.wasNull())
        {
            value = null;
        }
        return value;
    }
}
