package mx.uv.securevault.dataaccess.repository;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.logging.Logger;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.order.Order;
import mx.uv.securevault.domain.order.OrderDecision;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.domain.primitives.OrderId;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.Sha256Hasher;

public final class AuditChainRepository
{
    private static final int QUERY_TIMEOUT_SECONDS = 5;
    private static final int CONTROL_ID = 1;
    private static final byte PRESENT = 1;
    private static final byte FORMAT_VERSION = 1;
    private static final String ORDER_REGISTERED = "ORDER_REGISTERED";
    private static final String ORDER_APPROVED = "ORDER_APPROVED";
    private static final String ORDER_REJECTED = "ORDER_REJECTED";
    private static final String OUTCOME = "SUCCESS";
    private static final byte[] CONTEXT = "SecureVault/audit".getBytes(StandardCharsets.US_ASCII);
    private static final String LOCK_HEAD = "SELECT last_id, last_hash FROM audit_chain_control WHERE id = ? FOR UPDATE";
    private static final String INSERT_EVENT = "INSERT INTO security_audit_log "
        + "(id, event_at_ms, user_id, order_id, event_code, result, previous_hash, record_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
    private static final String UPDATE_HEAD = "UPDATE audit_chain_control SET last_id = ?, last_hash = ? WHERE id = ?";
    private static final Logger LOGGER = Logger.getLogger(AuditChainRepository.class.getName());
    private final Sha256Hasher hasher = new Sha256Hasher();

    public boolean appendRegistration(Connection connection, Order order) throws PersistenceException, CryptographyException
    {
        Event event = new Event(order.getId(), order.getOperatorId(), ORDER_REGISTERED);
        boolean appended = appendEvent(connection, event);
        return appended;
    }

    public boolean appendDecision(Connection connection, OrderId id, OrderDecision decision)
        throws PersistenceException, CryptographyException
    {
        String eventCode = ORDER_REJECTED;
        if (decision.getStatus() == OrderStatus.APPROVED)
        {
            eventCode = ORDER_APPROVED;
        }
        Event event = new Event(id, decision.getAuthorizerId(), eventCode);
        boolean appended = appendEvent(connection, event);
        return appended;
    }

    private boolean appendEvent(Connection connection, Event event) throws PersistenceException, CryptographyException
    {
        boolean appended = false;
        Head head = lockHead(connection);
        if (head != null)
        {
            appended = append(connection, event, head);
        }
        else
        {
            LOGGER.severe("La cabeza de la bitácora no está disponible o no es válida.");
        }
        return appended;
    }

    private Head lockHead(Connection connection) throws PersistenceException
    {
        Head head = null;
        try (PreparedStatement statement = connection.prepareStatement(LOCK_HEAD);
             ResultSet rows = queryHead(statement))
        {
            if (rows.next())
            {
                long id = rows.getLong("last_id");
                byte[] hash = rows.getBytes("last_hash");
                if (id >= 0 && id < Long.MAX_VALUE && hash != null && hash.length == Order.DOCUMENT_HASH_LENGTH)
                {
                    head = new Head(id, hash);
                }
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible bloquear la cabeza de la bitácora. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible consultar la bitácora.", exception);
        }
        return head;
    }

    private ResultSet queryHead(PreparedStatement statement) throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        statement.setInt(1, CONTROL_ID);
        ResultSet rows = statement.executeQuery();
        return rows;
    }

    private boolean append(Connection connection, Event event, Head head) throws PersistenceException, CryptographyException
    {
        long id = head.id + 1;
        long eventAtMs = System.currentTimeMillis();
        byte[] hash = hasher.hash(encode(event, head, eventAtMs)).orElse(null);
        boolean appended = false;
        if (hash != null)
        {
            try (PreparedStatement insert = connection.prepareStatement(INSERT_EVENT);
                 PreparedStatement update = connection.prepareStatement(UPDATE_HEAD))
            {
                insert.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
                insert.setLong(1, id);
                insert.setLong(2, eventAtMs);
                insert.setLong(3, event.userId);
                insert.setBytes(4, event.orderId.toBytes());
                insert.setString(5, event.code);
                insert.setString(6, OUTCOME);
                insert.setBytes(7, head.hash);
                insert.setBytes(8, hash);
                update.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
                update.setLong(1, id);
                update.setBytes(2, hash);
                update.setInt(3, CONTROL_ID);
                appended = insert.executeUpdate() == 1 && update.executeUpdate() == 1;
            }
            catch (SQLException exception)
            {
                LOGGER.severe("No fue posible agregar el evento de registro a la bitácora. Tipo: " + exception.getClass().getSimpleName());
                throw new PersistenceException("No fue posible registrar el evento de seguridad.", exception);
            }
        }
        return appended;
    }

    private byte[] encode(Event auditEvent, Head head, long eventAtMs)
    {
        byte[] event = auditEvent.code.getBytes(StandardCharsets.US_ASCII);
        byte[] outcome = OUTCOME.getBytes(StandardCharsets.US_ASCII);
        int length = CONTEXT.length + Byte.BYTES * 3 + Long.BYTES * 3 + OrderId.BYTE_LENGTH
            + Integer.BYTES * 2 + event.length + outcome.length + head.hash.length;
        byte[] encoded = ByteBuffer.allocate(length).put(CONTEXT).put(FORMAT_VERSION)
            .putLong(head.id + 1).putLong(eventAtMs).put(PRESENT).putLong(auditEvent.userId)
            .put(PRESENT).put(auditEvent.orderId.toBytes()).putInt(event.length).put(event)
            .putInt(outcome.length).put(outcome).put(head.hash).array();
        return encoded;
    }

    private static final class Event
    {
        private final OrderId orderId;
        private final long userId;
        private final String code;

        private Event(OrderId orderId, long userId, String code)
        {
            this.orderId = orderId;
            this.userId = userId;
            this.code = code;
        }
    }

    private static final class Head
    {
        private final long id;
        private final byte[] hash;

        private Head(long id, byte[] hash)
        {
            this.id = id;
            this.hash = hash;
        }
    }
}
