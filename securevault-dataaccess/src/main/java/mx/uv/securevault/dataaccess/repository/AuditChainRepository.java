package mx.uv.securevault.dataaccess.repository;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.logging.Logger;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.dataaccess.model.AuditChainVerification;
import mx.uv.securevault.dataaccess.model.AuditEventType;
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
    private static final int HASH_LENGTH = 32;
    private static final int STREAMING_FETCH_SIZE = Integer.MIN_VALUE;
    private static final long HEAD_INCONSISTENCY = 0;
    private static final long NO_INCONSISTENCY = -1;
    private static final byte ABSENT = 0;
    private static final byte PRESENT = 1;
    private static final byte FORMAT_VERSION = 1;
    private static final byte[] CONTEXT = "SecureVault/audit".getBytes(StandardCharsets.US_ASCII);
    private static final String READ_HEAD = "SELECT last_id, last_hash FROM audit_chain_control WHERE id = ?";
    private static final String LOCK_HEAD = READ_HEAD + " FOR UPDATE";
    private static final String READ_EVENTS = "SELECT id, event_at_ms, user_id, order_id, event_code, result, "
        + "previous_hash, record_hash FROM security_audit_log ORDER BY id";
    private static final String INSERT_EVENT = "INSERT INTO security_audit_log "
        + "(id, event_at_ms, user_id, order_id, event_code, result, previous_hash, record_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
    private static final String UPDATE_HEAD = "UPDATE audit_chain_control SET last_id = ?, last_hash = ? WHERE id = ?";
    private static final Logger LOGGER = Logger.getLogger(AuditChainRepository.class.getName());
    private final MySqlConnectionFactory connectionFactory;
    private final Sha256Hasher hasher = new Sha256Hasher();

    public AuditChainRepository(MySqlConnectionFactory connectionFactory)
    {
        this.connectionFactory = connectionFactory;
    }

    public boolean appendRegistration(Connection connection, Order order) throws PersistenceException, CryptographyException
    {
        Event event = new Event(order.getId(), order.getOperatorId(), AuditEventType.ORDER_REGISTERED);
        boolean appended = appendEvent(connection, event);
        return appended;
    }

    public boolean appendDecision(Connection connection, OrderId id, OrderDecision decision)
        throws PersistenceException, CryptographyException
    {
        AuditEventType type = AuditEventType.ORDER_REJECTED;
        if (decision.getStatus() == OrderStatus.APPROVED)
        {
            type = AuditEventType.ORDER_APPROVED;
        }
        Event event = new Event(id, decision.getAuthorizerId(), type);
        boolean appended = appendEvent(connection, event);
        return appended;
    }

    public boolean recordSecurityEvent(Long userId, AuditEventType type)
    {
        boolean recorded = false;
        if (!type.requiresOrder())
        {
            Event event = new Event(null, userId, type);
            try (Connection connection = connectionFactory.open())
            {
                connection.setAutoCommit(false);
                recorded = recordTransaction(connection, event);
            }
            catch (SQLException exception)
            {
                recorded = false;
                LOGGER.severe("No fue posible utilizar la conexión de auditoría. Tipo: " + exception.getClass().getSimpleName());
            }
        }
        return recorded;
    }

    public AuditChainVerification verifyChain() throws PersistenceException, CryptographyException
    {
        AuditChainVerification verification;
        try (Connection connection = connectionFactory.open())
        {
            connection.setReadOnly(true);
            connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            connection.setAutoCommit(false);
            Head storedHead = readHead(connection, READ_HEAD);
            verification = verifySnapshot(connection, storedHead);
            connection.commit();
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible verificar la bitácora. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible verificar la bitácora.", exception);
        }
        return verification;
    }

    private boolean recordTransaction(Connection connection, Event event)
    {
        boolean recorded = false;
        try
        {
            if (appendEvent(connection, event))
            {
                connection.commit();
                recorded = true;
            }
            else
            {
                rollback(connection);
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No se pudo confirmar el evento de seguridad. Tipo: " + exception.getClass().getSimpleName());
            rollback(connection);
        }
        catch (PersistenceException exception)
        {
            rollback(connection);
        }
        catch (CryptographyException exception)
        {
            rollback(connection);
        }
        return recorded;
    }

    private void rollback(Connection connection)
    {
        try
        {
            connection.rollback();
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No se pudo confirmar la reversión de la bitácora. Tipo: " + exception.getClass().getSimpleName());
        }
    }

    private boolean appendEvent(Connection connection, Event event) throws PersistenceException, CryptographyException
    {
        boolean appended = false;
        Head head = readHead(connection, LOCK_HEAD);
        if (head != null && head.id < Long.MAX_VALUE)
        {
            appended = append(connection, event, head);
        }
        if (!appended)
        {
            LOGGER.severe("No fue posible agregar el evento a la cadena de auditoría.");
        }
        return appended;
    }

    private Head readHead(Connection connection, String query) throws PersistenceException
    {
        Head head = null;
        try (PreparedStatement statement = connection.prepareStatement(query);
             ResultSet rows = queryHead(statement))
        {
            if (rows.next())
            {
                long id = rows.getLong("last_id");
                byte[] hash = rows.getBytes("last_hash");
                if (id >= 0 && validHash(hash))
                {
                    head = new Head(id, hash);
                }
            }
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible consultar la cabeza de la bitácora. Tipo: " + exception.getClass().getSimpleName());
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
                bindEvent(insert, event, new Head(id, hash));
                insert.setLong(2, eventAtMs);
                insert.setBytes(7, head.hash);
                update.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
                update.setLong(1, id);
                update.setBytes(2, hash);
                update.setInt(3, CONTROL_ID);
                appended = insert.executeUpdate() == 1 && update.executeUpdate() == 1;
            }
            catch (SQLException exception)
            {
                LOGGER.severe("No fue posible escribir la bitácora. Tipo: " + exception.getClass().getSimpleName());
                throw new PersistenceException("No fue posible registrar el evento de seguridad.", exception);
            }
        }
        return appended;
    }

    private void bindEvent(PreparedStatement insert, Event event, Head next) throws SQLException
    {
        insert.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        insert.setLong(1, next.id);
        if (event.userId == null)
        {
            insert.setNull(3, Types.BIGINT);
        }
        else
        {
            insert.setLong(3, event.userId);
        }
        if (event.orderId == null)
        {
            insert.setNull(4, Types.VARBINARY);
        }
        else
        {
            insert.setBytes(4, event.orderId.toBytes());
        }
        insert.setString(5, event.type.name());
        insert.setString(6, event.type.getOutcome());
        insert.setBytes(8, next.hash);
    }

    private AuditChainVerification verifySnapshot(Connection connection, Head storedHead)
        throws PersistenceException, CryptographyException
    {
        AuditChainVerification verification;
        try (PreparedStatement statement = connection.prepareStatement(READ_EVENTS, ResultSet.TYPE_FORWARD_ONLY,
            ResultSet.CONCUR_READ_ONLY);
             ResultSet rows = queryEvents(statement))
        {
            Head previous = new Head(0, new byte[HASH_LENGTH]);
            Head next = previous;
            while (next != null && rows.next())
            {
                next = verifyRecord(rows, previous);
                if (next != null)
                {
                    previous = next;
                }
            }
            verification = evaluateHead(storedHead, previous, next != null);
        }
        catch (SQLException exception)
        {
            LOGGER.severe("No fue posible leer los registros de auditoría. Tipo: " + exception.getClass().getSimpleName());
            throw new PersistenceException("No fue posible leer la bitácora.", exception);
        }
        return verification;
    }

    private ResultSet queryEvents(PreparedStatement statement) throws SQLException
    {
        statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
        statement.setFetchSize(STREAMING_FETCH_SIZE);
        ResultSet rows = statement.executeQuery();
        return rows;
    }

    private Head verifyRecord(ResultSet rows, Head previous) throws SQLException, CryptographyException
    {
        Head next = null;
        long id = rows.getLong("id");
        long eventAtMs = rows.getLong("event_at_ms");
        byte[] previousHash = rows.getBytes("previous_hash");
        byte[] recordHash = rows.getBytes("record_hash");
        if (previous.id < Long.MAX_VALUE && id == previous.id + 1 && eventAtMs > 0
            && validHash(previousHash) && validHash(recordHash) && MessageDigest.isEqual(previous.hash, previousHash))
        {
            Event event = readEvent(rows);
            if (event != null)
            {
                byte[] expected = hasher.hash(encode(event, previous, eventAtMs)).orElse(null);
                if (MessageDigest.isEqual(expected, recordHash))
                {
                    next = new Head(id, recordHash);
                }
            }
        }
        return next;
    }

    private Event readEvent(ResultSet rows) throws SQLException
    {
        Event event = null;
        long storedUserId = rows.getLong("user_id");
        Long userId = null;
        if (!rows.wasNull())
        {
            userId = storedUserId;
        }
        byte[] orderBytes = rows.getBytes("order_id");
        OrderId orderId = OrderId.fromBytes(orderBytes);
        AuditEventType type = AuditEventType.fromStored(rows.getString("event_code"), rows.getString("result"));
        if (type != null && (userId == null || userId > 0) && (orderBytes == null || orderId != null))
        {
            if ((type.requiresOrder() && orderId != null && userId != null)
                || (!type.requiresOrder() && orderId == null))
            {
                event = new Event(orderId, userId, type);
            }
        }
        return event;
    }

    private AuditChainVerification evaluateHead(Head stored, Head verified, boolean allRecordsValid)
    {
        boolean valid = allRecordsValid && stored != null && stored.id == verified.id
            && MessageDigest.isEqual(stored.hash, verified.hash);
        long firstInvalidId = NO_INCONSISTENCY;
        if (!allRecordsValid && verified.id < Long.MAX_VALUE)
        {
            firstInvalidId = verified.id + 1;
        }
        else if (!valid)
        {
            firstInvalidId = HEAD_INCONSISTENCY;
            if (allRecordsValid && stored != null && stored.id > verified.id)
            {
                firstInvalidId = verified.id + 1;
            }
        }
        AuditChainVerification verification = new AuditChainVerification(valid, verified.id, firstInvalidId);
        return verification;
    }

    private boolean validHash(byte[] hash)
    {
        boolean valid = hash != null && hash.length == HASH_LENGTH;
        return valid;
    }

    private byte[] encode(Event auditEvent, Head head, long eventAtMs)
    {
        byte[] event = auditEvent.type.name().getBytes(StandardCharsets.US_ASCII);
        byte[] outcome = auditEvent.type.getOutcome().getBytes(StandardCharsets.US_ASCII);
        int length = CONTEXT.length + Byte.BYTES * 3 + Long.BYTES * 2
            + Integer.BYTES * 2 + event.length + outcome.length + head.hash.length;
        if (auditEvent.userId != null)
        {
            length += Long.BYTES;
        }
        if (auditEvent.orderId != null)
        {
            length += OrderId.BYTE_LENGTH;
        }
        ByteBuffer buffer = ByteBuffer.allocate(length).put(CONTEXT).put(FORMAT_VERSION)
            .putLong(head.id + 1).putLong(eventAtMs);
        encodeSubject(buffer, auditEvent);
        byte[] encoded = buffer.putInt(event.length).put(event).putInt(outcome.length).put(outcome).put(head.hash).array();
        return encoded;
    }

    private void encodeSubject(ByteBuffer buffer, Event event)
    {
        if (event.userId == null)
        {
            buffer.put(ABSENT);
        }
        else
        {
            buffer.put(PRESENT).putLong(event.userId);
        }
        if (event.orderId == null)
        {
            buffer.put(ABSENT);
        }
        else
        {
            buffer.put(PRESENT).put(event.orderId.toBytes());
        }
    }

    private static final class Event
    {
        private final OrderId orderId;
        private final Long userId;
        private final AuditEventType type;

        private Event(OrderId orderId, Long userId, AuditEventType type)
        {
            this.orderId = orderId;
            this.userId = userId;
            this.type = type;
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
