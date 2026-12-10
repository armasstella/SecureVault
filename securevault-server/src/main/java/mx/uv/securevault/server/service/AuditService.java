package mx.uv.securevault.server.service;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import mx.uv.securevault.contracts.protocol.AuditProtocol;
import mx.uv.securevault.contracts.protocol.AuditProtocol.Verification;
import mx.uv.securevault.contracts.protocol.MessageCodec;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.dataaccess.model.AuditChainVerification;
import mx.uv.securevault.dataaccess.model.AuditEventRecord;
import mx.uv.securevault.dataaccess.model.AuditableOrder;
import mx.uv.securevault.dataaccess.repository.AuditChainRepository;
import mx.uv.securevault.dataaccess.repository.AuditReadRepository;
import mx.uv.securevault.dataaccess.repository.OrderRepository;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.order.DecisionSignatureEncoder;
import mx.uv.securevault.domain.order.OrderDecision;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.domain.order.OrderSubmission;
import mx.uv.securevault.domain.order.OrderSubmissionCodec;
import mx.uv.securevault.domain.order.SigningKey;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class AuditService
{
    private static final int FINGERPRINT_BYTES = 32;
    private final AuditReadRepository reader;
    private final AuditChainRepository audit;
    private final OrderRepository orders;
    private final OrderIntegrityVerifier integrity;
    private final AuditProtocol protocol = new AuditProtocol();
    private final MessageCodec messages = new MessageCodec();
    private final DecisionSignatureEncoder encoder = new DecisionSignatureEncoder();

    public AuditService(AuditReadRepository reader, AuditChainRepository audit, OrderRepository orders,
                        OrderIntegrityVerifier integrity)
    {
        this.reader = reader;
        this.audit = audit;
        this.orders = orders;
        this.integrity = integrity;
    }

    public byte[] execute(RequestType type, UserIdentity identity, ByteBuffer body)
        throws PersistenceException, CryptographyException
    {
        byte[] reply = response(ResultCode.FORBIDDEN, new byte[0]);
        if (identity.getRole() == Role.AUDITOR)
        {
            reply = response(ResultCode.INVALID_REQUEST, new byte[0]);
            if (type == RequestType.AUDIT_INTEGRITY && !body.hasRemaining())
            {
                reply = verifyChain();
            }
            else if (type == RequestType.LIST_AUDIT_RECORDS && body.remaining() == Long.BYTES)
            {
                long afterId = body.getLong();
                if (afterId >= 0)
                {
                    reply = listEvents(afterId);
                }
            }
            else if (type == RequestType.LIST_AUDIT_ORDERS || type == RequestType.AUDIT_ORDERS)
            {
                reply = orderPage(type, body);
            }
        }
        return reply;
    }

    private byte[] orderPage(RequestType type, ByteBuffer body) throws PersistenceException
    {
        byte[] reply = response(ResultCode.INVALID_REQUEST, new byte[0]);
        if (!body.hasRemaining() || body.remaining() == AuditProtocol.ORDER_ID_BYTES)
        {
            byte[] cursor = new byte[body.remaining()];
            body.get(cursor);
            List<byte[]> ids = reader.listOrderIds(cursor, AuditProtocol.ORDER_PAGE_SIZE);
            List<AuditProtocol.Row> rows = new ArrayList<AuditProtocol.Row>();
            boolean validPage = true;
            int index = 0;
            while (validPage && index < ids.size())
            {
                byte[] id = ids.get(index);
                String identifier = protocol.orderIdentifier(id);
                validPage = identifier != null;
                if (validPage)
                {
                    rows.add(readOrderRow(id, identifier, type == RequestType.AUDIT_ORDERS));
                }
                index++;
            }
            reply = response(ResultCode.INTEGRITY_REJECTED, new byte[0]);
            if (validPage)
            {
                reply = response(ResultCode.SUCCESS, protocol.encodeRows(rows));
            }
        }
        return reply;
    }

    private AuditProtocol.Row readOrderRow(byte[] id, String identifier, boolean verify)
    {
        long timestamp = 0;
        String category = "UNKNOWN";
        Verification outcome = Verification.ERROR;
        try
        {
            AuditableOrder record = reader.findOrder(id);
            if (record != null)
            {
                timestamp = record.getOrder().getMetadata().getCreatedAtMs();
                category = protocol.safeToken(record.getStatus());
                outcome = Verification.NOT_VERIFIED;
                if (verify)
                {
                    outcome = verifyOrder(record);
                }
            }
        }
        catch (PersistenceException exception)
        {
            outcome = Verification.ERROR;
        }
        AuditProtocol.Row row = new AuditProtocol.Row(identifier, timestamp, new AuditProtocol.Details(category, outcome.name()));
        return row;
    }

    private Verification verifyOrder(AuditableOrder record)
    {
        Verification outcome = Verification.INVALID;
        if (record.getOrder().getId() != null && record.isHistoryConsistent())
        {
            try (OrderSubmission verified = integrity.verify(record.getOrder()))
            {
                if (verified != null)
                {
                    outcome = verifyStoredDecision(record, verified);
                }
            }
            catch (PersistenceException exception)
            {
                outcome = Verification.ERROR;
            }
            catch (CryptographyException exception)
            {
                outcome = Verification.ERROR;
            }
        }
        return outcome;
    }

    private Verification verifyStoredDecision(AuditableOrder record, OrderSubmission verified)
    {
        Verification verification = Verification.INVALID;
        AuditableOrder.DecisionEvidence evidence = record.getDecisionEvidence();
        AuditableOrder.Proof proof = evidence.getProof();
        if (OrderStatus.PENDING.name().equals(record.getStatus()))
        {
            if (evidence.getAuthorizerId() == null && evidence.getDecidedAtMs() == null
                && proof.getSignature() == null && proof.getKeyFingerprint() == null)
            {
                verification = Verification.VALID;
            }
        }
        else if (evidence.getAuthorizerId() != null && evidence.getDecidedAtMs() != null
            && proof.getSignature() != null && proof.getSignature().length == OrderSubmissionCodec.SIGNATURE_BYTES
            && proof.getKeyFingerprint() != null && proof.getKeyFingerprint().length == FINGERPRINT_BYTES)
        {
            OrderStatus status = readStatus(record.getStatus());
            OrderDecision decision = OrderDecision.create(evidence.getAuthorizerId(), evidence.getDecidedAtMs(), status);
            if (decision != null)
            {
                verification = verifyDecision(verified, decision, proof);
            }
        }
        return verification;
    }

    private OrderStatus readStatus(String name)
    {
        OrderStatus status = null;
        for (OrderStatus value : OrderStatus.values())
        {
            if (value.name().equals(name))
            {
                status = value;
            }
        }
        return status;
    }

    private Verification verifyDecision(OrderSubmission verified, OrderDecision decision, AuditableOrder.Proof proof)
    {
        Verification verification = Verification.INVALID;
        byte[] canonical = encoder.encode(verified.getOrder(), verified.getSignature(), decision);
        if (canonical != null)
        {
            try
            {
                UserIdentity authorizer = new UserIdentity(decision.getAuthorizerId(), Role.AUTHORIZER);
                SigningKey key = orders.findHistoricalSigningKey(authorizer);
                if (key != null && MessageDigest.isEqual(key.getFingerprint(), proof.getKeyFingerprint())
                    && integrity.verifySignature(key, canonical, proof.getSignature()))
                {
                    verification = Verification.VALID;
                }
            }
            catch (PersistenceException exception)
            {
                verification = Verification.ERROR;
            }
            catch (CryptographyException exception)
            {
                verification = Verification.ERROR;
            }
            finally
            {
                Arrays.fill(canonical, (byte) 0);
            }
        }
        return verification;
    }

    private byte[] listEvents(long afterId) throws PersistenceException
    {
        List<AuditEventRecord> events = reader.listEvents(afterId, AuditProtocol.EVENT_PAGE_SIZE);
        List<AuditProtocol.Row> rows = new ArrayList<AuditProtocol.Row>();
        for (AuditEventRecord event : events)
        {
            AuditProtocol.Details details = new AuditProtocol.Details(protocol.safeToken(event.getDetails().getCode()),
                protocol.safeToken(event.getDetails().getOutcome()));
            rows.add(new AuditProtocol.Row(Long.toString(event.getId()), event.getEventAtMs(), details));
        }
        byte[] reply = response(ResultCode.SUCCESS, protocol.encodeRows(rows));
        return reply;
    }

    private byte[] verifyChain() throws PersistenceException, CryptographyException
    {
        AuditChainVerification verification = audit.verifyChain();
        AuditProtocol.Chain chain = new AuditProtocol.Chain(verification.isValid(), verification.getVerifiedRecords(),
            verification.getFirstInvalidId());
        byte[] reply = response(ResultCode.SUCCESS, protocol.encodeChain(chain));
        return reply;
    }

    private byte[] response(ResultCode code, byte[] payload)
    {
        byte[] reply = messages.encodeResponse(code, payload);
        Arrays.fill(payload, (byte) 0);
        return reply;
    }
}
