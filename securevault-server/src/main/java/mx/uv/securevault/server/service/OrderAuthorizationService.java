package mx.uv.securevault.server.service;

import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import mx.uv.securevault.contracts.protocol.DecisionProtocol;
import mx.uv.securevault.contracts.protocol.MessageCodec;
import mx.uv.securevault.contracts.protocol.PendingOrdersProtocol;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.dataaccess.model.StoredOrder;
import mx.uv.securevault.dataaccess.model.OrderPersistenceResult;
import mx.uv.securevault.dataaccess.repository.OrderRepository;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.order.DecisionSignatureEncoder;
import mx.uv.securevault.domain.order.OrderDecision;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.domain.order.OrderSubmission;
import mx.uv.securevault.domain.order.OrderSubmissionCodec;
import mx.uv.securevault.domain.order.SignedDecision;
import mx.uv.securevault.domain.order.SigningKey;
import mx.uv.securevault.domain.primitives.OrderId;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class OrderAuthorizationService
{
    private static final long MAX_CLOCK_DIFFERENCE_MS = TimeUnit.MINUTES.toMillis(5);
    private final OrderRepository repository;
    private final OrderIntegrityVerifier integrity;
    private final MfaVerificationService mfa;
    private final LoginGuard attemptGuard = new LoginGuard();
    private final MessageCodec messages = new MessageCodec();
    private final PendingOrdersProtocol pending = new PendingOrdersProtocol();
    private final OrderSubmissionCodec submissions = new OrderSubmissionCodec();
    private final DecisionProtocol decisions = new DecisionProtocol();
    private final DecisionSignatureEncoder encoder = new DecisionSignatureEncoder();

    public OrderAuthorizationService(OrderRepository repository, OrderIntegrityVerifier integrity, MfaVerificationService mfa)
    {
        this.repository = repository;
        this.integrity = integrity;
        this.mfa = mfa;
    }

    public byte[] list(UserIdentity identity) throws PersistenceException
    {
        byte[] reply = response(ResultCode.FORBIDDEN);
        if (identity.getRole() == Role.AUTHORIZER)
        {
            byte[] payload = pending.encode(repository.listPending(identity.getId(), PendingOrdersProtocol.MAX_PENDING_ORDERS));
            reply = responseWithPayload(payload);
        }
        return reply;
    }

    public byte[] detail(UserIdentity identity, OrderId id) throws PersistenceException
    {
        byte[] reply = response(ResultCode.FORBIDDEN);
        if (identity.getRole() == Role.AUTHORIZER)
        {
            reply = response(ResultCode.INVALID_REQUEST);
            if (id != null)
            {
                StoredOrder stored = repository.findPending(id);
                reply = response(ResultCode.NOT_FOUND);
                if (stored != null)
                {
                    reply = detailResponse(identity, stored);
                }
            }
        }
        return reply;
    }

    public ResultCode decide(UserIdentity identity, byte[] payload, int offset)
    {
        ResultCode status = ResultCode.FORBIDDEN;
        if (identity.getRole() == Role.AUTHORIZER)
        {
            status = ResultCode.RATE_LIMITED;
            if (attemptGuard.allowLogin(Long.toString(identity.getId())))
            {
                try (DecisionProtocol.Request request = decisions.decode(payload, offset))
                {
                    status = ResultCode.INVALID_REQUEST;
                    if (request != null)
                    {
                        status = validateRequest(identity, request);
                    }
                }
                catch (PersistenceException exception)
                {
                    status = ResultCode.INTERNAL_ERROR;
                }
            }
        }
        return status;
    }

    private byte[] detailResponse(UserIdentity identity, StoredOrder stored)
    {
        byte[] reply = response(ResultCode.FORBIDDEN);
        if (stored.getMetadata().getOperatorId() != identity.getId())
        {
            try (OrderSubmission verified = integrity.verify(stored))
            {
                reply = response(ResultCode.INTEGRITY_REJECTED);
                if (verified != null)
                {
                    byte[] payload = submissions.encode(verified.getOrder(), verified.getDocument(), verified.getSignature());
                    reply = responseWithPayload(payload);
                }
            }
            catch (PersistenceException exception)
            {
                reply = response(ResultCode.INTERNAL_ERROR);
            }
            catch (CryptographyException exception)
            {
                reply = response(ResultCode.INTERNAL_ERROR);
            }
        }
        return reply;
    }

    private ResultCode validateRequest(UserIdentity identity, DecisionProtocol.Request request)
        throws PersistenceException
    {
        OrderId id = OrderId.fromBytes(request.getId());
        OrderDecision decision = OrderDecision.create(identity.getId(), request.getDecidedAtMs(), OrderStatus.fromCode(request.getStatus()));
        ResultCode status = ResultCode.INVALID_REQUEST;
        if (id != null && decision != null && validDate(decision))
        {
            StoredOrder stored = repository.findPending(id);
            status = ResultCode.CONFLICT;
            if (stored != null)
            {
                status = validateDecision(stored, decision, request);
            }
        }
        return status;
    }

    private boolean validDate(OrderDecision decision)
    {
        long now = System.currentTimeMillis();
        long date = decision.getDecidedAtMs();
        boolean valid = date >= now - MAX_CLOCK_DIFFERENCE_MS && date <= now + MAX_CLOCK_DIFFERENCE_MS;
        return valid;
    }

    private ResultCode validateDecision(StoredOrder stored, OrderDecision decision, DecisionProtocol.Request request)
    {
        ResultCode status = ResultCode.FORBIDDEN;
        if (stored.getMetadata().getOperatorId() != decision.getAuthorizerId())
        {
            status = ResultCode.INTEGRITY_REJECTED;
            try (OrderSubmission verified = integrity.verify(stored))
            {
                if (verified != null)
                {
                    status = verifyDecision(stored, decision, new DecisionEvidence(verified, request));
                }
            }
            catch (PersistenceException exception)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
            catch (CryptographyException exception)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
        }
        return status;
    }

    private ResultCode verifyDecision(StoredOrder stored, OrderDecision decision, DecisionEvidence evidence)
        throws PersistenceException
    {
        UserIdentity authorizer = new UserIdentity(decision.getAuthorizerId(), Role.AUTHORIZER);
        SigningKey key = repository.findSigningKey(authorizer);
        byte[] canonical = encoder.encode(evidence.order.getOrder(), evidence.order.getSignature(), decision);
        ResultCode status = ResultCode.INTEGRITY_REJECTED;
        if (canonical != null)
        {
            try
            {
                if (integrity.verifySignature(key, canonical, evidence.request.getSignature()))
                {
                    MfaVerification verification = mfa.verify(authorizer, new ReadOnceSecret(evidence.request.getCode()));
                    status = confirmDecision(stored, SignedDecision.create(decision, evidence.request.getSignature(), key.getFingerprint()), verification);
                }
            }
            catch (PersistenceException exception)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
            catch (CryptographyException exception)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
            finally
            {
                Arrays.fill(canonical, (byte) 0);
            }
        }
        return status;
    }

    private ResultCode confirmDecision(StoredOrder stored, SignedDecision signed, MfaVerification verification)
        throws PersistenceException
    {
        ResultCode status = ResultCode.AUTHENTICATION_FAILED;
        if (verification == MfaVerification.ERROR)
        {
            status = ResultCode.INTERNAL_ERROR;
        }
        else if (verification == MfaVerification.VERIFIED && signed != null)
        {
            OrderPersistenceResult registration = repository.decide(stored, signed);
            status = ResultCode.INTERNAL_ERROR;
            if (registration == OrderPersistenceResult.STORED)
            {
                status = ResultCode.SUCCESS;
            }
            else if (registration == OrderPersistenceResult.CONFLICT)
            {
                status = ResultCode.CONFLICT;
            }
        }
        return status;
    }

    private byte[] responseWithPayload(byte[] payload)
    {
        byte[] reply = response(ResultCode.INTERNAL_ERROR);
        if (payload != null)
        {
            reply = messages.encodeResponse(ResultCode.SUCCESS, payload);
            Arrays.fill(payload, (byte) 0);
        }
        return reply;
    }

    private byte[] response(ResultCode status)
    {
        byte[] reply = messages.encodeResponse(status, new byte[0]);
        return reply;
    }

    private static final class DecisionEvidence
    {
        private final OrderSubmission order;
        private final DecisionProtocol.Request request;

        private DecisionEvidence(OrderSubmission order, DecisionProtocol.Request request)
        {
            this.order = order;
            this.request = request;
        }
    }
}
