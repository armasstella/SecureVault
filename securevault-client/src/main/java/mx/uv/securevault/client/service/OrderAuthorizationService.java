package mx.uv.securevault.client.service;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.ProviderException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.logging.Logger;
import mx.uv.securevault.client.communication.SecureClient;
import mx.uv.securevault.contracts.protocol.DecisionProtocol;
import mx.uv.securevault.contracts.protocol.PendingOrdersProtocol;
import mx.uv.securevault.contracts.protocol.ProtocolMessage;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.domain.order.DecisionSignatureEncoder;
import mx.uv.securevault.domain.order.OrderDecision;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.domain.order.OrderSubmission;
import mx.uv.securevault.domain.order.OrderSubmissionCodec;
import mx.uv.securevault.domain.primitives.OrderId;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.Sha256Hasher;

public final class OrderAuthorizationService
{
    private static final String SIGNING_ALIAS = "authorizer-signing";
    private static final Logger LOGGER = Logger.getLogger(OrderAuthorizationService.class.getName());
    private final SecureClient client;
    private final PendingOrdersProtocol pendingProtocol = new PendingOrdersProtocol();
    private final DecisionProtocol decisionProtocol = new DecisionProtocol();
    private final OrderSubmissionCodec submissionCodec = new OrderSubmissionCodec();
    private final DecisionSignatureEncoder encoder = new DecisionSignatureEncoder();
    private final Sha256Hasher hasher = new Sha256Hasher();
    private final LocalOrderSigner signer = new LocalOrderSigner(SIGNING_ALIAS);
    private final List<OrderId> pendingOrders = new ArrayList<OrderId>();
    private OrderSubmission reviewedOrder;

    public OrderAuthorizationService(SecureClient client)
    {
        this.client = client;
    }

    public ResultCode list(String token)
    {
        clear();
        ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.LIST_PENDING_ORDERS, token, new byte[0]);
        ResultCode status = readStatus(reply);
        if (status == ResultCode.SUCCESS)
        {
            status = readPendingOrders(reply.getPayload());
        }
        clearReply(reply);
        return status;
    }

    public ResultCode review(String token, OrderId id)
    {
        clearReview();
        ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.GET_ORDER_DETAIL, token, id.toBytes());
        ResultCode status = readStatus(reply);
        if (status == ResultCode.SUCCESS)
        {
            status = readReview(reply.getPayload(), id);
        }
        clearReply(reply);
        return status;
    }

    public ResultCode decide(String token, OrderStatus choice, DecisionCredentials credentials)
    {
        ResultCode status = ResultCode.INVALID_REQUEST;
        if (reviewedOrder != null)
        {
            ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.SESSION_IDENTITY, token, new byte[0]);
            status = readStatus(reply);
            if (status == ResultCode.SUCCESS)
            {
                OrderDecision decision = OrderDecision.create(readIdentity(reply), System.currentTimeMillis(), choice);
                status = decideAs(token, decision, credentials);
            }
            clearReply(reply);
        }
        clearReview();
        return status;
    }

    public List<OrderId> getPendingOrders()
    {
        List<OrderId> orders = new ArrayList<OrderId>(pendingOrders);
        return orders;
    }

    public OrderSubmission getReviewedOrder()
    {
        return reviewedOrder;
    }

    public void clearReview()
    {
        if (reviewedOrder != null)
        {
            reviewedOrder.close();
            reviewedOrder = null;
        }
    }

    public void clear()
    {
        pendingOrders.clear();
        clearReview();
    }

    private ResultCode readPendingOrders(byte[] payload)
    {
        ResultCode status = ResultCode.INTERNAL_ERROR;
        List<byte[]> ids = pendingProtocol.decode(payload);
        if (ids != null)
        {
            status = ResultCode.SUCCESS;
            for (byte[] bytes : ids)
            {
                OrderId id = OrderId.fromBytes(bytes);
                if (id != null)
                {
                    pendingOrders.add(id);
                }
                else
                {
                    status = ResultCode.INTEGRITY_REJECTED;
                }
            }
            if (status != ResultCode.SUCCESS)
            {
                pendingOrders.clear();
            }
        }
        return status;
    }

    private ResultCode readReview(byte[] payload, OrderId id)
    {
        ResultCode status = ResultCode.INTEGRITY_REJECTED;
        OrderSubmission submission = submissionCodec.decode(payload, 0);
        if (submission != null)
        {
            try
            {
                if (submission.getOrder().getId().getValue().equals(id.getValue())
                    && submissionCodec.isPdf(submission.getDocument()))
                {
                    byte[] documentHash = hasher.hash(submission.getDocument()).orElse(null);
                    if (MessageDigest.isEqual(documentHash, submission.getOrder().getDocumentHash()))
                    {
                        reviewedOrder = submission;
                        status = ResultCode.SUCCESS;
                    }
                }
            }
            catch (CryptographyException exception)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
            finally
            {
                if (status != ResultCode.SUCCESS)
                {
                    submission.close();
                }
            }
        }
        return status;
    }

    private long readIdentity(ProtocolMessage<ResultCode> reply)
    {
        long identity = 0;
        if (reply.getPayload().length == Long.BYTES)
        {
            identity = ByteBuffer.wrap(reply.getPayload()).getLong();
        }
        return identity;
    }

    private ResultCode decideAs(String token, OrderDecision decision, DecisionCredentials credentials)
    {
        ResultCode status = ResultCode.INVALID_REQUEST;
        if (decision != null)
        {
            byte[] canonical = encoder.encode(reviewedOrder.getOrder(), reviewedOrder.getSignature(), decision);
            byte[] signature = null;
            char[] code = null;
            try
            {
                if (canonical != null)
                {
                    signature = signer.sign(canonical, credentials.getSigningStore(), credentials.readPassword());
                    code = credentials.readCode();
                    byte[] header = decisionProtocol.header(reviewedOrder.getOrder().getId().toBytes(),
                        decision.getDecidedAtMs(), decision.getStatus().getCode());
                    byte[] body = decisionProtocol.encode(header, signature, code);
                    if (body != null)
                    {
                        status = sendDecision(token, body);
                    }
                }
            }
            catch (ProviderException exception)
            {
                LOGGER.warning("El proveedor criptográfico no pudo preparar la decisión.");
                status = ResultCode.INTERNAL_ERROR;
            }
            finally
            {
                if (canonical != null)
                {
                    Arrays.fill(canonical, (byte) 0);
                }
                if (signature != null)
                {
                    Arrays.fill(signature, (byte) 0);
                }
                if (code != null)
                {
                    Arrays.fill(code, '\0');
                }
            }
        }
        return status;
    }

    private ResultCode sendDecision(String token, byte[] body)
    {
        ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.DECIDE_ORDER, token, body);
        ResultCode status = readStatus(reply);
        if (reply != null && reply.getPayload().length != 0)
        {
            status = ResultCode.INTERNAL_ERROR;
        }
        clearReply(reply);
        return status;
    }

    private ResultCode readStatus(ProtocolMessage<ResultCode> reply)
    {
        ResultCode status = ResultCode.INTERNAL_ERROR;
        if (reply != null)
        {
            status = reply.getCode();
        }
        return status;
    }

    private void clearReply(ProtocolMessage<ResultCode> reply)
    {
        if (reply != null)
        {
            reply.clearPayload();
        }
    }
}
