package mx.uv.securevault.client.service;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import mx.uv.securevault.domain.primitives.OrderId;
import mx.uv.securevault.domain.order.OrderSubmission;
import mx.uv.securevault.domain.order.OrderStatus;
import java.util.logging.Logger;
import mx.uv.securevault.client.communication.SecureClient;
import mx.uv.securevault.contracts.protocol.AuthenticationProtocol;
import mx.uv.securevault.contracts.protocol.ProtocolMessage;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.order.OrderDetails;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.domain.primitives.Username;

public final class AuthenticationService
{
    private static final Logger LOGGER = Logger.getLogger(AuthenticationService.class.getName());
    private final SecureClient client;
    private final OrderRegistrationService orders;
    private final OrderAuthorizationService authorizations;
    private final AuditService audits;
    private byte[] challenge;
    private String token;
    private Role role;

    public AuthenticationService(SecureClient client)
    {
        this.client = client;
        this.orders = new OrderRegistrationService(client);
        this.authorizations = new OrderAuthorizationService(client);
        this.audits = new AuditService(client);
    }

    public synchronized ResultCode login(String username, ReadOnceSecret password)
    {
        ResultCode status = ResultCode.INVALID_REQUEST;
        clearChallenge();
        try (ReadOnceSecret submitted = password)
        {
            if (token == null && Username.isValid(username))
            {
                ProtocolMessage<ResultCode> reply = client.login(username, submitted);
                status = readChallenge(reply);
            }
        }
        catch (SecurityException exception)
        {
            LOGGER.warning("No se permitió ejecutar la autenticación del cliente.");
            status = ResultCode.INTERNAL_ERROR;
        }
        return status;
    }

    public synchronized ResultCode verifyMfa(ReadOnceSecret code)
    {
        ResultCode status = ResultCode.AUTHENTICATION_FAILED;
        try (ReadOnceSecret submitted = code)
        {
            if (challenge != null && token == null)
            {
                ProtocolMessage<ResultCode> reply = client.verifyMfa(challenge, submitted);
                status = readSession(reply);
            }
        }
        catch (SecurityException exception)
        {
            LOGGER.warning("No se permitió completar la verificación multifactor.");
            status = ResultCode.INTERNAL_ERROR;
        }
        finally
        {
            clearChallenge();
        }
        return status;
    }

    public synchronized ResultCode checkSession()
    {
        ResultCode status = ResultCode.INVALID_TOKEN;
        if (token != null)
        {
            ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.SESSION_STATUS, token, new byte[0]);
            status = readStatus(reply);
            if (status == ResultCode.SUCCESS && readRole(reply) != role)
            {
                status = ResultCode.INVALID_TOKEN;
            }
            clearReply(reply);
            if (status == ResultCode.INVALID_TOKEN)
            {
                discardLocalSession();
            }
        }
        return status;
    }

    public synchronized ResultCode registerOrder(OrderDetails details, OrderFiles files)
    {
        ResultCode status = ResultCode.INVALID_TOKEN;
        try (OrderFiles selected = files)
        {
            if (token != null)
            {
                status = ResultCode.FORBIDDEN;
                if (role == Role.OPERATOR)
                {
                    status = orders.register(token, details, selected);
                }
            }
            if (status == ResultCode.INVALID_TOKEN)
            {
                discardLocalSession();
            }
        }
        catch (SecurityException exception)
        {
            LOGGER.warning("No se permitió completar el registro de la orden.");
            status = ResultCode.INTERNAL_ERROR;
        }
        return status;
    }

    public synchronized ResultCode listPendingOrders()
    {
        ResultCode status = authorizerStatus();
        if (status == ResultCode.SUCCESS)
        {
            status = authorizations.list(token);
        }
        handleInvalidSession(status);
        return status;
    }

    public synchronized ResultCode reviewOrder(OrderId id)
    {
        ResultCode status = authorizerStatus();
        if (status == ResultCode.SUCCESS && id != null)
        {
            status = authorizations.review(token, id);
        }
        else if (status == ResultCode.SUCCESS)
        {
            status = ResultCode.INVALID_REQUEST;
        }
        handleInvalidSession(status);
        return status;
    }

    public synchronized ResultCode decideOrder(OrderStatus choice, DecisionCredentials credentials)
    {
        ResultCode status = authorizerStatus();
        try (DecisionCredentials submitted = credentials)
        {
            if (status == ResultCode.SUCCESS)
            {
                status = authorizations.decide(token, choice, submitted);
            }
        }
        catch (SecurityException exception)
        {
            LOGGER.warning("No se permitió completar la decisión de la orden.");
            status = ResultCode.INTERNAL_ERROR;
        }
        handleInvalidSession(status);
        return status;
    }

    public synchronized List<OrderId> getPendingOrders()
    {
        List<OrderId> pending = authorizations.getPendingOrders();
        return pending;
    }

    public synchronized OrderSubmission getReviewedOrder()
    {
        OrderSubmission order = authorizations.getReviewedOrder();
        return order;
    }

    public synchronized void clearReviewedOrder()
    {
        authorizations.clearReview();
    }

    public synchronized ResultCode audit(boolean verify)
    {
        ResultCode status = ResultCode.INVALID_TOKEN;
        if (token != null)
        {
            status = ResultCode.FORBIDDEN;
            if (role == Role.AUDITOR)
            {
                status = audits.refresh(token, verify);
            }
        }
        handleInvalidSession(status);
        return status;
    }

    public synchronized AuditReport getAuditReport()
    {
        AuditReport report = audits.getReport();
        return report;
    }

    public synchronized ResultCode logout()
    {
        ResultCode status = ResultCode.INVALID_TOKEN;
        if (token != null)
        {
            ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.LOGOUT, token, new byte[0]);
            status = readStatus(reply);
            if (status == ResultCode.SUCCESS && reply.getPayload().length != 0)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
            clearReply(reply);
        }
        if (status == ResultCode.SUCCESS || status == ResultCode.INVALID_TOKEN)
        {
            discardLocalSession();
        }
        return status;
    }

    public synchronized Role getRole()
    {
        return role;
    }

    public synchronized boolean hasSession()
    {
        boolean active = token != null;
        return active;
    }

    public synchronized void cancelChallenge()
    {
        clearChallenge();
    }

    public synchronized void discardLocalSession()
    {
        clearChallenge();
        token = null;
        role = null;
        authorizations.clear();
        audits.clear();
    }

    private ResultCode authorizerStatus()
    {
        ResultCode status = ResultCode.INVALID_TOKEN;
        if (token != null)
        {
            status = ResultCode.FORBIDDEN;
            if (role == Role.AUTHORIZER)
            {
                status = ResultCode.SUCCESS;
            }
        }
        return status;
    }

    private void handleInvalidSession(ResultCode status)
    {
        if (status == ResultCode.INVALID_TOKEN)
        {
            discardLocalSession();
        }
    }

    private ResultCode readChallenge(ProtocolMessage<ResultCode> reply)
    {
        ResultCode status = readStatus(reply);
        if (status == ResultCode.MFA_REQUIRED)
        {
            if (reply.getPayload().length == AuthenticationProtocol.CHALLENGE_BYTES)
            {
                challenge = Arrays.copyOf(reply.getPayload(), reply.getPayload().length);
            }
            else
            {
                status = ResultCode.INTERNAL_ERROR;
            }
        }
        else if (status == ResultCode.SUCCESS)
        {
            status = ResultCode.INTERNAL_ERROR;
        }
        clearReply(reply);
        return status;
    }

    private ResultCode readSession(ProtocolMessage<ResultCode> reply)
    {
        ResultCode status = readStatus(reply);
        String issuedToken = null;
        if (status == ResultCode.SUCCESS)
        {
            if (reply.getPayload().length > 0)
            {
                issuedToken = new String(reply.getPayload(), StandardCharsets.US_ASCII);
            }
            else
            {
                status = ResultCode.INTERNAL_ERROR;
            }
        }
        clearReply(reply);
        if (issuedToken != null)
        {
            status = confirmSession(issuedToken);
        }
        return status;
    }

    private ResultCode confirmSession(String issuedToken)
    {
        ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.SESSION_STATUS, issuedToken, new byte[0]);
        ResultCode status = readStatus(reply);
        Role confirmedRole = null;
        if (status == ResultCode.SUCCESS)
        {
            confirmedRole = readRole(reply);
            if (confirmedRole == null)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
        }
        clearReply(reply);
        if (status == ResultCode.SUCCESS)
        {
            token = issuedToken;
            role = confirmedRole;
        }
        else if (status != ResultCode.INVALID_TOKEN)
        {
            ProtocolMessage<ResultCode> revocation = client.protectedRequest(RequestType.LOGOUT, issuedToken, new byte[0]);
            if (readStatus(revocation) != ResultCode.SUCCESS && readStatus(revocation) != ResultCode.INVALID_TOKEN)
            {
                LOGGER.warning("No fue posible confirmar la revocación de una sesión no habilitada.");
            }
            clearReply(revocation);
        }
        return status;
    }

    private Role readRole(ProtocolMessage<ResultCode> reply)
    {
        Role confirmedRole = null;
        String name = new String(reply.getPayload(), StandardCharsets.US_ASCII);
        for (Role value : Role.values())
        {
            if (value.name().equals(name))
            {
                confirmedRole = value;
            }
        }
        return confirmedRole;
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

    private void clearChallenge()
    {
        if (challenge != null)
        {
            Arrays.fill(challenge, (byte) 0);
            challenge = null;
        }
    }
}
