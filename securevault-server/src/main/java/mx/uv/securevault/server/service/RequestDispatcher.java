package mx.uv.securevault.server.service;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.ProviderException;
import java.util.Arrays;
import java.util.UUID;
import java.util.logging.Logger;
import mx.uv.securevault.contracts.protocol.AuthenticationProtocol;
import mx.uv.securevault.contracts.protocol.MessageCodec;
import mx.uv.securevault.contracts.protocol.ProtocolMessage;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.dataaccess.model.AuditEventType;
import mx.uv.securevault.dataaccess.repository.AuditChainRepository;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.domain.primitives.OrderId;
import mx.uv.securevault.domain.primitives.Username;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class RequestDispatcher
{
    private static final Logger LOGGER = Logger.getLogger(RequestDispatcher.class.getName());
    private final MessageCodec codec = new MessageCodec();
    private final AuthenticationProtocol protocol = new AuthenticationProtocol();
    private final LoginGuard guard = new LoginGuard();
    private final PasswordVerificationService passwords;
    private final MfaVerificationService mfa;
    private final SessionService sessions;
    private final OrderRegistrationService orders;
    private final OrderAuthorizationService authorizations;
    private final AuditChainRepository audit;
    private final AuditService auditService;

    public RequestDispatcher(PasswordVerificationService passwords, MfaVerificationService mfa,
                             SessionService sessions, OrderRegistrationService orders, OrderAuthorizationService authorizations,
                             AuditChainRepository audit, AuditService auditService)
    {
        this.passwords = passwords;
        this.mfa = mfa;
        this.sessions = sessions;
        this.orders = orders;
        this.authorizations = authorizations;
        this.audit = audit;
        this.auditService = auditService;
    }

    public byte[] dispatch(byte[] request)
    {
        byte[] response = null;
        ProtocolMessage<RequestType> message = codec.decodeRequest(request);
        if (message != null)
        {
            try
            {
                response = route(message.getCode(), message.getPayload());
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe("No fue posible procesar la sesión. Tipo: " + exception.getClass().getSimpleName());
                response = response(ResultCode.INTERNAL_ERROR);
            }
            catch (CryptographyException exception)
            {
                response = response(ResultCode.INTERNAL_ERROR);
            }
            catch (PersistenceException exception)
            {
                response = response(ResultCode.INTERNAL_ERROR);
            }
            catch (ProviderException exception)
            {
                LOGGER.severe("El proveedor criptográfico no pudo procesar la petición.");
                response = response(ResultCode.INTERNAL_ERROR);
            }
            finally
            {
                message.clearPayload();
            }
        }
        else
        {
            response = response(ResultCode.INVALID_REQUEST);
        }
        return response;
    }

    private byte[] route(RequestType type, byte[] payload)
        throws GeneralSecurityException, CryptographyException, PersistenceException
    {
        byte[] reply;
        if (type == RequestType.PING)
        {
            ResultCode pingCode = ResultCode.INVALID_REQUEST;
            if (payload.length == 0)
            {
                pingCode = ResultCode.SUCCESS;
            }
            reply = response(pingCode);
        }
        else if (type == RequestType.LOGIN)
        {
            reply = login(payload);
        }
        else if (type == RequestType.VERIFY_LOGIN_MFA)
        {
            reply = verifyMfa(payload);
        }
        else
        {
            reply = protectedRequest(type, payload);
        }
        return reply;
    }

    private byte[] login(byte[] payload)
    {
        byte[] reply;
        String username = protocol.loginUsername(payload);
        if (!Username.isValid(username))
        {
            reply = response(ResultCode.INVALID_REQUEST);
        }
        else if (!guard.allowLogin(username))
        {
            LOGGER.warning("Límite de intentos de autenticación alcanzado.");
            reply = response(ResultCode.RATE_LIMITED);
        }
        else
        {
            char[] password = protocol.loginPassword(payload);
            PasswordVerification verification = passwords.verify(username, new ReadOnceSecret(password));
            reply = passwordResponse(verification);
        }
        return reply;
    }

    private byte[] passwordResponse(PasswordVerification verification)
    {
        byte[] reply;
        if (verification.getStatus() == PasswordVerification.Status.FIRST_FACTOR_VERIFIED)
        {
            UUID challenge = guard.createChallenge(verification.getIdentity());
            if (challenge != null)
            {
                reply = response(ResultCode.INTERNAL_ERROR);
                if (audit.recordSecurityEvent(verification.getIdentity().getId(), AuditEventType.LOGIN_PASSWORD_VERIFIED))
                {
                    reply = response(ResultCode.MFA_REQUIRED, protocol.challengePayload(challenge));
                }
            }
            else
            {
                reply = response(ResultCode.RATE_LIMITED);
            }
        }
        else if (verification.getStatus() == PasswordVerification.Status.ERROR)
        {
            audit.recordSecurityEvent(null, AuditEventType.LOGIN_PASSWORD_ERROR);
            reply = response(ResultCode.INTERNAL_ERROR);
        }
        else
        {
            LOGGER.warning("Primer factor de autenticación rechazado.");
            audit.recordSecurityEvent(null, AuditEventType.LOGIN_PASSWORD_REJECTED);
            reply = response(ResultCode.AUTHENTICATION_FAILED);
        }
        return reply;
    }

    private byte[] verifyMfa(byte[] payload) throws GeneralSecurityException
    {
        byte[] reply;
        UUID challenge = protocol.mfaChallenge(payload);
        UserIdentity identity = guard.consumeChallenge(challenge);
        if (identity == null)
        {
            LOGGER.warning("Verificación MFA rechazada: solicitud de autenticación no vigente.");
            reply = response(ResultCode.AUTHENTICATION_FAILED);
        }
        else
        {
            MfaVerification verification = mfa.verify(identity, new ReadOnceSecret(protocol.mfaCode(payload)));
            if (verification == MfaVerification.VERIFIED)
            {
                String token = sessions.issue(identity);
                if (token != null)
                {
                    reply = response(ResultCode.INTERNAL_ERROR);
                    if (audit.recordSecurityEvent(identity.getId(), AuditEventType.LOGIN_MFA_VERIFIED))
                    {
                        LOGGER.info("Autenticación multifactor completada.");
                        reply = response(ResultCode.SUCCESS, token.getBytes(StandardCharsets.US_ASCII));
                    }
                }
                else
                {
                    audit.recordSecurityEvent(identity.getId(), AuditEventType.LOGIN_MFA_ERROR);
                    reply = response(ResultCode.INTERNAL_ERROR);
                }
            }
            else if (verification == MfaVerification.ERROR)
            {
                audit.recordSecurityEvent(identity.getId(), AuditEventType.LOGIN_MFA_ERROR);
                reply = response(ResultCode.INTERNAL_ERROR);
            }
            else
            {
                LOGGER.warning("Segundo factor de autenticación rechazado.");
                audit.recordSecurityEvent(identity.getId(), AuditEventType.LOGIN_MFA_REJECTED);
                reply = response(ResultCode.AUTHENTICATION_FAILED);
            }
        }
        return reply;
    }

    private byte[] protectedRequest(RequestType type, byte[] payload)
        throws GeneralSecurityException, CryptographyException, PersistenceException
    {
        byte[] reply;
        String token = protocol.readToken(payload);
        UserIdentity identity = sessions.validate(token);
        if (identity == null)
        {
            LOGGER.warning("Petición rechazada por sesión no válida.");
            reply = response(ResultCode.INVALID_TOKEN);
        }
        else if (!isAllowed(type, identity.getRole()))
        {
            LOGGER.warning("Petición rechazada por falta de permisos.");
            audit.recordSecurityEvent(identity.getId(), AuditEventType.ACCESS_DENIED);
            reply = response(ResultCode.FORBIDDEN);
        }
        else if (type == RequestType.LOGOUT || type == RequestType.SESSION_STATUS
            || type == RequestType.SESSION_IDENTITY)
        {
            if (protocol.hasOnlyToken(payload, token))
            {
                reply = sessionRequest(type, token, identity);
            }
            else
            {
                reply = response(ResultCode.INVALID_REQUEST);
            }
        }
        else if (type == RequestType.REGISTER_ORDER)
        {
            ResultCode status = orders.register(identity, payload, Short.BYTES + token.length());
            recordOrderFailure(identity, status, RequestType.REGISTER_ORDER);
            reply = response(status);
        }
        else if (identity.getRole() == Role.AUTHORIZER)
        {
            reply = authorizationRequest(type, identity, ByteBuffer.wrap(payload, Short.BYTES + token.length(),
                payload.length - Short.BYTES - token.length()).slice());
        }
        else if (identity.getRole() == Role.AUDITOR)
        {
            ByteBuffer body = ByteBuffer.wrap(payload, Short.BYTES + token.length(),
                payload.length - Short.BYTES - token.length()).slice();
            reply = auditService.execute(type, identity, body);
        }
        else
        {
            reply = response(ResultCode.NOT_IMPLEMENTED);
        }
        return reply;
    }

    private byte[] authorizationRequest(RequestType type, UserIdentity identity, ByteBuffer body)
        throws PersistenceException, CryptographyException
    {
        byte[] reply = response(ResultCode.INVALID_REQUEST);
        if (type == RequestType.LIST_PENDING_ORDERS && !body.hasRemaining())
        {
            reply = authorizations.list(identity);
        }
        else if (type == RequestType.GET_ORDER_DETAIL && body.remaining() == OrderId.BYTE_LENGTH)
        {
            byte[] id = new byte[OrderId.BYTE_LENGTH];
            body.get(id);
            reply = authorizations.detail(identity, OrderId.fromBytes(id));
        }
        else if (type == RequestType.DECIDE_ORDER)
        {
            ResultCode status = authorizations.decide(identity, body.array(), body.arrayOffset());
            recordOrderFailure(identity, status, RequestType.DECIDE_ORDER);
            reply = response(status);
        }
        return reply;
    }

    private byte[] sessionRequest(RequestType type, String token, UserIdentity identity)
        throws GeneralSecurityException, CryptographyException, PersistenceException
    {
        byte[] reply;
        if (type == RequestType.SESSION_STATUS)
        {
            reply = response(ResultCode.SUCCESS, identity.getRole().name().getBytes(StandardCharsets.US_ASCII));
        }
        else if (type == RequestType.SESSION_IDENTITY)
        {
            byte[] id = ByteBuffer.allocate(Long.BYTES).putLong(identity.getId()).array();
            reply = response(ResultCode.SUCCESS, id);
        }
        else if (sessions.revoke(token))
        {
            LOGGER.info("Sesión revocada correctamente.");
            audit.recordSecurityEvent(identity.getId(), AuditEventType.SESSION_REVOKED);
            reply = response(ResultCode.SUCCESS);
        }
        else
        {
            reply = response(ResultCode.INVALID_TOKEN);
        }
        return reply;
    }

    private void recordOrderFailure(UserIdentity identity, ResultCode status, RequestType type)
    {
        if (status != ResultCode.SUCCESS && status != ResultCode.RATE_LIMITED)
        {
            AuditEventType event = AuditEventType.ORDER_REGISTRATION_REJECTED;
            if (type == RequestType.DECIDE_ORDER)
            {
                event = AuditEventType.ORDER_DECISION_REJECTED;
                if (status == ResultCode.INTERNAL_ERROR)
                {
                    event = AuditEventType.ORDER_DECISION_ERROR;
                }
            }
            else if (status == ResultCode.INTERNAL_ERROR)
            {
                event = AuditEventType.ORDER_REGISTRATION_ERROR;
            }
            audit.recordSecurityEvent(identity.getId(), event);
        }
    }

    private boolean isAllowed(RequestType type, Role role)
    {
        boolean allowed = false;
        if (type == RequestType.SESSION_STATUS || type == RequestType.SESSION_IDENTITY || type == RequestType.LOGOUT)
        {
            allowed = true;
        }
        else if (role == Role.OPERATOR)
        {
            allowed = type == RequestType.REGISTER_ORDER;
        }
        else if (role == Role.AUTHORIZER)
        {
            allowed = type == RequestType.LIST_PENDING_ORDERS || type == RequestType.GET_ORDER_DETAIL
                || type == RequestType.DECIDE_ORDER;
        }
        else if (role == Role.AUDITOR)
        {
            allowed = type == RequestType.LIST_AUDIT_RECORDS || type == RequestType.AUDIT_INTEGRITY
                || type == RequestType.LIST_AUDIT_ORDERS || type == RequestType.AUDIT_ORDERS;
        }
        return allowed;
    }

    private byte[] response(ResultCode code)
    {
        byte[] reply = response(code, new byte[0]);
        return reply;
    }

    private byte[] response(ResultCode code, byte[] payload)
    {
        byte[] reply = codec.encodeResponse(code, payload);
        Arrays.fill(payload, (byte) 0);
        return reply;
    }
}
