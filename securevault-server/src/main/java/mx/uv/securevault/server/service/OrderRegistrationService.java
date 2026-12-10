package mx.uv.securevault.server.service;

import java.security.ProviderException;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.dataaccess.model.EncryptedOrder;
import mx.uv.securevault.dataaccess.model.OrderPersistenceResult;
import mx.uv.securevault.dataaccess.repository.OrderRepository;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.order.Order;
import mx.uv.securevault.domain.order.OrderSignatureEncoder;
import mx.uv.securevault.domain.order.OrderSubmission;
import mx.uv.securevault.domain.order.OrderSubmissionCodec;
import mx.uv.securevault.domain.order.SignedOrder;
import mx.uv.securevault.domain.order.SigningKey;
import mx.uv.securevault.security.encryption.OrderCipher;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class OrderRegistrationService
{
    private static final long MAX_CLOCK_DIFFERENCE_MS = TimeUnit.MINUTES.toMillis(5);
    private static final Logger LOGGER = Logger.getLogger(OrderRegistrationService.class.getName());
    private final OrderRepository repository;
    private final OrderCipher cipher;
    private final OrderSubmissionCodec codec = new OrderSubmissionCodec();
    private final OrderSignatureEncoder encoder = new OrderSignatureEncoder();
    private final OrderIntegrityVerifier integrity;

    public OrderRegistrationService(OrderRepository repository, OrderCipher cipher, OrderIntegrityVerifier integrity)
    {
        this.repository = repository;
        this.cipher = cipher;
        this.integrity = integrity;
    }

    public ResultCode register(UserIdentity identity, byte[] payload, int offset)
    {
        ResultCode status = ResultCode.INVALID_REQUEST;
        try (OrderSubmission submission = codec.decode(payload, offset))
        {
            if (identity.getRole() != Role.OPERATOR)
            {
                status = ResultCode.FORBIDDEN;
            }
            else if (submission != null)
            {
                status = validateAndStore(identity, submission);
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
        catch (ProviderException exception)
        {
            LOGGER.severe("El proveedor criptográfico no pudo procesar la orden.");
            status = ResultCode.INTERNAL_ERROR;
        }
        return status;
    }

    private ResultCode validateAndStore(UserIdentity identity, OrderSubmission submission)
        throws CryptographyException, PersistenceException
    {
        Order order = submission.getOrder();
        ResultCode status = ResultCode.INVALID_REQUEST;
        if (order.getOperatorId() != identity.getId())
        {
            status = ResultCode.FORBIDDEN;
        }
        else if (validDate(order) && codec.isPdf(submission.getDocument()))
        {
            status = ResultCode.INTEGRITY_REJECTED;
            if (integrity.validDocument(order, submission.getDocument()))
            {
                SigningKey signingKey = repository.findSigningKey(identity);
                status = verifyAndStore(submission, signingKey);
            }
        }
        return status;
    }

    private boolean validDate(Order order)
    {
        long now = System.currentTimeMillis();
        long date = order.getCreatedAtMs();
        boolean valid = date >= now - MAX_CLOCK_DIFFERENCE_MS && date <= now + MAX_CLOCK_DIFFERENCE_MS;
        return valid;
    }

    private ResultCode verifyAndStore(OrderSubmission submission, SigningKey signingKey)
    {
        ResultCode status = ResultCode.INTEGRITY_REJECTED;
        if (signingKey != null)
        {
            byte[] canonical = encoder.encode(submission.getOrder());
            try
            {
                if (integrity.verifySignature(signingKey, canonical, submission.getSignature()))
                {
                    status = persist(submission, signingKey, canonical);
                }
            }
            catch (CryptographyException exception)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
            catch (PersistenceException exception)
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

    private ResultCode persist(OrderSubmission submission, SigningKey signingKey, byte[] canonical)
        throws CryptographyException, PersistenceException
    {
        Order order = submission.getOrder();
        byte[] id = order.getId().toBytes();
        byte[] encryptedOrderData = cipher.encrypt(canonical, id, OrderCipher.Field.DATA);
        byte[] encryptedDocument = cipher.encrypt(submission.getDocument(), id, OrderCipher.Field.DOCUMENT);
        ResultCode status = ResultCode.INTERNAL_ERROR;
        if (encryptedOrderData != null && encryptedDocument != null)
        {
            SignedOrder signed = SignedOrder.create(order, submission.getSignature(), signingKey.getFingerprint());
            EncryptedOrder encrypted = new EncryptedOrder(signed, encryptedOrderData, encryptedDocument);
            OrderPersistenceResult registration = repository.store(encrypted);
            status = registrationStatus(registration);
        }
        return status;
    }

    private ResultCode registrationStatus(OrderPersistenceResult registration)
    {
        ResultCode status = ResultCode.INTERNAL_ERROR;
        if (registration == OrderPersistenceResult.STORED)
        {
            status = ResultCode.SUCCESS;
        }
        else if (registration == OrderPersistenceResult.CONFLICT)
        {
            status = ResultCode.CONFLICT;
        }
        else if (registration == OrderPersistenceResult.REJECTED)
        {
            status = ResultCode.FORBIDDEN;
        }
        return status;
    }
}
