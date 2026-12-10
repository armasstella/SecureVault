package mx.uv.securevault.server.service;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.dataaccess.repository.EncryptedOrder;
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
import mx.uv.securevault.security.integrity.Sha256Hasher;
import mx.uv.securevault.security.signature.RsaDigitalSignature;

public final class OrderRegistrationService
{
    private static final long MAX_CLOCK_DIFFERENCE_MS = TimeUnit.MINUTES.toMillis(5);
    private static final String KEY_ALGORITHM = "RSA";
    private static final Logger LOGGER = Logger.getLogger(OrderRegistrationService.class.getName());
    private final OrderRepository repository;
    private final OrderCipher cipher;
    private final OrderSubmissionCodec codec = new OrderSubmissionCodec();
    private final OrderSignatureEncoder encoder = new OrderSignatureEncoder();
    private final Sha256Hasher hasher = new Sha256Hasher();
    private final RsaDigitalSignature signatures = new RsaDigitalSignature();

    public OrderRegistrationService(OrderRepository repository, OrderCipher cipher)
    {
        this.repository = repository;
        this.cipher = cipher;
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
            byte[] documentHash = hasher.hash(submission.getDocument()).orElse(null);
            status = ResultCode.INTEGRITY_REJECTED;
            if (documentHash != null && MessageDigest.isEqual(documentHash, order.getDocumentHash()))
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
                if (verifySignature(submission, signingKey, canonical))
                {
                    status = persist(submission, signingKey, canonical);
                }
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe("No fue posible verificar la llave pública de la orden. Tipo: " + exception.getClass().getSimpleName());
                status = ResultCode.INTERNAL_ERROR;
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

    private boolean verifySignature(OrderSubmission submission, SigningKey key, byte[] canonical)
        throws GeneralSecurityException, CryptographyException
    {
        byte[] encoded = key.getEncoded();
        byte[] fingerprint = hasher.hash(encoded).orElse(null);
        boolean verified = false;
        if (fingerprint != null && MessageDigest.isEqual(fingerprint, key.getFingerprint()))
        {
            PublicKey publicKey = KeyFactory.getInstance(KEY_ALGORITHM).generatePublic(new X509EncodedKeySpec(encoded));
            verified = signatures.verify(canonical, submission.getSignature(), publicKey);
        }
        return verified;
    }

    private ResultCode persist(OrderSubmission submission, SigningKey signingKey, byte[] canonical)
        throws CryptographyException, PersistenceException
    {
        Order order = submission.getOrder();
        byte[] id = order.getId().toBytes();
        byte[] encryptedData = cipher.encrypt(canonical, id, OrderCipher.Field.DATA);
        byte[] encryptedDocument = cipher.encrypt(submission.getDocument(), id, OrderCipher.Field.DOCUMENT);
        ResultCode status = ResultCode.INTERNAL_ERROR;
        if (encryptedData != null && encryptedDocument != null)
        {
            SignedOrder signed = SignedOrder.create(order, submission.getSignature(), signingKey.getFingerprint());
            EncryptedOrder encrypted = new EncryptedOrder(signed, encryptedData, encryptedDocument);
            OrderRepository.Registration registration = repository.store(encrypted);
            status = registrationStatus(registration);
        }
        return status;
    }

    private ResultCode registrationStatus(OrderRepository.Registration registration)
    {
        ResultCode status = ResultCode.INTERNAL_ERROR;
        if (registration == OrderRepository.Registration.STORED)
        {
            status = ResultCode.SUCCESS;
        }
        else if (registration == OrderRepository.Registration.CONFLICT)
        {
            status = ResultCode.CONFLICT;
        }
        else if (registration == OrderRepository.Registration.REJECTED)
        {
            status = ResultCode.FORBIDDEN;
        }
        return status;
    }
}
