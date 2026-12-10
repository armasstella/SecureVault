package mx.uv.securevault.server.service;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.logging.Logger;
import mx.uv.securevault.dataaccess.model.StoredOrder;
import mx.uv.securevault.dataaccess.repository.OrderRepository;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.order.Order;
import mx.uv.securevault.domain.order.OrderSignatureEncoder;
import mx.uv.securevault.domain.order.OrderSubmission;
import mx.uv.securevault.domain.order.OrderSubmissionCodec;
import mx.uv.securevault.domain.order.SigningKey;
import mx.uv.securevault.security.encryption.OrderCipher;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.Sha256Hasher;
import mx.uv.securevault.security.signature.RsaDigitalSignature;

public final class OrderIntegrityVerifier
{
    private static final String KEY_ALGORITHM = "RSA";
    private static final Logger LOGGER = Logger.getLogger(OrderIntegrityVerifier.class.getName());
    private final OrderRepository repository;
    private final OrderCipher cipher;
    private final OrderSignatureEncoder encoder = new OrderSignatureEncoder();
    private final OrderSubmissionCodec codec = new OrderSubmissionCodec();
    private final Sha256Hasher hasher = new Sha256Hasher();
    private final RsaDigitalSignature signatures = new RsaDigitalSignature();

    public OrderIntegrityVerifier(OrderRepository repository, OrderCipher cipher)
    {
        this.repository = repository;
        this.cipher = cipher;
    }

    public OrderSubmission verify(StoredOrder stored) throws CryptographyException, PersistenceException
    {
        OrderSubmission verifiedOrder = null;
        byte[] canonicalOrder = null;
        byte[] document = null;
        try
        {
            if (stored.getMetadata().getFormatVersion() == OrderSignatureEncoder.FORMAT_VERSION)
            {
                byte[] id = stored.getId().toBytes();
                canonicalOrder = cipher.decrypt(stored.getContent().getEncryptedOrderData(), id, OrderCipher.Field.DATA);
                Order order = encoder.decode(canonicalOrder);
                if (matchesMetadata(order, stored))
                {
                    document = cipher.decrypt(stored.getContent().getEncryptedDocument(), id, OrderCipher.Field.DOCUMENT);
                    if (validDocument(order, document) && validOperatorSignature(stored, canonicalOrder))
                    {
                        verifiedOrder = OrderSubmission.create(order, document, stored.getContent().getProof().getOperatorSignature());
                    }
                }
            }
        }
        catch (ProviderException exception)
        {
            LOGGER.severe("El proveedor criptográfico no pudo verificar la orden almacenada.");
            throw new CryptographyException("No fue posible verificar la orden.", exception);
        }
        finally
        {
            clear(canonicalOrder);
            clear(document);
        }
        return verifiedOrder;
    }

    public boolean verifySignature(SigningKey key, byte[] canonical, byte[] signature) throws CryptographyException
    {
        boolean verified = false;
        if (key != null && canonical != null)
        {
            try
            {
                byte[] encoded = key.getEncoded();
                byte[] fingerprint = hasher.hash(encoded).orElse(null);
                if (MessageDigest.isEqual(fingerprint, key.getFingerprint()))
                {
                    PublicKey publicKey = KeyFactory.getInstance(KEY_ALGORITHM).generatePublic(new X509EncodedKeySpec(encoded));
                    verified = signatures.verify(canonical, signature, publicKey);
                }
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe("No fue posible interpretar la llave pública registrada.");
                throw new CryptographyException("No fue posible verificar la llave pública.", exception);
            }
            catch (ProviderException exception)
            {
                LOGGER.severe("El proveedor criptográfico no pudo verificar la llave pública.");
                throw new CryptographyException("No fue posible verificar la llave pública.", exception);
            }
        }
        return verified;
    }

    public boolean validDocument(Order order, byte[] document) throws CryptographyException
    {
        boolean valid = false;
        if (codec.isPdf(document))
        {
            byte[] documentHash = hasher.hash(document).orElse(null);
            valid = MessageDigest.isEqual(order.getDocumentHash(), documentHash);
        }
        return valid;
    }

    private boolean matchesMetadata(Order order, StoredOrder stored)
    {
        StoredOrder.Metadata metadata = stored.getMetadata();
        boolean matches = order != null && order.getId().getValue().equals(stored.getId().getValue())
            && order.getOperatorId() == metadata.getOperatorId() && order.getCreatedAtMs() == metadata.getCreatedAtMs()
            && MessageDigest.isEqual(order.getDocumentHash(), stored.getContent().getProof().getDocumentHash());
        return matches;
    }

    private boolean validOperatorSignature(StoredOrder stored, byte[] canonicalOrder)
        throws CryptographyException, PersistenceException
    {
        UserIdentity operator = new UserIdentity(stored.getMetadata().getOperatorId(), Role.OPERATOR);
        SigningKey key = repository.findHistoricalSigningKey(operator);
        StoredOrder.Proof proof = stored.getContent().getProof();
        boolean verified = key != null && MessageDigest.isEqual(key.getFingerprint(), proof.getOperatorKeyFingerprint())
            && verifySignature(key, canonicalOrder, proof.getOperatorSignature());
        return verified;
    }

    private void clear(byte[] bytes)
    {
        if (bytes != null)
        {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
