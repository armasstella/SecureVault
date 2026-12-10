package mx.uv.securevault.client.service;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.UUID;
import mx.uv.securevault.domain.order.OrderSignatureEncoder;
import mx.uv.securevault.domain.order.Order;
import mx.uv.securevault.domain.order.OrderDetails;
import mx.uv.securevault.domain.primitives.Beneficiary;
import mx.uv.securevault.domain.primitives.Money;
import mx.uv.securevault.domain.primitives.OrderDescription;
import mx.uv.securevault.domain.primitives.OrderId;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.Sha256Hasher;
import mx.uv.securevault.security.signature.RsaDigitalSignature;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class OrderSignatureTest
{
    private static final long CREATED_AT = 1796860800000L;
    private static final OrderId ID = OrderId.create(UUID.fromString("12345678-1234-4234-8234-123456789abc"));
    private static KeyPair operatorKey;
    private static KeyPair otherKey;
    private final OrderSignatureEncoder codec = new OrderSignatureEncoder();
    private final RsaDigitalSignature signatures = new RsaDigitalSignature();
    private final Sha256Hasher hasher = new Sha256Hasher();

    @BeforeAll
    static void prepareKeys() throws NoSuchAlgorithmException
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        operatorKey = generator.generateKeyPair();
        otherKey = generator.generateKeyPair();
    }

    @Test
    void verifyOriginalOrderAndRejectAnotherPublicKey() throws CryptographyException
    {
        Order order = originalOrder();
        byte[] data = codec.encode(order);
        byte[] signature = signatures.sign(data, operatorKey.getPrivate()).orElse(null);
        assertNotNull(signature);
        assertEquals(256, signature.length);
        assertTrue(signatures.verify(data, signature, operatorKey.getPublic()));
        assertFalse(signatures.verify(data, signature, otherKey.getPublic()));
        byte[] altered = Arrays.copyOf(signature, signature.length);
        altered[0] ^= 1;
        assertFalse(signatures.verify(data, altered, operatorKey.getPublic()));
    }

    @Test
    void rejectChangesToEverySignedField() throws CryptographyException
    {
        Order order = originalOrder();
        byte[] signature = signatures.sign(codec.encode(order), operatorKey.getPrivate()).orElse(null);
        assertNotNull(signature);
        byte[] hash = order.getDocumentHash();
        byte[] differentHash = hasher.hash("Otro documento".getBytes(StandardCharsets.UTF_8)).orElse(null);
        Order.Origin origin = Order.Origin.create(ID, 1, CREATED_AT);
        OrderDetails details = OrderDetails.create(order.getAmount(),
            order.getBeneficiary(), order.getDescription());
        Order[] altered = {
            Order.create(Order.Origin.create(OrderId.generate(), 1, CREATED_AT), details, hash),
            Order.create(Order.Origin.create(ID, 2, CREATED_AT), details, hash),
            Order.create(Order.Origin.create(ID, 1, CREATED_AT + 1), details, hash),
            Order.create(origin, OrderDetails.create(Money.create("112"),
                order.getBeneficiary(), order.getDescription()), hash),
            Order.create(origin, OrderDetails.create(order.getAmount(),
                Beneficiary.create("Otra empresa"), order.getDescription()), hash),
            Order.create(origin, OrderDetails.create(order.getAmount(),
                order.getBeneficiary(), OrderDescription.create("Otro motivo")), hash),
            Order.create(origin, details, differentHash)
        };
        for (Order changed : altered)
        {
            assertNotNull(changed);
            assertFalse(signatures.verify(codec.encode(changed), signature, operatorKey.getPublic()));
        }
    }

    private Order originalOrder() throws CryptographyException
    {
        byte[] hash = hasher.hash("Documento sintético".getBytes(StandardCharsets.UTF_8)).orElse(null);
        Order.Origin origin = Order.Origin.create(ID, 1, CREATED_AT);
        OrderDetails details = OrderDetails.create(Money.create("111"),
            Beneficiary.create("Empresa"), OrderDescription.create("Pago"));
        Order order = Order.create(origin, details, hash);
        return order;
    }
}
