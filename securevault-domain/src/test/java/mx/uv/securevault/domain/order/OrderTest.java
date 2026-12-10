package mx.uv.securevault.domain.order;

import java.math.BigDecimal;
import java.util.UUID;
import mx.uv.securevault.domain.primitives.Beneficiary;
import mx.uv.securevault.domain.primitives.Money;
import mx.uv.securevault.domain.primitives.OrderDescription;
import mx.uv.securevault.domain.primitives.OrderId;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class OrderTest
{
    private static final long CREATED_AT = 1796860800000L;
    private static final OrderId ID = OrderId.create(UUID.fromString("12345678-1234-4234-8234-123456789abc"));

    @Test
    void createMoneyWithValidAmounts()
    {
        assertEquals(new BigDecimal("111.00"), Money.create("111").getValue());
        assertEquals(50L, Money.create("0.50").getCents());
        assertEquals(99999999999999L, Money.create("999999999999.99").getCents());
    }

    @Test
    void rejectInvalidAmounts()
    {
        String[] invalid = {"0111", "00.50", "0", "0.00", "1.", "1.001", "-1", "1,000", "1e2", "1000000000000", " 1", ""};
        for (String amount : invalid)
        {
            assertNull(Money.create(amount));
        }
        assertFalse(Money.acceptsInput("0111"));
        assertTrue(Money.acceptsInput("0."));
        assertTrue(Money.acceptsInput(""));
    }

    @Test
    void validateBeneficiaryWithoutChangingItsText()
    {
        assertEquals("María O’Connor", Beneficiary.create("María O’Connor").getValue());
        assertEquals("Servicios S.A. de C.V.", Beneficiary.create("Servicios S.A. de C.V.").getValue());
        assertNull(Beneficiary.create("Juan<>"));
        assertNull(Beneficiary.create("   "));
        assertNotNull(Beneficiary.create(repeat('A', 120)));
        assertNull(Beneficiary.create(repeat('A', 121)));
    }

    @Test
    void validateDescriptionWithoutChangingItsText()
    {
        String description = "Pago por reparación.\nFolio: 123";
        assertEquals(description, OrderDescription.create(description).getValue());
        assertNull(OrderDescription.create(" \n "));
        assertNull(OrderDescription.create("Texto\u0000"));
        assertNull(OrderDescription.create("Texto\u202E"));
        assertNull(OrderDescription.create("\uD800"));
        assertNotNull(OrderDescription.create(repeat('A', 1000)));
        assertNull(OrderDescription.create(repeat('A', 1001)));
    }

    @Test
    void preserveOrderIdInSixteenBytes()
    {
        OrderId generated = OrderId.generate();
        assertEquals(16, generated.toBytes().length);
        assertEquals(generated.getValue(), OrderId.fromBytes(generated.toBytes()).getValue());
        assertNull(OrderId.fromBytes(new byte[16]));
        assertNull(OrderId.fromBytes(new byte[15]));
    }

    @Test
    void rejectIncompleteOrderAndProtectHashFromModification()
    {
        byte[] hash = new byte[32];
        Money amount = Money.create("111");
        Beneficiary beneficiary = Beneficiary.create("Empresa");
        OrderDescription description = OrderDescription.create("Pago");
        Order.Origin origin = Order.Origin.create(ID, 1, CREATED_AT);
        OrderDetails details = OrderDetails.create(amount, beneficiary, description);
        assertNotNull(origin);
        assertNotNull(details);

        assertNull(Order.Origin.create(null, 1, CREATED_AT));
        assertNull(Order.Origin.create(ID, 0, CREATED_AT));
        assertNull(Order.Origin.create(ID, 1, 0));
        assertNull(OrderDetails.create(null, beneficiary, description));
        assertNull(OrderDetails.create(amount, null, description));
        assertNull(OrderDetails.create(amount, beneficiary, null));
        assertNull(Order.create(null, details, hash));
        assertNull(Order.create(origin, null, hash));
        assertNull(Order.create(origin, details, null));
        assertNull(Order.create(origin, details, new byte[31]));

        Order order = Order.create(origin, details, hash);
        assertNotNull(order);
        hash[0] = 1;
        order.getDocumentHash()[1] = 2;
        assertArrayEquals(new byte[32], order.getDocumentHash());
    }

    @Test
    void encodeSameAmountAndDistinguishTextBoundaries()
    {
        OrderSignatureEncoder codec = new OrderSignatureEncoder();
        byte[] first = codec.encode(order("111", "AB", "C"));
        assertArrayEquals(first, codec.encode(order("111.00", "AB", "C")));
        assertFalse(java.util.Arrays.equals(first, codec.encode(order("111", "A", "BC"))));
    }

    private Order order(String amount, String beneficiary, String description)
    {
        Order.Origin origin = Order.Origin.create(ID, 1, CREATED_AT);
        OrderDetails details = OrderDetails.create(Money.create(amount),
            Beneficiary.create(beneficiary), OrderDescription.create(description));
        Order order = Order.create(origin, details, new byte[32]);
        return order;
    }

    private String repeat(char character, int length)
    {
        char[] characters = new char[length];
        java.util.Arrays.fill(characters, character);
        String text = new String(characters);
        return text;
    }
}
