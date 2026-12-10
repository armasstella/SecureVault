package mx.uv.securevault.domain.order;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import mx.uv.securevault.domain.primitives.Beneficiary;
import mx.uv.securevault.domain.primitives.Money;
import mx.uv.securevault.domain.primitives.OrderDescription;
import mx.uv.securevault.domain.primitives.OrderId;

public final class OrderSignatureEncoder
{
    public static final int FORMAT_VERSION = 1;
    public static final int MAX_ENCODED_BYTES = 8192 - 28;
    private static final byte[] CONTEXT = "SecureVault/order".getBytes(StandardCharsets.US_ASCII);
    private static final int MAX_BENEFICIARY_BYTES = 480;
    private static final int MAX_DESCRIPTION_BYTES = 4000;
    private static final int CENTS_SCALE = 2;
    private static final int FIXED_LENGTH = CONTEXT.length + Byte.BYTES + OrderId.BYTE_LENGTH
        + Long.BYTES * 3 + Integer.BYTES * 2 + Order.DOCUMENT_HASH_LENGTH;

    public byte[] encode(Order order)
    {
        byte[] beneficiary = order.getBeneficiary().getValue().getBytes(StandardCharsets.UTF_8);
        byte[] description = order.getDescription().getValue().getBytes(StandardCharsets.UTF_8);
        ByteBuffer buffer = ByteBuffer.allocate(FIXED_LENGTH + beneficiary.length + description.length);
        buffer.put(CONTEXT);
        buffer.put((byte) FORMAT_VERSION);
        buffer.put(order.getId().toBytes());
        buffer.putLong(order.getOperatorId());
        buffer.putLong(order.getCreatedAtMs());
        buffer.putLong(order.getAmount().getCents());
        buffer.putInt(beneficiary.length);
        buffer.put(beneficiary);
        buffer.putInt(description.length);
        buffer.put(description);
        buffer.put(order.getDocumentHash());
        byte[] encoded = buffer.array();
        Arrays.fill(beneficiary, (byte) 0);
        Arrays.fill(description, (byte) 0);
        return encoded;
    }

    public Order decode(byte[] encoded)
    {
        Order order = null;
        if (encoded != null && encoded.length >= FIXED_LENGTH && encoded.length <= MAX_ENCODED_BYTES)
        {
            ByteBuffer buffer = ByteBuffer.wrap(encoded);
            byte[] context = new byte[CONTEXT.length];
            buffer.get(context);
            if (Arrays.equals(context, CONTEXT) && buffer.get() == FORMAT_VERSION)
            {
                order = decodeFields(buffer);
                if (order != null)
                {
                    byte[] canonical = encode(order);
                    if (!Arrays.equals(canonical, encoded))
                    {
                        order = null;
                    }
                    Arrays.fill(canonical, (byte) 0);
                }
            }
        }
        return order;
    }

    private Order decodeFields(ByteBuffer buffer)
    {
        byte[] idBytes = new byte[OrderId.BYTE_LENGTH];
        buffer.get(idBytes);
        Order.Origin origin = Order.Origin.create(OrderId.fromBytes(idBytes), buffer.getLong(), buffer.getLong());
        Money amount = Money.create(BigDecimal.valueOf(buffer.getLong(), CENTS_SCALE).toPlainString());
        String beneficiary = readText(buffer, MAX_BENEFICIARY_BYTES);
        String description = readText(buffer, MAX_DESCRIPTION_BYTES);
        Order order = null;
        if (beneficiary != null && description != null && buffer.remaining() == Order.DOCUMENT_HASH_LENGTH)
        {
            byte[] hash = new byte[Order.DOCUMENT_HASH_LENGTH];
            buffer.get(hash);
            OrderDetails details = OrderDetails.create(amount, Beneficiary.create(beneficiary),
                OrderDescription.create(description));
            order = Order.create(origin, details, hash);
        }
        return order;
    }

    private String readText(ByteBuffer buffer, int maximum)
    {
        String text = null;
        if (buffer.remaining() >= Integer.BYTES)
        {
            int length = buffer.getInt();
            if (length > 0 && length <= maximum && length <= buffer.remaining())
            {
                byte[] bytes = new byte[length];
                buffer.get(bytes);
                text = new String(bytes, StandardCharsets.UTF_8);
                Arrays.fill(bytes, (byte) 0);
            }
        }
        return text;
    }
}
