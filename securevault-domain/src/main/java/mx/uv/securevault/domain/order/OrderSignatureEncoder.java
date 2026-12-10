package mx.uv.securevault.domain.order;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import mx.uv.securevault.domain.primitives.OrderId;

public final class OrderSignatureEncoder
{
    public static final int FORMAT_VERSION = 1;
    private static final byte[] CONTEXT = "SecureVault/order".getBytes(StandardCharsets.US_ASCII);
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
        return encoded;
    }
}
