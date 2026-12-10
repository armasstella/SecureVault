package mx.uv.securevault.domain.order;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class DecisionSignatureEncoder
{
    private static final byte[] CONTEXT = "SecureVault/decision".getBytes(StandardCharsets.US_ASCII);
    private static final byte VERSION = 1;
    private final OrderSignatureEncoder encoder = new OrderSignatureEncoder();

    public byte[] encode(Order order, byte[] operatorSignature, OrderDecision decision)
    {
        byte[] encoded = null;
        if (order != null && decision != null && operatorSignature != null
            && operatorSignature.length == OrderSubmissionCodec.SIGNATURE_BYTES
            && order.getOperatorId() != decision.getAuthorizerId()
            && decision.getDecidedAtMs() >= order.getCreatedAtMs())
        {
            byte[] canonicalOrder = encoder.encode(order);
            int length = CONTEXT.length + Byte.BYTES * 2 + Long.BYTES * 2
                + Integer.BYTES + canonicalOrder.length + operatorSignature.length;
            encoded = ByteBuffer.allocate(length).put(CONTEXT).put(VERSION)
                .putLong(decision.getAuthorizerId()).putLong(decision.getDecidedAtMs())
                .put((byte) decision.getStatus().getCode()).putInt(canonicalOrder.length)
                .put(canonicalOrder).put(operatorSignature).array();
            Arrays.fill(canonicalOrder, (byte) 0);
        }
        return encoded;
    }
}
