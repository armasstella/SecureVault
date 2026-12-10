package mx.uv.securevault.domain.order;

import java.util.Arrays;

public final class SignedOrder
{
    private final Order order;
    private final byte[] signature;
    private final byte[] keyFingerprint;

    private SignedOrder(Order order, byte[] signature, byte[] keyFingerprint)
    {
        this.order = order;
        this.signature = Arrays.copyOf(signature, signature.length);
        this.keyFingerprint = Arrays.copyOf(keyFingerprint, keyFingerprint.length);
    }

    public static SignedOrder create(Order order, byte[] signature, byte[] keyFingerprint)
    {
        SignedOrder signed = null;
        if (order != null && signature != null && signature.length == OrderSubmissionCodec.SIGNATURE_BYTES
            && keyFingerprint != null && keyFingerprint.length == Order.DOCUMENT_HASH_LENGTH)
        {
            signed = new SignedOrder(order, signature, keyFingerprint);
        }
        return signed;
    }

    public Order getOrder()
    {
        return order;
    }

    public byte[] getSignature()
    {
        byte[] bytes = Arrays.copyOf(signature, signature.length);
        return bytes;
    }

    public byte[] getKeyFingerprint()
    {
        byte[] bytes = Arrays.copyOf(keyFingerprint, keyFingerprint.length);
        return bytes;
    }
}
