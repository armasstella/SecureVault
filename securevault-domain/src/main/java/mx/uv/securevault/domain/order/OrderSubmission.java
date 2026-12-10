package mx.uv.securevault.domain.order;

import java.util.Arrays;

public final class OrderSubmission implements AutoCloseable
{
    private final Order order;
    private final byte[] document;
    private final byte[] signature;

    OrderSubmission(Order order, byte[] document, byte[] signature)
    {
        this.order = order;
        this.document = document;
        this.signature = signature;
    }

    public static OrderSubmission create(Order order, byte[] document, byte[] signature)
    {
        OrderSubmission submission = null;
        if (order != null && new OrderSubmissionCodec().isPdf(document) && signature != null
            && signature.length == OrderSubmissionCodec.SIGNATURE_BYTES)
        {
            submission = new OrderSubmission(order, Arrays.copyOf(document, document.length),
                Arrays.copyOf(signature, signature.length));
        }
        return submission;
    }

    public Order getOrder()
    {
        return order;
    }

    public byte[] getDocument()
    {
        return document;
    }

    public byte[] getSignature()
    {
        return signature;
    }

    @Override
    public void close()
    {
        Arrays.fill(document, (byte) 0);
        Arrays.fill(signature, (byte) 0);
    }
}
