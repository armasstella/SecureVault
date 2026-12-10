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
