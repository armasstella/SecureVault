package mx.uv.securevault.dataaccess.model;

import java.util.Arrays;
import mx.uv.securevault.domain.order.SignedOrder;

public final class EncryptedOrder
{
    private final SignedOrder signedOrder;
    private final byte[] encryptedOrderData;
    private final byte[] encryptedDocument;

    public EncryptedOrder(SignedOrder signedOrder, byte[] encryptedOrderData, byte[] encryptedDocument)
    {
        this.signedOrder = signedOrder;
        this.encryptedOrderData = Arrays.copyOf(encryptedOrderData, encryptedOrderData.length);
        this.encryptedDocument = Arrays.copyOf(encryptedDocument, encryptedDocument.length);
    }

    public SignedOrder getSignedOrder()
    {
        return signedOrder;
    }

    public byte[] getEncryptedOrderData()
    {
        byte[] orderData = Arrays.copyOf(encryptedOrderData, encryptedOrderData.length);
        return orderData;
    }

    public byte[] getEncryptedDocument()
    {
        byte[] document = Arrays.copyOf(encryptedDocument, encryptedDocument.length);
        return document;
    }
}
