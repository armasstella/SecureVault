package mx.uv.securevault.dataaccess.repository;

import java.util.Arrays;
import mx.uv.securevault.domain.order.SignedOrder;

public final class EncryptedOrder
{
    private final SignedOrder signedOrder;
    private final byte[] encryptedData;
    private final byte[] encryptedDocument;

    public EncryptedOrder(SignedOrder signedOrder, byte[] encryptedData, byte[] encryptedDocument)
    {
        this.signedOrder = signedOrder;
        this.encryptedData = Arrays.copyOf(encryptedData, encryptedData.length);
        this.encryptedDocument = Arrays.copyOf(encryptedDocument, encryptedDocument.length);
    }

    public SignedOrder getSignedOrder()
    {
        return signedOrder;
    }

    public byte[] getEncryptedData()
    {
        byte[] data = Arrays.copyOf(encryptedData, encryptedData.length);
        return data;
    }

    public byte[] getEncryptedDocument()
    {
        byte[] document = Arrays.copyOf(encryptedDocument, encryptedDocument.length);
        return document;
    }
}
