package mx.uv.securevault.dataaccess.model;

import mx.uv.securevault.domain.primitives.OrderId;

public final class StoredOrder
{
    private final OrderId id;
    private final Metadata metadata;
    private final Content content;

    public StoredOrder(OrderId id, Metadata metadata, Content content)
    {
        this.id = id;
        this.metadata = metadata;
        this.content = content;
    }

    public OrderId getId()
    {
        return id;
    }

    public Metadata getMetadata()
    {
        return metadata;
    }

    public Content getContent()
    {
        return content;
    }

    public static final class Metadata
    {
        private final long operatorId;
        private final long createdAtMs;
        private final int formatVersion;

        public Metadata(long operatorId, long createdAtMs, int formatVersion)
        {
            this.operatorId = operatorId;
            this.createdAtMs = createdAtMs;
            this.formatVersion = formatVersion;
        }

        public long getOperatorId()
        {
            return operatorId;
        }

        public long getCreatedAtMs()
        {
            return createdAtMs;
        }

        public int getFormatVersion()
        {
            return formatVersion;
        }
    }

    public static final class Content
    {
        private final byte[] encryptedOrderData;
        private final byte[] encryptedDocument;
        private final Proof proof;

        public Content(byte[] encryptedOrderData, byte[] encryptedDocument, Proof proof)
        {
            this.encryptedOrderData = encryptedOrderData;
            this.encryptedDocument = encryptedDocument;
            this.proof = proof;
        }

        public byte[] getEncryptedOrderData()
        {
            return encryptedOrderData;
        }

        public byte[] getEncryptedDocument()
        {
            return encryptedDocument;
        }

        public Proof getProof()
        {
            return proof;
        }
    }

    public static final class Proof
    {
        private final byte[] documentHash;
        private final byte[] operatorSignature;
        private final byte[] operatorKeyFingerprint;

        public Proof(byte[] documentHash, byte[] operatorSignature, byte[] operatorKeyFingerprint)
        {
            this.documentHash = documentHash;
            this.operatorSignature = operatorSignature;
            this.operatorKeyFingerprint = operatorKeyFingerprint;
        }

        public byte[] getDocumentHash()
        {
            return documentHash;
        }

        public byte[] getOperatorSignature()
        {
            return operatorSignature;
        }

        public byte[] getOperatorKeyFingerprint()
        {
            return operatorKeyFingerprint;
        }
    }
}
