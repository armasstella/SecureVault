package mx.uv.securevault.domain.order;

import java.util.Arrays;

public final class SignedDecision
{
    private final OrderDecision decision;
    private final byte[] signature;
    private final byte[] keyFingerprint;

    private SignedDecision(OrderDecision decision, byte[] signature, byte[] keyFingerprint)
    {
        this.decision = decision;
        this.signature = Arrays.copyOf(signature, signature.length);
        this.keyFingerprint = Arrays.copyOf(keyFingerprint, keyFingerprint.length);
    }

    public static SignedDecision create(OrderDecision decision, byte[] signature, byte[] keyFingerprint)
    {
        SignedDecision signedDecision = null;
        if (decision != null && signature != null && signature.length == OrderSubmissionCodec.SIGNATURE_BYTES
            && keyFingerprint != null && keyFingerprint.length == Order.DOCUMENT_HASH_LENGTH)
        {
            signedDecision = new SignedDecision(decision, signature, keyFingerprint);
        }
        return signedDecision;
    }

    public OrderDecision getDecision()
    {
        return decision;
    }

    public byte[] getSignature()
    {
        byte[] signatureBytes = Arrays.copyOf(signature, signature.length);
        return signatureBytes;
    }

    public byte[] getKeyFingerprint()
    {
        byte[] fingerprint = Arrays.copyOf(keyFingerprint, keyFingerprint.length);
        return fingerprint;
    }
}
