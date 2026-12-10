package mx.uv.securevault.domain.order;

import java.util.Arrays;

public final class SigningKey
{
    private final byte[] encoded;
    private final byte[] fingerprint;

    private SigningKey(byte[] encoded, byte[] fingerprint)
    {
        this.encoded = Arrays.copyOf(encoded, encoded.length);
        this.fingerprint = Arrays.copyOf(fingerprint, fingerprint.length);
    }

    public static SigningKey create(byte[] encoded, byte[] fingerprint)
    {
        SigningKey key = null;
        if (encoded != null && encoded.length > 0 && encoded.length <= 512
            && fingerprint != null && fingerprint.length == Order.DOCUMENT_HASH_LENGTH)
        {
            key = new SigningKey(encoded, fingerprint);
        }
        return key;
    }

    public byte[] getEncoded()
    {
        byte[] bytes = Arrays.copyOf(encoded, encoded.length);
        return bytes;
    }

    public byte[] getFingerprint()
    {
        byte[] bytes = Arrays.copyOf(fingerprint, fingerprint.length);
        return bytes;
    }
}
