package mx.uv.securevault.security.integrity;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Optional;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class HmacSha256
{
    private static final String ALGORITHM = "HmacSHA256";
    private static final int MINIMUM_KEY_LENGTH = 32;
    private static final int MAC_LENGTH = 32;

    public Optional<byte[]> generate(byte[] data, byte[] key) throws GeneralSecurityException
    {
        Optional<byte[]> result = Optional.empty();

        if (data != null && key != null && key.length >= MINIMUM_KEY_LENGTH)
        {
            Mac mac = Mac.getInstance(ALGORITHM);
            SecretKeySpec secretKey = new SecretKeySpec(key, ALGORITHM);
            mac.init(secretKey);
            byte[] signature = mac.doFinal(data);
            if (signature.length != MAC_LENGTH)
            {
                Arrays.fill(signature, (byte) 0);

                throw new GeneralSecurityException("No fue posible autenticar el mensaje.");
            }

            result = Optional.of(signature);

        }

        return result;
    }

    public boolean verify(byte[] data, byte[] key, byte[] expectedMac) throws GeneralSecurityException
    {
        boolean verified = false;

        if (expectedMac != null && expectedMac.length == MAC_LENGTH)
        {
            Optional<byte[]> result = generate(data, key);

            if (result.isPresent())
            {
                byte[] actualMac = result.get();
                verified = MessageDigest.isEqual(actualMac, expectedMac);
                Arrays.fill(actualMac, (byte) 0);
            }
        }

        return verified;
    }
}
