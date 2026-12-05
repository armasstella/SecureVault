package mx.uv.securevault.security.integrity;

import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import mx.uv.securevault.security.exceptions.CryptographyException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class HmacSha256
{
    private static final String ALGORITHM = "HmacSHA256";
    private static final int MINIMUM_KEY_LENGTH = 32;
    private static final int MAC_LENGTH = 32;
    private static final Logger LOGGER = Logger.getLogger(HmacSha256.class.getName());

    public Optional<byte[]> generate(byte[] data, byte[] key) throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();

        if (data != null && key != null && key.length >= MINIMUM_KEY_LENGTH)
        {
            try
            {
                Mac mac = Mac.getInstance(ALGORITHM);
                SecretKeySpec secretKey = new SecretKeySpec(key, ALGORITHM);
                mac.init(secretKey);
                byte[] signature = mac.doFinal(data);
                if (signature.length != MAC_LENGTH)
                {
                    Arrays.fill(signature, (byte) 0);
                    LOGGER.severe("HmacSHA256 no produjo un MAC de la longitud esperada.");
                    throw new CryptographyException("No fue posible autenticar el mensaje.");
                }

                result = Optional.of(signature);
            }
            catch (NoSuchAlgorithmException exception)
            {
                LOGGER.log(Level.SEVERE, "El algoritmo HmacSHA256 no está disponible.", exception);
                throw new CryptographyException("No fue posible autenticar el mensaje.", exception);
            }
            catch (InvalidKeyException exception)
            {
                LOGGER.log(Level.SEVERE, "HmacSHA256 rechazó la llave criptográfica. Tipo: {0}",
                    exception.getClass().getSimpleName());
                throw new CryptographyException("No fue posible autenticar el mensaje.", exception);
            }
            catch (ProviderException exception)
            {
                LOGGER.log(Level.SEVERE, "El proveedor criptográfico falló al generar el HMAC. Tipo: {0}",
                    exception.getClass().getSimpleName());
                throw new CryptographyException("No fue posible autenticar el mensaje.", exception);
            }
        }

        return result;
    }

    public boolean verify(byte[] data, byte[] key, byte[] expectedMac) throws CryptographyException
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
