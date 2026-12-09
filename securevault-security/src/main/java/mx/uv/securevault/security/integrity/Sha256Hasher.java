package mx.uv.securevault.security.integrity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class Sha256Hasher
{
    private static final String ALGORITHM = "SHA-256";
    private static final int HASH_LENGTH = 32;
    private static final Logger LOGGER = Logger.getLogger(Sha256Hasher.class.getName());

    public Optional<byte[]> hash(byte[] data) throws CryptographyException
    {
        Optional<byte[]> hash = Optional.ofNullable(hashData(data, false));
        return hash;
    }

    public byte[] hashUtf8(String text) throws CryptographyException
    {
        byte[] hash = null;
        if (text != null)
        {
            hash = hashData(text.getBytes(StandardCharsets.UTF_8), true);
        }
        return hash;
    }

    private byte[] hashData(byte[] data, boolean clearInput) throws CryptographyException
    {
        byte[] hash = null;
        if (data != null)
        {
            try
            {
                MessageDigest digest = MessageDigest.getInstance(ALGORITHM);
                hash = digest.digest(data);
                if (hash.length != HASH_LENGTH)
                {
                    LOGGER.severe("SHA-256 no produjo un hash de la longitud esperada.");
                    throw new CryptographyException("No fue posible calcular la integridad de los datos.");
                }
            }
            catch (NoSuchAlgorithmException exception)
            {
                LOGGER.log(Level.SEVERE, "El algoritmo SHA-256 no está disponible.", exception);
                throw new CryptographyException("No fue posible calcular la integridad de los datos.", exception);
            }
            catch (ProviderException exception)
            {
                LOGGER.log(Level.SEVERE, "El proveedor criptográfico falló al calcular SHA-256. Tipo: {0}",
                    exception.getClass().getSimpleName());
                throw new CryptographyException("No fue posible calcular la integridad de los datos.", exception);
            }
            finally
            {
                if (clearInput)
                {
                    Arrays.fill(data, (byte) 0);
                }
            }
        }
        return hash;
    }
}
