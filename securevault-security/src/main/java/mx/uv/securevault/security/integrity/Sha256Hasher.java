package mx.uv.securevault.security.integrity;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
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
        Optional<byte[]> result = Optional.empty();

        if (data != null)
        {
            try
            {
                MessageDigest digest = MessageDigest.getInstance(ALGORITHM);
                byte[] hash = digest.digest(data);
                if (hash.length != HASH_LENGTH)
                {
                    LOGGER.severe("SHA-256 no produjo un hash de la longitud esperada.");
                    throw new CryptographyException("No fue posible calcular la integridad de los datos.");
                }

                result = Optional.of(hash);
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
        }

        return result;
    }
}
