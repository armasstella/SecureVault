package mx.uv.securevault.security.authentication;

import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import java.util.logging.Logger;

public final class PskConfiguration
{
    private static final String ENVIRONMENT_KEY = "SECUREVAULT_PROXY_PSK";
    private static final int KEY_BYTES = 32;
    private static final Logger LOGGER = Logger.getLogger(PskConfiguration.class.getName());

    public Optional<byte[]> load()
    {
        Optional<byte[]> result = Optional.empty();
        String failureMessage = "No se dispone de una PSK válida de 256 bits.";

        try
        {
            String encoded = System.getenv(ENVIRONMENT_KEY);
            if (encoded != null && encoded.length() == 44)
            {
                byte[] key = Base64.getDecoder().decode(encoded);
                if (key.length == KEY_BYTES)
                {
                    result = Optional.of(key);
                }
                else
                {
                    Arrays.fill(key, (byte) 0);
                }
            }
        }
        catch (IllegalArgumentException exception)
        {
            failureMessage = "La PSK configurada no tiene un formato Base64 válido.";
        }
        catch (SecurityException exception)
        {
            failureMessage = "No fue posible acceder a la configuración de la PSK.";
        }

        if (!result.isPresent())
        {
            LOGGER.severe(failureMessage);
        }

        return result;
    }
}
