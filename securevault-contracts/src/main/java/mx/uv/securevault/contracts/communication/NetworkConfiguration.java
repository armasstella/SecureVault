package mx.uv.securevault.contracts.communication;

import java.net.InetSocketAddress;
import java.util.Optional;
import java.util.logging.Logger;

public final class NetworkConfiguration
{
    private static final int MIN_PORT = 1;
    private static final int MAX_PORT = 65535;
    private static final Logger LOGGER = Logger.getLogger(NetworkConfiguration.class.getName());

    public Optional<InetSocketAddress> parseAddress(String host, String portText)
    {
        Optional<InetSocketAddress> result = Optional.empty();
        String failureMessage = "La configuración de dirección o puerto no es válida.";
        try
        {
            int port = Integer.parseInt(portText);
            if (host != null && !host.trim().isEmpty() && port >= MIN_PORT && port <= MAX_PORT)
            {
                InetSocketAddress address = new InetSocketAddress(host, port);
                if (!address.isUnresolved())
                {
                    result = Optional.of(address);
                }
            }
        }
        catch (NumberFormatException exception)
        {
            failureMessage = "El puerto configurado no es un número válido.";
        }
        catch (SecurityException exception)
        {
            failureMessage = "No se permitió resolver la dirección configurada.";
        }

        if (!result.isPresent())
        {
            LOGGER.severe(failureMessage);
        }

        return result;
    }

    public Optional<Integer> readLimit(String property, int defaultValue, int maximum)
    {
        Optional<Integer> result = Optional.empty();
        String failureMessage = "Límite de conexión inválido; no se iniciará el servicio.";
        try
        {
            String configured = System.getProperty(property, Integer.toString(defaultValue));
            int value = Integer.parseInt(configured);
            if (value > 0 && value <= maximum)
            {
                result = Optional.of(value);
            }
        }
        catch (NumberFormatException exception)
        {
            failureMessage = "El límite configurado no es un número válido.";
        }
        catch (SecurityException exception)
        {
            failureMessage = "No fue posible consultar el límite configurado.";
        }
        if (!result.isPresent())
        {
            LOGGER.severe(failureMessage);
        }

        return result;
    }
}
