package mx.uv.securevault.dataaccess.connection;

import java.io.Console;
import java.io.IOError;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;

public final class DatabaseConfiguration
{
    private static final Logger LOGGER = Logger.getLogger(DatabaseConfiguration.class.getName());

    public Optional<MySqlConnectionFactory> read(Console console, String trustStorePath)
    {
        Optional<MySqlConnectionFactory> result = Optional.empty();
        char[] databasePassword = null;
        char[] trustStorePassword = null;
        String failureMessage = "La configuración de acceso a MySQL está incompleta.";

        try
        {
            Path trustStore = Paths.get(trustStorePath).toAbsolutePath().normalize();
            if (Files.isRegularFile(trustStore) && Files.isReadable(trustStore))
            {
                databasePassword = console.readPassword("Contraseña de securevault_app: ");
                if (databasePassword != null && databasePassword.length > 0)
                {
                    trustStorePassword = console.readPassword("Contraseña del almacén de confianza MySQL: ");
                    if (trustStorePassword != null && trustStorePassword.length > 0)
                    {
                        result = Optional.of(new MySqlConnectionFactory(trustStore, databasePassword,
                            trustStorePassword));
                    }
                }
            }
            else
            {
                failureMessage = "El almacén de confianza MySQL no está disponible.";
            }
        }
        catch (IOError exception)
        {
            failureMessage = "No fue posible leer la configuración desde la consola.";
        }
        catch (InvalidPathException exception)
        {
            failureMessage = "La ruta del almacén de confianza MySQL no es válida.";
        }
        catch (SecurityException exception)
        {
            failureMessage = "No se permitió acceder a la configuración de MySQL.";
        }
        finally
        {
            if (!result.isPresent())
            {
                clear(databasePassword);
                clear(trustStorePassword);
            }
        }

        if (!result.isPresent())
        {
            LOGGER.severe(failureMessage);
        }

        return result;
    }

    private void clear(char[] password)
    {
        if (password != null)
        {
            Arrays.fill(password, '\0');
        }
    }
}
