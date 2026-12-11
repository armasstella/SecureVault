package mx.uv.securevault.dataaccess.connection;

import java.io.Console;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.logging.Logger;
import mx.uv.securevault.security.configuration.PasswordReader;

public final class DatabaseConfiguration
{
    private static final Logger LOGGER = Logger.getLogger(DatabaseConfiguration.class.getName());

    public MySqlConnectionFactory read(Console console, String trustStorePath)
    {
        MySqlConnectionFactory connectionFactory = null;
        char[] databasePassword = null;
        char[] trustStorePassword = null;
        String failureMessage = "La configuración de acceso a MySQL está incompleta.";

        try
        {
            Path trustStore = Paths.get(trustStorePath).toAbsolutePath().normalize();
            if (Files.isRegularFile(trustStore) && Files.isReadable(trustStore))
            {
                databasePassword = PasswordReader.read(console, "Contraseña de securevault_app: ");
                if (databasePassword != null && databasePassword.length > 0)
                {
                    trustStorePassword = PasswordReader.read(console, "Contraseña del almacén de confianza MySQL: ");
                    if (trustStorePassword != null && trustStorePassword.length > 0)
                    {
                        connectionFactory = new MySqlConnectionFactory(trustStore, databasePassword,
                            trustStorePassword);
                    }
                }
            }
            else
            {
                failureMessage = "El almacén de confianza MySQL no está disponible.";
            }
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
            if (connectionFactory == null)
            {
                clear(databasePassword);
                clear(trustStorePassword);
            }
        }

        if (connectionFactory == null)
        {
            LOGGER.severe(failureMessage);
        }

        return connectionFactory;
    }

    public MySqlConnectionFactory prepare(Path trustStore, char[] databasePassword, char[] trustStorePassword)
    {
        MySqlConnectionFactory connectionFactory = null;
        if (Files.isRegularFile(trustStore) && Files.isReadable(trustStore)
            && databasePassword.length > 0 && trustStorePassword.length > 0)
        {
            connectionFactory = new MySqlConnectionFactory(trustStore, databasePassword.clone(),
                trustStorePassword.clone());
        }
        else
        {
            LOGGER.severe("La configuración protegida de acceso a MySQL está incompleta.");
        }

        return connectionFactory;
    }

    private void clear(char[] password)
    {
        if (password != null)
        {
            Arrays.fill(password, '\0');
        }
    }
}
