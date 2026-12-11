package mx.uv.securevault.security.logging;

import java.io.Console;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.logging.ConsoleHandler;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.Logger;
import mx.uv.securevault.security.configuration.PasswordReader;

public final class LogConfiguration
{
    private static final String LOG_DIRECTORY = "logs";
    private static final int MIN_PASSWORD_LENGTH = 12;
    private static final Logger LOGGER = Logger.getLogger(LogConfiguration.class.getName());

    private LogConfiguration()
    {
    }

    public static boolean start(String component, Console console)
    {
        configureConsole();
        char[] password = PasswordReader.read(console, "Contraseña de los logs de " + component + " (mínimo 12 caracteres):");
        boolean configured = false;
        try
        {
            if (password != null && password.length >= MIN_PASSWORD_LENGTH)
            {
                configured = configureFile(component, password);
            }
            else
            {
                LOGGER.warning("No se configuró una contraseña válida para los logs.");
            }
        }
        finally
        {
            if (password != null)
            {
                Arrays.fill(password, '\0');
            }
        }
        return configured;
    }

    private static void configureConsole()
    {
        Logger root = Logger.getLogger("");
        for (Handler handler : root.getHandlers())
        {
            root.removeHandler(handler);
            handler.close();
        }
        ConsoleHandler console = new ConsoleHandler();
        console.setLevel(Level.INFO);
        root.setLevel(Level.INFO);
        root.addHandler(console);
    }

    private static boolean configureFile(String component, char[] password)
    {
        boolean configured = false;
        LogCipher cipher = null;
        EncryptedLogHandler handler = null;
        try
        {
            Files.createDirectories(Paths.get(LOG_DIRECTORY));
            cipher = new LogCipher(password, LogCipher.createSalt());
            String pattern = LOG_DIRECTORY + "/" + component + "-%u-%g.log.enc";
            handler = new EncryptedLogHandler(pattern, cipher);
            Logger.getLogger("").addHandler(handler);
            configured = true;
            LOGGER.info("Registro de archivos cifrados habilitado.");
        }
        catch (IOException exception)
        {
            LOGGER.severe("No fue posible crear los archivos de log cifrados.");
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe("No fue posible preparar el cifrado de los logs.");
        }
        catch (SecurityException exception)
        {
            LOGGER.severe("No se permitió configurar los archivos de log.");
        }
        finally
        {
            if (!configured)
            {
                if (handler != null)
                {
                    handler.close();
                }
                else if (cipher != null)
                {
                    cipher.close();
                }
            }
        }
        return configured;
    }
}
