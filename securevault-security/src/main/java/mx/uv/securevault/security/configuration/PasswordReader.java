package mx.uv.securevault.security.configuration;

import java.awt.GraphicsEnvironment;
import java.io.Console;
import java.io.IOError;
import java.util.Arrays;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.logging.Logger;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPasswordField;
import javax.swing.SwingUtilities;

public final class PasswordReader
{
    private static final String DIALOG_TITLE = "SecureVault - Credenciales de inicio";
    private static final int FIELD_COLUMNS = 24;
    private static final Logger LOGGER = Logger.getLogger(PasswordReader.class.getName());

    private PasswordReader()
    {
    }

    /**
     * Reads a password without displaying its characters.
     * The caller must clear the returned array after use.
     * Returns null when the password cannot be read or the dialog is cancelled.
     */
    public static char[] read(Console console, String prompt)
    {
        char[] password = null;
        if (console != null)
        {
            password = readFromConsole(console, prompt);
        }
        else if (GraphicsEnvironment.isHeadless())
        {
            LOGGER.severe("No hay una consola ni un entorno gráfico para leer la contraseña.");
        }
        else if (SwingUtilities.isEventDispatchThread())
        {
            password = showDialog(prompt);
        }
        else
        {
            FutureTask<char[]> dialog = new FutureTask<char[]>(() -> showDialog(prompt));
            SwingUtilities.invokeLater(dialog);
            password = waitForPassword(dialog);
        }

        return password;
    }

    private static char[] readFromConsole(Console console, String prompt)
    {
        char[] password = null;
        try
        {
            password = console.readPassword("%s", prompt);
        }
        catch (IOError exception)
        {
            LOGGER.severe("No fue posible leer la contraseña desde la consola.");
        }

        return password;
    }

    private static char[] showDialog(String prompt)
    {
        JPasswordField field = new JPasswordField(FIELD_COLUMNS);
        Object[] message = {new JLabel(prompt), field};
        char[] password = null;
        try
        {
            int option = JOptionPane.showConfirmDialog(null, message, DIALOG_TITLE,
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            if (option == JOptionPane.OK_OPTION)
            {
                password = field.getPassword();
            }
        }
        finally
        {
            field.setText("");
        }

        return password;
    }

    private static char[] waitForPassword(FutureTask<char[]> dialog)
    {
        char[] password = null;
        boolean finished = false;
        boolean interrupted = false;
        while (!finished)
        {
            try
            {
                password = dialog.get();
                finished = true;
            }
            catch (InterruptedException exception)
            {
                interrupted = true;
            }
            catch (ExecutionException exception)
            {
                LOGGER.severe("No fue posible mostrar el diálogo de contraseña.");
                finished = true;
            }
        }

        if (interrupted)
        {
            if (password != null)
            {
                Arrays.fill(password, '\0');
                password = null;
            }
            LOGGER.warning("Se interrumpió la lectura de la contraseña.");
            Thread.currentThread().interrupt();
        }

        return password;
    }
}
