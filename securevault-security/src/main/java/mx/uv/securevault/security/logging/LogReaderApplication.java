package mx.uv.securevault.security.logging;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.InputStreamReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import mx.uv.securevault.security.configuration.PasswordReader;

public final class LogReaderApplication
{
    private static final long MAX_FILE_BYTES = 6L * 1024 * 1024;
    private static final String READ_ERROR = "Contraseña incorrecta o archivo de log inválido.";

    private LogReaderApplication()
    {
    }

    public static void main(String[] args)
    {
        if (args.length == 1)
        {
            readFile(args[0]);
        }
        else
        {
            System.err.println("Configura la ruta de un archivo .log.enc como argumento.");
        }
    }

    private static void readFile(String filename)
    {
        char[] password = null;
        try
        {
            Path path = Paths.get(filename);
            if (Files.isRegularFile(path) && Files.size(path) <= MAX_FILE_BYTES)
            {
                password = PasswordReader.read(System.console(), "Contraseña del archivo de log:");
                if (password != null && password.length > 0)
                {
                    String messages = decryptFile(path, password);
                    if (messages != null)
                    {
                        System.out.print(messages);
                    }
                    else
                    {
                        System.err.println(READ_ERROR);
                    }
                }
            }
            else
            {
                System.err.println("El archivo no existe o supera el tamaño permitido.");
            }
        }
        catch (IOException exception)
        {
            System.err.println("No fue posible leer el archivo de log.");
        }
        catch (GeneralSecurityException exception)
        {
            System.err.println("No fue posible descifrar el archivo de log.");
        }
        catch (InvalidPathException exception)
        {
            System.err.println("La ruta del archivo de log no es válida.");
        }
        catch (SecurityException exception)
        {
            System.err.println("No se permitió acceder al archivo de log.");
        }
        finally
        {
            if (password != null)
            {
                Arrays.fill(password, '\0');
            }
        }
    }

    static String decryptFile(Path path, char[] password) throws IOException, GeneralSecurityException
    {
        String messages = null;
        byte[] encryptedFile = readEncryptedFile(path);
        if (encryptedFile != null)
        {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new ByteArrayInputStream(encryptedFile), StandardCharsets.US_ASCII)))
            {
                String record = reader.readLine();
                byte[] salt = LogCipher.readSalt(record);
                if (salt != null)
                {
                    try (LogCipher cipher = new LogCipher(password, salt))
                    {
                        messages = decryptRecords(reader, cipher, record);
                    }
                }
            }
        }
        return messages;
    }

    private static byte[] readEncryptedFile(Path path) throws IOException
    {
        byte[] encryptedFile = null;
        long size = Files.size(path);
        if (size > 0 && size <= MAX_FILE_BYTES)
        {
            byte[] contents = new byte[(int) size];
            try (DataInputStream stream = new DataInputStream(Files.newInputStream(path)))
            {
                stream.readFully(contents);
                if (stream.read() == -1)
                {
                    encryptedFile = contents;
                }
            }
        }
        return encryptedFile;
    }

    private static String decryptRecords(BufferedReader reader, LogCipher cipher, String record)
        throws IOException, GeneralSecurityException
    {
        String decryptedMessages = null;
        StringBuilder messages = new StringBuilder();
        boolean valid = true;
        while (record != null && valid)
        {
            String message = cipher.decrypt(record);
            if (message != null)
            {
                messages.append(message);
                record = reader.readLine();
            }
            else
            {
                valid = false;
            }
        }
        if (valid)
        {
            decryptedMessages = messages.toString();
        }
        return decryptedMessages;
    }
}
