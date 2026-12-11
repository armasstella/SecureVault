package mx.uv.securevault.security.logging;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.StreamHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EncryptedLogFileTest
{
    @TempDir
    Path temporaryDirectory;

    @Test
    void reportsAWriteFailureWithoutPrintingTheEventOrException() throws Exception
    {
        String event = "Evento sintético";
        String exceptionDetail = "Detalle de escritura simulado";
        char[] password = "Synthetic-Log-Password".toCharArray();
        ByteArrayOutputStream capturedErrors = new ByteArrayOutputStream();
        PrintStream originalErrorStream = System.err;
        String pattern = temporaryDirectory.resolve("server-%u-%g.log.enc").toString();
        try (PrintStream errorStream = new PrintStream(capturedErrors, true, "UTF-8");
             LogCipher cipher = new LogCipher(password, LogCipher.createSalt()))
        {
            EncryptedLogHandler handler = new EncryptedLogHandler(pattern, cipher);
            try
            {
                Method setOutputStream = StreamHandler.class.getDeclaredMethod("setOutputStream", OutputStream.class);
                setOutputStream.setAccessible(true);
                setOutputStream.invoke(handler, new OutputStream()
                {
                    @Override
                    public void write(int value) throws IOException
                    {
                        throw new IOException(exceptionDetail);
                    }
                });
                System.setErr(errorStream);
                handler.publish(new LogRecord(Level.INFO, event));
            }
            finally
            {
                System.setErr(originalErrorStream);
                handler.close();
            }
        }
        finally
        {
            Arrays.fill(password, '\0');
        }
        String warning = capturedErrors.toString("UTF-8");
        assertTrue(warning.contains("No fue posible guardar el registro cifrado."));
        assertFalse(warning.contains(event));
        assertFalse(warning.contains(exceptionDetail));
    }

    @Test
    void readsTheFileWithItsPasswordAndRejectsAnIncorrectPassword() throws Exception
    {
        String event = "Evento sintético de SecureVault";
        char[] password = "Synthetic-Log-Password".toCharArray();
        Path logFile = temporaryDirectory.resolve("server-0-0.log.enc");
        String pattern = temporaryDirectory.resolve("server-%u-%g.log.enc").toString();
        try
        {
            try (LogCipher cipher = new LogCipher(password, LogCipher.createSalt()))
            {
                EncryptedLogHandler handler = new EncryptedLogHandler(pattern, cipher);
                try
                {
                    handler.publish(new LogRecord(Level.INFO, event));
                }
                finally
                {
                    handler.close();
                }
            }
            assertFalse(new String(Files.readAllBytes(logFile), StandardCharsets.UTF_8).contains(event));
            assertTrue(LogReaderApplication.decryptFile(logFile, password).contains(event));
            password[0] = 'X';
            assertNull(LogReaderApplication.decryptFile(logFile, password));
        }
        finally
        {
            Arrays.fill(password, '\0');
        }
    }
}
