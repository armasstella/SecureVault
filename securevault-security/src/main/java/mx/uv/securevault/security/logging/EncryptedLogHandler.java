package mx.uv.securevault.security.logging;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.logging.ErrorManager;
import java.util.logging.FileHandler;
import java.util.logging.Formatter;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.SimpleFormatter;

final class EncryptedLogHandler extends FileHandler
{
    private static final int FILE_LIMIT = 5 * 1024 * 1024;
    private static final int FILE_COUNT = 5;
    private final LogCipher cipher;

    EncryptedLogHandler(String pattern, LogCipher cipher) throws IOException
    {
        super(pattern, FILE_LIMIT, FILE_COUNT, false);
        this.cipher = cipher;
        setLevel(Level.INFO);
        setFormatter(new EncryptedFormatter());
        setErrorManager(new ErrorManager()
        {
            @Override
            public void error(String message, Exception exception, int code)
            {
                super.error("No fue posible guardar el registro cifrado. Comprueba permisos y espacio disponible.",
                    null, code);
            }
        });
    }

    @Override
    public synchronized void close()
    {
        try
        {
            super.close();
        }
        finally
        {
            if (cipher != null)
            {
                cipher.close();
            }
        }
    }

    private final class EncryptedFormatter extends Formatter
    {
        private final SimpleFormatter formatter = new SimpleFormatter();

        @Override
        public String format(LogRecord record)
        {
            try
            {
                return cipher.encrypt(formatter.format(record));
            }
            catch (GeneralSecurityException exception)
            {
                throw new IllegalStateException("No fue posible proteger el registro del archivo.", exception);
            }
        }
    }
}
