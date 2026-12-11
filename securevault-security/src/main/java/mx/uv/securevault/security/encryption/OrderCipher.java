package mx.uv.securevault.security.encryption;

import java.io.Console;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.ProviderException;
import java.util.Arrays;
import java.util.logging.Logger;
import javax.crypto.SecretKey;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.KeyStoreLoader;
import mx.uv.securevault.security.configuration.PasswordReader;

public final class OrderCipher implements AutoCloseable
{
    private static final String KEY_ALIAS = "orders-key";
    private static final String ALGORITHM = "AES";
    private static final int KEY_BYTES = 16;
    private static final int ID_BYTES = 16;
    private static final byte VERSION = 1;
    private static final byte[] CONTEXT = "SecureVault/order-at-rest".getBytes(StandardCharsets.US_ASCII);
    private static final Logger LOGGER = Logger.getLogger(OrderCipher.class.getName());
    private final AesGcmCipher cipher = new AesGcmCipher();
    private final byte[] key;
    private boolean closed;

    private OrderCipher(byte[] key)
    {
        this.key = key;
    }

    public static OrderCipher read(Console console, Path path) throws CryptographyException
    {
        OrderCipher orderCipher = null;
        char[] password = PasswordReader.read(console, "Contraseña del almacén de protección de órdenes: ");
        try
        {
            orderCipher = read(new KeyStoreLoader().load(path, password), password);
        }
        finally
        {
            if (password != null)
            {
                Arrays.fill(password, '\0');
            }
        }

        return orderCipher;
    }

    public static OrderCipher read(KeyStore store, char[] password) throws CryptographyException
    {
        OrderCipher orderCipher = null;
        byte[] encoded = null;
        try
        {
            Key storedKey = store.getKey(KEY_ALIAS, password);
            if (storedKey instanceof SecretKey && ALGORITHM.equalsIgnoreCase(storedKey.getAlgorithm()))
            {
                encoded = storedKey.getEncoded();
                if (encoded != null && encoded.length == KEY_BYTES)
                {
                    orderCipher = new OrderCipher(encoded);
                    encoded = null;
                }
            }
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe("No fue posible recuperar la llave de órdenes.");
            throw new CryptographyException("No fue posible preparar el cifrado de órdenes.", exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.severe("El proveedor criptográfico no pudo recuperar la llave de órdenes.");
            throw new CryptographyException("No fue posible preparar el cifrado de órdenes.", exception);
        }
        finally
        {
            if (encoded != null)
            {
                Arrays.fill(encoded, (byte) 0);
            }
        }
        if (orderCipher == null)
        {
            LOGGER.severe("El almacén no contiene una llave AES de 128 bits para las órdenes.");
            throw new CryptographyException("Configuración de cifrado de órdenes inválida.");
        }
        return orderCipher;
    }

    public synchronized byte[] encrypt(byte[] plaintext, byte[] id, Field field) throws CryptographyException
    {
        byte[] encrypted = null;
        if (!closed && id != null && id.length == ID_BYTES && field != null)
        {
            try
            {
                encrypted = cipher.encrypt(plaintext, key, associatedData(id, field)).orElse(null);
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe("No fue posible cifrar los datos de la orden.");
                throw new CryptographyException("No fue posible procesar los datos de la orden.", exception);
            }
        }
        return encrypted;
    }

    public synchronized byte[] decrypt(byte[] encrypted, byte[] id, Field field) throws CryptographyException
    {
        byte[] plaintext = null;
        if (!closed && id != null && id.length == ID_BYTES && field != null)
        {
            try
            {
                plaintext = cipher.decrypt(encrypted, key, associatedData(id, field)).orElse(null);
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe("No fue posible descifrar los datos de la orden.");
                throw new CryptographyException("No fue posible procesar los datos de la orden.", exception);
            }
        }
        return plaintext;
    }

    @Override
    public synchronized void close()
    {
        Arrays.fill(key, (byte) 0);
        closed = true;
    }

    private byte[] associatedData(byte[] id, Field field)
    {
        byte[] data = ByteBuffer.allocate(CONTEXT.length + Byte.BYTES * 2 + ID_BYTES)
            .put(CONTEXT).put(VERSION).put(field.code).put(id).array();
        return data;
    }

    public enum Field
    {
        DATA((byte) 1),
        DOCUMENT((byte) 2);

        private final byte code;

        Field(byte code)
        {
            this.code = code;
        }
    }
}
