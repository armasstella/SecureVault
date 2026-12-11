package mx.uv.securevault.security.authentication;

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
import mx.uv.securevault.security.encryption.AesGcmCipher;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.KeyStoreLoader;
import mx.uv.securevault.security.configuration.PasswordReader;

public final class MfaSecretCipher implements AutoCloseable
{
    private static final int KEY_BYTES = 16;
    private static final int ENCRYPTED_BYTES = TotpVerifier.SECRET_BYTES + 28;
    private static final String KEY_ALIAS = "mfa-key";
    private static final String ALGORITHM = "AES";
    private static final byte[] CONTEXT = "SecureVault/v1/mfa-secret".getBytes(StandardCharsets.US_ASCII);
    private static final Logger LOGGER = Logger.getLogger(MfaSecretCipher.class.getName());
    private final AesGcmCipher cipher = new AesGcmCipher();
    private final byte[] key;
    private boolean closed;

    MfaSecretCipher(byte[] key)
    {
        this.key = key;
    }

    public static MfaSecretCipher read(Console console, Path path) throws CryptographyException
    {
        MfaSecretCipher secretCipher;
        char[] password = PasswordReader.read(console, "Contraseña del almacén de protección MFA: ");
        try
        {
            secretCipher = read(new KeyStoreLoader().load(path, password), password);
        }
        finally
        {
            if (password != null)
            {
                Arrays.fill(password, '\0');
            }
        }

        return secretCipher;
    }

    public static MfaSecretCipher read(KeyStore store, char[] password) throws CryptographyException
    {
        MfaSecretCipher secretCipher;
        byte[] encodedKey = null;
        try
        {
            Key storedKey = store.getKey(KEY_ALIAS, password);
            if (storedKey instanceof SecretKey && ALGORITHM.equals(storedKey.getAlgorithm()))
            {
                encodedKey = storedKey.getEncoded();
            }
            if (encodedKey == null || encodedKey.length != KEY_BYTES)
            {
                throw new GeneralSecurityException("Llave de protección MFA inválida.");
            }
            secretCipher = new MfaSecretCipher(encodedKey);
            encodedKey = null;
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe("No fue posible recuperar la llave de protección MFA.");
            throw new CryptographyException("No fue posible preparar la protección MFA.", exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.severe("El proveedor criptográfico no pudo recuperar la llave MFA.");
            throw new CryptographyException("No fue posible preparar la protección MFA.", exception);
        }
        finally
        {
            if (encodedKey != null)
            {
                Arrays.fill(encodedKey, (byte) 0);
            }
        }

        return secretCipher;
    }

    public synchronized byte[] encrypt(long userId, byte[] secret) throws GeneralSecurityException
    {
        byte[] encrypted = null;
        ensureOpen();
        if (userId > 0 && secret != null && secret.length == TotpVerifier.SECRET_BYTES)
        {
            encrypted = cipher.encrypt(secret, key, associatedData(userId)).orElse(null);
        }

        return encrypted;
    }

    public synchronized byte[] decrypt(long userId, byte[] encrypted) throws GeneralSecurityException
    {
        byte[] secret = null;
        ensureOpen();
        if (userId > 0 && encrypted != null && encrypted.length == ENCRYPTED_BYTES)
        {
            secret = cipher.decrypt(encrypted, key, associatedData(userId)).orElse(null);
        }

        return secret;
    }

    @Override
    public synchronized void close()
    {
        Arrays.fill(key, (byte) 0);
        closed = true;
    }

    private void ensureOpen() throws GeneralSecurityException
    {
        if (closed)
        {
            throw new GeneralSecurityException("La protección MFA está cerrada.");
        }
    }

    private byte[] associatedData(long userId)
    {
        byte[] data = ByteBuffer.allocate(CONTEXT.length + Long.BYTES)
            .put(CONTEXT).putLong(userId).array();

        return data;
    }
}
