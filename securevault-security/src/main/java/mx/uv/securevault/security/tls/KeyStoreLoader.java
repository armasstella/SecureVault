package mx.uv.securevault.security.tls;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.logging.Logger;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class KeyStoreLoader
{
    private static final String STORE_TYPE = "PKCS12";
    private static final String LOAD_ERROR = "No fue posible cargar el almacén criptográfico.";
    private static final String KEY_ERROR = "No fue posible recuperar la llave privada.";
    private static final String CERTIFICATE_ERROR = "No fue posible recuperar el certificado.";
    private static final Logger LOGGER = Logger.getLogger(KeyStoreLoader.class.getName());

    public KeyStore load(Path path, char[] password) throws CryptographyException
    {
        if (path == null || password == null || password.length == 0)
        {
            LOGGER.severe("La configuración del almacén PKCS12 está incompleta.");
            throw new CryptographyException(LOAD_ERROR);
        }

        KeyStore keyStore;
        try (InputStream input = Files.newInputStream(path))
        {
            keyStore = KeyStore.getInstance(STORE_TYPE);
            keyStore.load(input, password);
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe(LOAD_ERROR);
            throw new CryptographyException(LOAD_ERROR, exception);
        }
        catch (IOException exception)
        {
            LOGGER.severe(LOAD_ERROR);
            throw new CryptographyException(LOAD_ERROR, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.severe(LOAD_ERROR);
            throw new CryptographyException(LOAD_ERROR, exception);
        }
        catch (SecurityException exception)
        {
            LOGGER.severe(LOAD_ERROR);
            throw new CryptographyException(LOAD_ERROR, exception);
        }
        return keyStore;
    }

    public PrivateKey loadPrivateKey(KeyStore keyStore, String alias, char[] password)
        throws CryptographyException
    {
        if (keyStore == null || alias == null || alias.trim().isEmpty()
            || password == null || password.length == 0)
        {
            LOGGER.severe("La configuración de recuperación de llave privada está incompleta.");
            throw new CryptographyException(KEY_ERROR);
        }

        PrivateKey privateKey;
        try
        {
            Key key = keyStore.getKey(alias, password);
            if (!(key instanceof PrivateKey))
            {
                LOGGER.severe("El almacén no contiene una llave privada para el alias configurado.");
                throw new CryptographyException(KEY_ERROR);
            }
            privateKey = (PrivateKey) key;
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe(KEY_ERROR);
            throw new CryptographyException(KEY_ERROR, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.severe(KEY_ERROR);
            throw new CryptographyException(KEY_ERROR, exception);
        }
        return privateKey;
    }

    public X509Certificate loadCertificate(KeyStore keyStore, String alias) throws CryptographyException
    {
        if (keyStore == null || alias == null || alias.trim().isEmpty())
        {
            LOGGER.severe("La configuración de recuperación de certificado está incompleta.");
            throw new CryptographyException(CERTIFICATE_ERROR);
        }

        X509Certificate certificate;
        try
        {
            Certificate entry = keyStore.getCertificate(alias);
            if (!(entry instanceof X509Certificate))
            {
                LOGGER.severe("No se encontró un certificado X.509 para el alias configurado.");
                throw new CryptographyException(CERTIFICATE_ERROR);
            }
            certificate = (X509Certificate) entry;
            certificate.checkValidity();
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe(CERTIFICATE_ERROR);
            throw new CryptographyException(CERTIFICATE_ERROR, exception);
        }

        return certificate;
    }
}
