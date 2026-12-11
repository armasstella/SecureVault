package mx.uv.securevault.security.configuration;

import java.io.Console;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.KeyStoreLoader;
import mx.uv.securevault.security.tls.TlsContextFactory;

public final class ConsoleKeyStoreReader
{
    private static final int RSA_KEY_BITS = 2048;
    private static final int KEY_ENCIPHERMENT_INDEX = 2;
    private static final Logger LOGGER = Logger.getLogger(ConsoleKeyStoreReader.class.getName());

    private final Console console;
    private final KeyStoreLoader loader = new KeyStoreLoader();
    private final TlsContextFactory contextFactory = new TlsContextFactory();

    public ConsoleKeyStoreReader()
    {
        this(null);
    }

    public ConsoleKeyStoreReader(Console console)
    {
        this.console = console;
    }

    public SSLContext readServerContext(Path path) throws CryptographyException
    {
        char[] password = PasswordReader.read(console, "Contraseña del almacén de identidad TLS: ");
        SSLContext context;
        try
        {
            context = readServerContext(path, password);
        }
        finally
        {
            clear(password);
        }

        return context;
    }

    public SSLContext readServerContext(Path path, char[] password) throws CryptographyException
    {
        KeyStore store = loader.load(path, password);
        SSLContext context = contextFactory.createServerContext(store, password);

        return context;
    }

    public SSLContext readClientContext(Path path) throws CryptographyException
    {
        char[] password = PasswordReader.read(console, "Contraseña de " + path.getFileName() + ": ");
        SSLContext context;
        try
        {
            context = readClientContext(path, password);
        }
        finally
        {
            clear(password);
        }

        return context;
    }

    public SSLContext readClientContext(Path path, char[] password) throws CryptographyException
    {
        KeyStore store = loader.load(path, password);
        SSLContext context = contextFactory.createClientContext(store);

        return context;
    }

    public PrivateKey readPrivateKey(Path path, String alias) throws CryptographyException
    {
        char[] password = PasswordReader.read(console, "Contraseña del almacén de cifrado híbrido: ");
        PrivateKey privateKey;
        try
        {
            privateKey = readPrivateKey(path, alias, password);
        }
        finally
        {
            clear(password);
        }

        return privateKey;
    }

    public PrivateKey readPrivateKey(Path path, String alias, char[] password) throws CryptographyException
    {
        KeyStore store = loader.load(path, password);
        X509Certificate certificate = loader.loadCertificate(store, alias);
        RSAPublicKey publicKey = validateHybridCertificate(certificate);
        PrivateKey privateKey = loader.loadPrivateKey(store, alias, password);
        if (!(privateKey instanceof RSAPrivateKey)
            || !((RSAPrivateKey) privateKey).getModulus().equals(publicKey.getModulus()))
        {
            LOGGER.severe("La llave privada híbrida no corresponde al certificado configurado.");
            throw new CryptographyException("No fue posible preparar la llave privada de cifrado.");
        }

        return privateKey;
    }

    public PublicKey readPublicKey(Path path, String alias) throws CryptographyException
    {
        char[] password = PasswordReader.read(console, "Contraseña de " + path.getFileName() + ": ");
        PublicKey publicKey;
        try
        {
            publicKey = readPublicKey(path, alias, password);
        }
        finally
        {
            clear(password);
        }

        return publicKey;
    }

    public PublicKey readPublicKey(Path path, String alias, char[] password) throws CryptographyException
    {
        KeyStore store = loader.load(path, password);
        PublicKey publicKey;

        try
        {
            if (store.size() != 1 || !store.isCertificateEntry(alias))
            {
                LOGGER.severe("El almacén híbrido de confianza debe contener solo el certificado público configurado.");
                throw new CryptographyException("No fue posible preparar la llave pública de cifrado.");
            }
            X509Certificate certificate = loader.loadCertificate(store, alias);
            publicKey = validateHybridCertificate(certificate);
        }
        catch (KeyStoreException exception)
        {
            LOGGER.severe("No fue posible validar el almacén de confianza híbrido.");
            throw new CryptographyException("No fue posible preparar la llave pública de cifrado.", exception);
        }

        return publicKey;
    }

    private RSAPublicKey validateHybridCertificate(X509Certificate certificate) throws CryptographyException
    {
        PublicKey key = certificate.getPublicKey();
        boolean[] usage = certificate.getKeyUsage();
        boolean validUsage = usage == null || (usage.length > KEY_ENCIPHERMENT_INDEX && usage[KEY_ENCIPHERMENT_INDEX]);
        if (!(key instanceof RSAPublicKey) || ((RSAPublicKey) key).getModulus().bitLength() != RSA_KEY_BITS
            || !validUsage)
        {
            LOGGER.severe("El certificado híbrido no contiene una llave RSA de cifrado compatible.");
            throw new CryptographyException("No fue posible preparar la identidad híbrida.");
        }
        RSAPublicKey publicKey = (RSAPublicKey) key;

        return publicKey;
    }

    private void clear(char[] password)
    {
        if (password != null)
        {
            Arrays.fill(password, '\0');
        }
    }
}
