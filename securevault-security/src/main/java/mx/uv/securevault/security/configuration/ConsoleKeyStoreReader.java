package mx.uv.securevault.security.configuration;

import java.io.Console;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.KeyStoreLoader;
import mx.uv.securevault.security.tls.TlsContextFactory;

public final class ConsoleKeyStoreReader
{
    private static final Logger LOGGER = Logger.getLogger(ConsoleKeyStoreReader.class.getName());

    private final Console console;
    private final KeyStoreLoader loader = new KeyStoreLoader();
    private final TlsContextFactory contextFactory = new TlsContextFactory();

    public ConsoleKeyStoreReader(Console console)
    {
        this.console = console;
    }

    public SSLContext readServerContext(Path path) throws CryptographyException
    {
        char[] password = console.readPassword("Contraseña del almacén de identidad TLS: ");
        SSLContext context;

        try
        {
            KeyStore store = loader.load(path, password);
            context = contextFactory.createServerContext(store, password);
        }
        finally
        {
            clear(password);
        }

        return context;
    }

    public SSLContext readClientContext(Path path) throws CryptographyException
    {
        KeyStore store = readTrustStore(path);
        SSLContext context = contextFactory.createClientContext(store);

        return context;
    }

    public PrivateKey readPrivateKey(Path path, String alias) throws CryptographyException
    {
        char[] password = console.readPassword("Contraseña del almacén de cifrado híbrido: ");
        PrivateKey privateKey;

        try
        {
            KeyStore store = loader.load(path, password);
            loader.loadCertificate(store, alias);
            privateKey = loader.loadPrivateKey(store, alias, password);
        }
        finally
        {
            clear(password);
        }

        return privateKey;
    }

    public PublicKey readPublicKey(Path path, String alias) throws CryptographyException
    {
        KeyStore store = readTrustStore(path);
        PublicKey publicKey;

        try
        {
            if (store.size() != 1 || !store.isCertificateEntry(alias))
            {
                LOGGER.severe("El almacén híbrido de confianza debe contener solo el certificado público configurado.");
                throw new CryptographyException("No fue posible preparar la llave pública de cifrado.");
            }
            X509Certificate certificate = loader.loadCertificate(store, alias);
            publicKey = certificate.getPublicKey();
        }
        catch (KeyStoreException exception)
        {
            LOGGER.severe("No fue posible validar el almacén de confianza híbrido.");
            throw new CryptographyException("No fue posible preparar la llave pública de cifrado.", exception);
        }

        return publicKey;
    }

    private KeyStore readTrustStore(Path path) throws CryptographyException
    {
        char[] password = console.readPassword("Contraseña de %s: ", path.getFileName());
        KeyStore store;

        try
        {
            store = loader.load(path, password);
        }
        finally
        {
            clear(password);
        }

        return store;
    }

    private void clear(char[] password)
    {
        if (password != null)
        {
            Arrays.fill(password, '\0');
        }
    }
}
