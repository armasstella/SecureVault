package mx.uv.securevault.security.tls;

import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.UnrecoverableKeyException;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class TlsContextFactory
{
    private static final String PROTOCOL = "TLSv1.2";
    private static final String CIPHER_SUITE = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
    private static final String ENDPOINT_ALGORITHM = "HTTPS";
    private static final String CONTEXT_ERROR = "No fue posible inicializar el contexto TLS.";
    private static final Logger LOGGER = Logger.getLogger(TlsContextFactory.class.getName());

    public SSLContext createServerContext(KeyStore identityStore, char[] password)
        throws CryptographyException
    {
        validateIdentityStore(identityStore, password);
        SSLContext context;
        try
        {
            KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            factory.init(identityStore, password);
            context = SSLContext.getInstance(PROTOCOL);
            context.init(factory.getKeyManagers(), null, null);
        }
        catch (NoSuchAlgorithmException exception)
        {
            LOGGER.log(Level.SEVERE, "No está disponible un algoritmo necesario para TLS del servidor.", exception);
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        catch (UnrecoverableKeyException exception)
        {
            LOGGER.severe("No fue posible desbloquear la identidad TLS del servidor.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        catch (KeyStoreException exception)
        {
            LOGGER.severe("El almacén de identidad TLS del servidor no está disponible.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        catch (KeyManagementException exception)
        {
            LOGGER.severe("No fue posible inicializar los administradores de llaves TLS del servidor.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.severe("El proveedor criptográfico falló al crear el contexto TLS del servidor.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        return context;
    }

    public SSLContext createClientContext(KeyStore trustStore) throws CryptographyException
    {
        validateTrustStore(trustStore);
        SSLContext context;
        try
        {
            TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
            factory.init(trustStore);
            context = SSLContext.getInstance(PROTOCOL);
            context.init(null, factory.getTrustManagers(), null);
        }
        catch (NoSuchAlgorithmException exception)
        {
            LOGGER.log(Level.SEVERE, "No está disponible un algoritmo necesario para TLS del cliente.", exception);
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        catch (KeyStoreException exception)
        {
            LOGGER.severe("El almacén de confianza TLS del cliente no está disponible.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        catch (KeyManagementException exception)
        {
            LOGGER.severe("No fue posible inicializar los administradores de confianza TLS del cliente.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.severe("El proveedor criptográfico falló al crear el contexto TLS del cliente.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
        return context;
    }

    public void configureClientSocket(SSLSocket socket)
    {
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setProtocols(new String[] {PROTOCOL});
        parameters.setCipherSuites(new String[] {CIPHER_SUITE});
        parameters.setEndpointIdentificationAlgorithm(ENDPOINT_ALGORITHM);
        socket.setUseClientMode(true);
        socket.setSSLParameters(parameters);
    }

    public void configureServerSocket(SSLServerSocket socket)
    {
        socket.setUseClientMode(false);
        socket.setEnabledProtocols(new String[] {PROTOCOL});
        socket.setEnabledCipherSuites(new String[] {CIPHER_SUITE});
        socket.setNeedClientAuth(false);
    }

    private void validateIdentityStore(KeyStore identityStore, char[] password) throws CryptographyException
    {
        if (identityStore == null || password == null || password.length == 0)
        {
            LOGGER.severe("La configuración de identidad TLS está incompleta.");
            throw new CryptographyException(CONTEXT_ERROR);
        }
        try
        {
            if (identityStore.size() != 1)
            {
                LOGGER.severe("El almacén TLS debe contener una sola identidad del servidor.");
                throw new CryptographyException(CONTEXT_ERROR);
            }
            String alias = identityStore.aliases().nextElement();
            KeyStoreLoader loader = new KeyStoreLoader();
            X509Certificate certificate = loader.loadCertificate(identityStore, alias);
            if (!identityStore.isKeyEntry(alias) || !"RSA".equals(certificate.getPublicKey().getAlgorithm()))
            {
                LOGGER.severe("La identidad TLS configurada no contiene una llave RSA con certificado.");
                throw new CryptographyException(CONTEXT_ERROR);
            }
        }
        catch (KeyStoreException exception)
        {
            LOGGER.severe("No fue posible validar el almacén de identidad TLS.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
    }

    private void validateTrustStore(KeyStore trustStore) throws CryptographyException
    {
        if (trustStore == null)
        {
            LOGGER.severe("No se configuró un almacén de confianza TLS.");
            throw new CryptographyException(CONTEXT_ERROR);
        }
        try
        {
            if (trustStore.size() == 0)
            {
                LOGGER.severe("El almacén de confianza TLS está vacío.");
                throw new CryptographyException(CONTEXT_ERROR);
            }
            Enumeration<String> aliases = trustStore.aliases();
            KeyStoreLoader loader = new KeyStoreLoader();
            while (aliases.hasMoreElements())
            {
                String alias = aliases.nextElement();
                if (!trustStore.isCertificateEntry(alias))
                {
                    LOGGER.severe("El almacén de confianza contiene una entrada que no es un certificado público.");
                    throw new CryptographyException(CONTEXT_ERROR);
                }
                loader.loadCertificate(trustStore, alias);
            }
        }
        catch (KeyStoreException exception)
        {
            LOGGER.severe("No fue posible validar el almacén de confianza TLS.");
            throw new CryptographyException(CONTEXT_ERROR, exception);
        }
    }
}
