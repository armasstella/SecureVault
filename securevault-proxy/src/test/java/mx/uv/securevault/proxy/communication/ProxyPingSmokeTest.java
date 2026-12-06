package mx.uv.securevault.proxy.communication;

import java.io.Console;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.communication.ConnectionState;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.authentication.PskConfiguration;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;

public final class ProxyPingSmokeTest
{
    private static final int PROXY_PORT = 5506;
    private static final String HYBRID_ALIAS = "proxy-hybrid";
    private static final Logger LOGGER = Logger.getLogger(ProxyPingSmokeTest.class.getName());

    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final ProxyRequestHandler handler;

    ProxyPingSmokeTest(SSLContext backendContext, PrivateKey privateKey, byte[] key)
    {
        handler = new ProxyRequestHandler(backendContext, privateKey, key);
    }

    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();

        if (args.length == 3 && console != null)
        {
            try
            {
                ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader(console);
                SSLContext identity = reader.readServerContext(Paths.get(args[0]));
                SSLContext backend = reader.readClientContext(Paths.get(args[1]));
                PrivateKey key = reader.readPrivateKey(Paths.get(args[2]), HYBRID_ALIAS);
                Optional<byte[]> configured = new PskConfiguration().load();
                if (configured.isPresent())
                {
                    byte[] psk = configured.get();
                    try
                    {
                        ProxyPingSmokeTest test = new ProxyPingSmokeTest(backend, key, psk);
                        success = test.run(identity);
                    }
                    finally
                    {
                        Arrays.fill(psk, (byte) 0);
                    }
                }
            }
            catch (CryptographyException exception)
            {
                System.err.println("No fue posible completar la prueba de comunicación segura.");
            }
            catch (SocketTimeoutException exception)
            {
                LOGGER.warning("Se agotó el tiempo de espera del proxy de prueba.");
            }
            catch (SSLException exception)
            {
                LOGGER.warning("El proxy de prueba rechazó o perdió una conexión TLS.");
            }
            catch (SocketException exception)
            {
                LOGGER.warning("Falló un socket del proxy de prueba.");
            }
            catch (IOException exception)
            {
                LOGGER.severe("Falló la entrada o salida del proxy de prueba. Tipo: " + exception.getClass().getSimpleName());
            }
            catch (InvalidPathException exception)
            {
                LOGGER.severe("Una ruta de almacén del proxy no es válida.");
            }
        }
        else
        {
            LOGGER.warning("Ejecuta desde una terminal con identidad TLS, confianza del backend y llave híbrida.");
        }

        if (!success)
        {
            System.exit(1);
        }
    }

    boolean run(SSLContext identity) throws IOException
    {
        boolean success = false;
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName("localhost"), PROXY_PORT);

        if (address.getAddress().isLoopbackAddress())
        {
            try (SSLServerSocket listener = (SSLServerSocket) identity.getServerSocketFactory().createServerSocket())
            {
                connector.listen(listener, address);
                System.out.println("PROXY LISTO: localhost:5506 (solo PING de laboratorio).");

                try (SSLSocket client = (SSLSocket) listener.accept())
                {
                    ConnectionState state = handler.handle(client);
                    success = state == ConnectionState.COMPLETED;
                    if (!success)
                    {
                        System.err.println("Resultado del proxy: " + state);
                    }
                }
            }
        }
        else
        {
            LOGGER.severe("El proxy de laboratorio requiere una dirección loopback.");
        }

        if (success)
        {
            System.out.println("PASS PROXY: petición autenticada mediante HMAC y respuesta reenviada.");
        }

        return success;
    }

}
