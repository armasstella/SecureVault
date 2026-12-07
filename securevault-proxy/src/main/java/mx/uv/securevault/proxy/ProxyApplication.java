package mx.uv.securevault.proxy;

import java.io.Console;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import mx.uv.securevault.contracts.communication.ConnectionRateLimiter;
import mx.uv.securevault.contracts.communication.NetworkConfiguration;
import mx.uv.securevault.contracts.communication.TlsConnectionListener;
import mx.uv.securevault.proxy.communication.ProxyRequestHandler;
import mx.uv.securevault.security.authentication.PskConfiguration;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsContextFactory;

public final class ProxyApplication
{
    private static final int ARGUMENT_COUNT = 7;
    private static final int CONNECTIONS_PER_SECOND = 8;
    private static final int DEFAULT_WORKERS = 8;
    private static final int MAX_WORKERS = 16;
    private static final int MAX_RATE = 1000;
    private static final String WORKERS_PROPERTY = "securevault.maxConnections";
    private static final String RATE_PROPERTY = "securevault.connectionsPerSecond";
    private static final String HYBRID_ALIAS = "proxy-hybrid";
    private static final Logger LOGGER = Logger.getLogger(ProxyApplication.class.getName());

    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();
        if (args.length == ARGUMENT_COUNT && console != null)
        {
            ProxyApplication application = new ProxyApplication();
            success = application.start(args, console);
        }
        else
        {
            LOGGER.severe("Ejecuta desde una terminal con identidad TLS, confianza del servidor, identidad híbrida, dirección de escucha, puerto, host del servidor y puerto del servidor.");
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private boolean start(String[] args, Console console)
    {
        boolean success = false;
        NetworkConfiguration configuration = new NetworkConfiguration();
        Optional<InetSocketAddress> address = configuration.parseAddress(args[3], args[4]);
        Optional<InetSocketAddress> backend = configuration.parseAddress(args[5], args[6]);
        Optional<Integer> workers = configuration.readLimit(WORKERS_PROPERTY, DEFAULT_WORKERS, MAX_WORKERS);
        Optional<Integer> rate = configuration.readLimit(RATE_PROPERTY, CONNECTIONS_PER_SECOND, MAX_RATE);
        if (address.isPresent() && backend.isPresent() && workers.isPresent() && rate.isPresent())
        {
            Optional<byte[]> configured = new PskConfiguration().load();
            if (configured.isPresent())
            {
                byte[] psk = configured.get();
                try
                {
                    ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader(console);
                    SSLContext identity = reader.readServerContext(Paths.get(args[0]));
                    SSLContext backendContext = reader.readClientContext(Paths.get(args[1]));
                    PrivateKey privateKey = reader.readPrivateKey(Paths.get(args[2]), HYBRID_ALIAS);
                    ProxyRequestHandler handler = new ProxyRequestHandler(backendContext, privateKey, psk, backend.get());
                    ConnectionRateLimiter limiter = new ConnectionRateLimiter(rate.get());
                    TlsConnectionListener service = new TlsConnectionListener(handler, limiter, workers.get());
                    success = listen(identity, address.get(), service);
                }
                catch (CryptographyException exception)
                {
                    System.err.println("No fue posible iniciar la comunicación segura.");
                }
                catch (InvalidPathException exception)
                {
                    LOGGER.severe("Una ruta de almacén criptográfico no es válida.");
                }
                finally
                {
                    Arrays.fill(psk, (byte) 0);
                }
            }
        }

        return success;
    }

    private boolean listen(SSLContext identity, InetSocketAddress address, TlsConnectionListener service)
    {
        boolean success = false;
        try (SSLServerSocket listener = (SSLServerSocket) identity.getServerSocketFactory().createServerSocket())
        {
            TlsContextFactory factory = new TlsContextFactory();
            factory.configureServerSocket(listener);
            success = service.serve(listener, address);
        }
        catch (IOException exception)
        {
            success = false;
            LOGGER.severe("No fue posible abrir o cerrar el socket de escucha TLS.");
        }

        return success;
    }
}
