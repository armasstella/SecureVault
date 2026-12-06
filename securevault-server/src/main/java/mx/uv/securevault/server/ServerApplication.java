package mx.uv.securevault.server;

import java.io.Console;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import mx.uv.securevault.contracts.communication.ConnectionHandler;
import mx.uv.securevault.contracts.communication.ConnectionRateLimiter;
import mx.uv.securevault.contracts.communication.NetworkConfiguration;
import mx.uv.securevault.contracts.communication.TlsConnectionListener;
import mx.uv.securevault.security.authentication.PskConfiguration;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsContextFactory;
import mx.uv.securevault.server.communication.ServerRequestHandler;

public final class ServerApplication
{
    private static final int ARGUMENT_COUNT = 3;
    private static final int CONNECTIONS_PER_MINUTE = 120;
    private static final Logger LOGGER = Logger.getLogger(ServerApplication.class.getName());

    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();
        if (args.length == ARGUMENT_COUNT && console != null)
        {
            ServerApplication application = new ServerApplication();
            success = application.start(args, console);
        }
        else
        {
            LOGGER.severe("Ejecuta desde una terminal con identidad TLS, dirección de escucha y puerto.");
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
        Optional<InetSocketAddress> address = configuration.parseAddress(args[1], args[2]);
        if (address.isPresent())
        {
            Optional<byte[]> configured = new PskConfiguration().load();
            if (configured.isPresent())
            {
                byte[] psk = configured.get();
                try
                {
                    ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader(console);
                    SSLContext identity = reader.readServerContext(Paths.get(args[0]));
                    ConnectionHandler handler = new ServerRequestHandler(psk);
                    success = serve(identity, address.get(), handler);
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

    private boolean serve(SSLContext identity, InetSocketAddress address, ConnectionHandler handler)
    {
        boolean success = false;
        try (SSLServerSocket listener = (SSLServerSocket) identity.getServerSocketFactory().createServerSocket())
        {
            TlsContextFactory factory = new TlsContextFactory();
            factory.configureServerSocket(listener);
            ConnectionRateLimiter limiter = new ConnectionRateLimiter(CONNECTIONS_PER_MINUTE);
            TlsConnectionListener service = new TlsConnectionListener(handler, limiter);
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
