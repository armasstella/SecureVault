package mx.uv.securevault.server.communication;

import java.io.Console;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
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

public final class ServerPingSmokeTest
{
    private static final int PORT = 5505;
    private static final Logger LOGGER = Logger.getLogger(ServerPingSmokeTest.class.getName());

    private final TlsSocketConnector connector = new TlsSocketConnector();

    private final ServerRequestHandler handler;

    ServerPingSmokeTest(byte[] key)
    {
        handler = new ServerRequestHandler(key);
    }

    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();

        if (args.length == 1 && console != null)
        {
            try
            {
                ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader(console);
                SSLContext context = reader.readServerContext(Paths.get(args[0]));
                Optional<byte[]> configured = new PskConfiguration().load();
                if (configured.isPresent())
                {
                    byte[] key = configured.get();
                    try
                    {
                        ServerPingSmokeTest test = new ServerPingSmokeTest(key);
                        success = test.run(context);
                    }
                    finally
                    {
                        Arrays.fill(key, (byte) 0);
                    }
                }
            }
            catch (CryptographyException exception)
            {
                System.err.println("No fue posible completar la prueba de comunicación segura.");
            }
            catch (SocketTimeoutException exception)
            {
                LOGGER.warning("Se agotó el tiempo de espera del servidor de prueba.");
            }
            catch (SSLException exception)
            {
                LOGGER.warning("El servidor de prueba rechazó o perdió la conexión TLS.");
            }
            catch (SocketException exception)
            {
                LOGGER.warning("Falló el socket del servidor de prueba.");
            }
            catch (IOException exception)
            {
                LOGGER.severe("Falló la entrada o salida del servidor de prueba. Tipo: " + exception.getClass().getSimpleName());
            }
            catch (InvalidPathException exception)
            {
                LOGGER.severe("La ruta del almacén del servidor no es válida.");
            }
        }
        else
        {
            LOGGER.warning("Ejecuta desde una terminal con la ruta del almacén TLS del servidor.");
        }

        if (!success)
        {
            System.exit(1);
        }
    }

    boolean run(SSLContext context) throws IOException
    {
        boolean success;
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName("localhost"), PORT);

        if (!address.getAddress().isLoopbackAddress())
        {
            LOGGER.severe("El servidor de laboratorio requiere una dirección loopback.");
            success = false;
        }
        else
        {
            try (SSLServerSocket listener = (SSLServerSocket) context.getServerSocketFactory().createServerSocket())
            {
                connector.listen(listener, address);
                System.out.println("SERVIDOR LISTO: localhost:5505 (solo PING de laboratorio).");

                try (SSLSocket socket = (SSLSocket) listener.accept())
                {
                    ConnectionState state = handler.handle(socket);
                    success = state == ConnectionState.COMPLETED;
                    if (!success)
                    {
                        System.err.println("Resultado del servidor: " + state);
                    }
                }
            }
        }

        if (success)
        {
            System.out.println("PASS SERVIDOR: PING M2M autenticado y respuesta enviada.");
        }

        return success;
    }

}
