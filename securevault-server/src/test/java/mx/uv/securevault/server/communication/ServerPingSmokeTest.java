package mx.uv.securevault.server.communication;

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
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.communication.ConnectionScope;
import mx.uv.securevault.contracts.communication.ConnectionState;
import mx.uv.securevault.security.authentication.PskConfiguration;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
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
        byte[] psk = null;

        if (args.length == 1 && console != null)
        {
            try
            {
                ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader(console);
                SSLContext context = reader.readServerContext(Paths.get(args[0]));
                Optional<byte[]> configured = new PskConfiguration().load();
                if (configured.isPresent())
                {
                    psk = configured.get();
                    ServerPingSmokeTest test = new ServerPingSmokeTest(psk);
                    success = test.run(context);
                }
            }
            catch (CryptographyException exception)
            {
                System.err.println("No fue posible completar la prueba de comunicación segura.");
            }
            catch (InvalidPathException exception)
            {
                LOGGER.severe("La ruta del almacén del servidor no es válida.");
            }
            finally
            {
                if (psk != null)
                {
                    Arrays.fill(psk, (byte) 0);
                }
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

    boolean run(SSLContext context)
    {
        boolean success = false;
        ConnectionScope connection = null;
        InetSocketAddress address = new InetSocketAddress("localhost", PORT);

        if (address.isUnresolved() || !address.getAddress().isLoopbackAddress())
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

                connection = new ConnectionScope((SSLSocket) listener.accept());
                ConnectionState state = handler.handle(connection);
                success = state == ConnectionState.COMPLETED;
                if (!success)
                {
                    System.err.println("Resultado del servidor: " + state);
                }
            }
            catch (IOException exception)
            {
                success = false;
                LOGGER.warning("Falló la comunicación de la prueba. Tipo: " + exception.getClass().getSimpleName());
            }
            finally
            {
                if (connection != null)
                {
                    connection.close();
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
