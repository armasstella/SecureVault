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
import mx.uv.securevault.contracts.communication.TlsFrameChannel;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.PingProtocol;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;

public final class ServerPingSmokeTest
{
    private static final int PORT = 5505;
    private static final Logger LOGGER = Logger.getLogger(ServerPingSmokeTest.class.getName());

    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final TlsFrameChannel channel = new TlsFrameChannel();
    private final PingProtocol protocol = new PingProtocol();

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
                ServerPingSmokeTest test = new ServerPingSmokeTest();
                success = test.run(context);
            }
            catch (CryptographyException exception)
            {
                System.err.println("No fue posible completar la prueba de comunicación segura.");
            }
            catch (CommunicationException exception)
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

    boolean run(SSLContext context) throws IOException, CommunicationException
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
                    connector.configureAcceptedSocket(socket);
                    success = respond(socket);
                }
            }
        }

        if (success)
        {
            System.out.println("PASS SERVIDOR: PING recibido y respuesta enviada.");
        }

        return success;
    }

    private boolean respond(SSLSocket socket) throws IOException, CommunicationException
    {
        boolean success = false;
        Optional<byte[]> request = channel.receive(socket);

        if (request.isPresent())
        {
            byte[] data = request.get();
            boolean valid = protocol.isRequest(data);
            Arrays.fill(data, (byte) 0);

            if (valid)
            {
                Optional<byte[]> response = protocol.createResponse();
                if (response.isPresent())
                {
                    success = channel.send(socket, response.get());
                }
            }
            else
            {
                LOGGER.warning("El servidor de laboratorio rechazó una operación distinta de PING vacío.");
            }
        }

        return success;
    }
}
