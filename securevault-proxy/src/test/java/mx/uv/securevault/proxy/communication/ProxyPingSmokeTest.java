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
import mx.uv.securevault.contracts.communication.TlsFrameChannel;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.PingProtocol;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.encryption.HybridCipher;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;

public final class ProxyPingSmokeTest
{
    private static final int PROXY_PORT = 5506;
    private static final int SERVER_PORT = 5505;
    private static final String HYBRID_ALIAS = "proxy-hybrid";
    private static final Logger LOGGER = Logger.getLogger(ProxyPingSmokeTest.class.getName());

    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final TlsFrameChannel channel = new TlsFrameChannel();
    private final PingProtocol protocol = new PingProtocol();
    private final HybridCipher hybridCipher = new HybridCipher();
    private final SSLContext backendContext;
    private final PrivateKey privateKey;

    ProxyPingSmokeTest(SSLContext backendContext, PrivateKey privateKey)
    {
        this.backendContext = backendContext;
        this.privateKey = privateKey;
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
                ProxyPingSmokeTest test = new ProxyPingSmokeTest(backend, key);
                success = test.run(identity);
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

    boolean run(SSLContext identity) throws IOException, CommunicationException, CryptographyException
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
                    connector.configureAcceptedSocket(client);
                    success = receiveRequest(client);
                }
            }
        }
        else
        {
            LOGGER.severe("El proxy de laboratorio requiere una dirección loopback.");
        }

        if (success)
        {
            System.out.println("PASS PROXY: petición descifrada y respuesta del servidor reenviada.");
        }

        return success;
    }

    private boolean receiveRequest(SSLSocket client)
        throws IOException, CommunicationException, CryptographyException
    {
        boolean success = false;
        Optional<byte[]> packet = channel.receive(client);

        if (packet.isPresent())
        {
            Optional<byte[]> plaintext = hybridCipher.decrypt(packet.get(), privateKey, protocol.requestAssociatedData());
            if (plaintext.isPresent())
            {
                success = relay(client, plaintext.get());
            }
            else
            {
                LOGGER.warning("El proxy de laboratorio rechazó el paquete híbrido.");
            }
        }

        return success;
    }

    private boolean relay(SSLSocket client, byte[] request) throws IOException, CommunicationException
    {
        boolean success = false;

        try
        {
            if (protocol.isRequest(request))
            {
                try (SSLSocket backend = (SSLSocket) backendContext.getSocketFactory().createSocket())
                {
                    connector.connect(backend, "localhost", SERVER_PORT);
                    Optional<byte[]> response = channel.exchange(backend, request);
                    if (response.isPresent())
                    {
                        success = forwardResponse(client, response.get());
                    }
                }
            }
            else
            {
                LOGGER.warning("El proxy de laboratorio rechazó una operación distinta de PING vacío.");
            }
        }
        finally
        {
            Arrays.fill(request, (byte) 0);
        }

        return success;
    }

    private boolean forwardResponse(SSLSocket client, byte[] response) throws IOException, CommunicationException
    {
        boolean success = false;

        try
        {
            if (protocol.isResponse(response))
            {
                success = channel.send(client, response);
            }
            else
            {
                LOGGER.warning("El proxy rechazó una respuesta de prueba inválida.");
            }
        }
        finally
        {
            Arrays.fill(response, (byte) 0);
        }

        return success;
    }
}
