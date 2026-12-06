package mx.uv.securevault.client.communication;

import java.io.Console;
import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.communication.TlsFrameChannel;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.PingProtocol;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.encryption.HybridCipher;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;

public final class ClientPingSmokeTest
{
    private static final int PROXY_PORT = 5506;
    private static final String HYBRID_ALIAS = "proxy-hybrid";
    private static final Logger LOGGER = Logger.getLogger(ClientPingSmokeTest.class.getName());

    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final TlsFrameChannel channel = new TlsFrameChannel();
    private final PingProtocol protocol = new PingProtocol();
    private final HybridCipher hybridCipher = new HybridCipher();

    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();

        if (args.length == 2 && console != null)
        {
            try
            {
                ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader(console);
                SSLContext context = reader.readClientContext(Paths.get(args[0]));
                PublicKey key = reader.readPublicKey(Paths.get(args[1]), HYBRID_ALIAS);
                ClientPingSmokeTest test = new ClientPingSmokeTest();
                success = test.run(context, key);
            }
            catch (CryptographyException exception)
            {
                System.err.println("No fue posible completar la prueba de comunicación segura.");
            }
            catch (CommunicationException exception)
            {
                System.err.println("No fue posible completar la prueba de comunicación segura.");
            }
            catch (ConnectException exception)
            {
                LOGGER.warning("No fue posible conectar con el proxy de prueba.");
            }
            catch (SocketTimeoutException exception)
            {
                LOGGER.warning("Se agotó el tiempo de espera del cliente de prueba.");
            }
            catch (SSLException exception)
            {
                LOGGER.warning("El cliente de prueba rechazó o perdió la conexión TLS.");
            }
            catch (SocketException exception)
            {
                LOGGER.warning("Falló el socket del cliente de prueba.");
            }
            catch (IOException exception)
            {
                LOGGER.severe("Falló la entrada o salida del cliente de prueba. Tipo: " + exception.getClass().getSimpleName());
            }
            catch (InvalidPathException exception)
            {
                LOGGER.severe("Una ruta de almacén del cliente no es válida.");
            }
        }
        else
        {
            LOGGER.warning("Ejecuta desde una terminal con los almacenes de confianza TLS y de cifrado híbrido.");
        }

        if (!success)
        {
            System.exit(1);
        }
    }

    boolean run(SSLContext context, PublicKey publicKey)
        throws IOException, CommunicationException, CryptographyException
    {
        boolean success = false;
        Optional<byte[]> request = protocol.createRequest();

        if (request.isPresent())
        {
            Optional<byte[]> packet = encryptRequest(request.get(), publicKey);
            if (packet.isPresent())
            {
                try (SSLSocket proxy = (SSLSocket) context.getSocketFactory().createSocket())
                {
                    connector.connect(proxy, "localhost", PROXY_PORT);
                    Optional<byte[]> response = channel.exchange(proxy, packet.get());
                    if (response.isPresent())
                    {
                        byte[] data = response.get();
                        success = protocol.isResponse(data);
                        Arrays.fill(data, (byte) 0);
                    }
                }
            }
        }

        if (success)
        {
            System.out.println("PASS CLIENTE: respuesta SUCCESS recibida a través del proxy.");
        }
        else
        {
            LOGGER.warning("No se recibió una respuesta PING válida.");
        }

        return success;
    }

    private Optional<byte[]> encryptRequest(byte[] request, PublicKey publicKey) throws CryptographyException
    {
        Optional<byte[]> packet;

        try
        {
            packet = hybridCipher.encrypt(request, publicKey, protocol.requestAssociatedData());
        }
        finally
        {
            Arrays.fill(request, (byte) 0);
        }

        return packet;
    }
}
