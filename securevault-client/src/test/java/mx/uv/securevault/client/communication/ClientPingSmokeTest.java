package mx.uv.securevault.client.communication;

import java.io.Console;
import java.io.IOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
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
    {
        boolean success = false;
        byte[] request = null;
        byte[] packet = null;
        byte[] response = null;

        try (SSLSocket proxy = (SSLSocket) context.getSocketFactory().createSocket())
        {
            Optional<byte[]> created = protocol.createRequest();
            if (created.isPresent())
            {
                request = created.get();
                Optional<byte[]> encrypted = hybridCipher.encrypt(request, publicKey, protocol.requestAssociatedData());
                if (encrypted.isPresent())
                {
                    packet = encrypted.get();
                    connector.connect(proxy, "localhost", PROXY_PORT);
                    Optional<byte[]> received = channel.exchange(proxy, packet);
                    if (received.isPresent())
                    {
                        response = received.get();
                        success = protocol.isResponse(response);
                    }
                }
            }
        }
        catch (IOException exception)
        {
            LOGGER.warning("Falló la comunicación del cliente de prueba. Tipo: " + exception.getClass().getSimpleName());
            success = false;
        }
        catch (CommunicationException exception)
        {
            success = false;
        }
        catch (CryptographyException exception)
        {
            success = false;
        }
        finally
        {
            clear(request);
            clear(packet);
            clear(response);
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

    private void clear(byte[] data)
    {
        if (data != null)
        {
            Arrays.fill(data, (byte) 0);
        }
    }
}
