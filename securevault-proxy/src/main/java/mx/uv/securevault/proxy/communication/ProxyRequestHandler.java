package mx.uv.securevault.proxy.communication;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.communication.ConnectionHandler;
import mx.uv.securevault.contracts.communication.ConnectionState;
import mx.uv.securevault.contracts.communication.TlsFrameChannel;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.PingProtocol;
import mx.uv.securevault.contracts.protocol.ProtocolLimits;
import mx.uv.securevault.security.authentication.M2mAuthenticator;
import mx.uv.securevault.security.encryption.HybridCipher;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;

public final class ProxyRequestHandler implements ConnectionHandler
{
    private static final int SERVER_PORT = 5505;
    private static final String SERVER_HOST = "localhost";
    private static final Logger LOGGER = Logger.getLogger(ProxyRequestHandler.class.getName());
    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final TlsFrameChannel channel = new TlsFrameChannel();
    private final PingProtocol protocol = new PingProtocol();
    private final HybridCipher hybridCipher = new HybridCipher();
    private final M2mAuthenticator authenticator = new M2mAuthenticator(ProtocolLimits.MAX_MESSAGE_BYTES);
    private final SSLContext backendContext;
    private final InetSocketAddress backendAddress;
    private final PrivateKey privateKey;
    private final byte[] key;

    public ProxyRequestHandler(SSLContext backendContext, PrivateKey privateKey, byte[] key)
    {
        this(backendContext, privateKey, key, new InetSocketAddress(SERVER_HOST, SERVER_PORT));
    }

    public ProxyRequestHandler(SSLContext backendContext, PrivateKey privateKey, byte[] key,
                               InetSocketAddress backendAddress)
    {
        this.backendContext = backendContext;
        this.privateKey = privateKey;
        this.key = key;
        this.backendAddress = backendAddress;
    }

    @Override
    public ConnectionState handle(SSLSocket client)
    {
        ConnectionState state = ConnectionState.COMMUNICATION_FAILED;
        try
        {
            connector.configureAcceptedSocket(client);
            Optional<byte[]> packet = channel.receive(client);
            if (packet.isPresent())
            {
                state = decryptAndRelay(client, packet.get());
            }
            else
            {
                state = ConnectionState.NO_RESPONSE;
            }
        }
        catch (ConnectException exception)
        {
            LOGGER.warning("No fue posible conectar con el servidor central.");
        }
        catch (SocketTimeoutException exception)
        {
            LOGGER.warning("Se agotó el tiempo de espera del proxy.");
        }
        catch (SSLException exception)
        {
            LOGGER.warning("El proxy rechazó o perdió una conexión TLS.");
        }
        catch (SocketException exception)
        {
            LOGGER.warning("Falló un socket del proxy.");
        }
        catch (IOException exception)
        {
            LOGGER.severe("Falló la entrada o salida del proxy. Tipo: " + exception.getClass().getSimpleName());
        }
        catch (CommunicationException exception)
        {
            state = ConnectionState.COMMUNICATION_FAILED;
        }
        catch (CryptographyException exception)
        {
            state = ConnectionState.SECURITY_FAILED;
        }

        return state;
    }

    private ConnectionState decryptAndRelay(SSLSocket client, byte[] packet)
        throws IOException, CommunicationException, CryptographyException
    {
        ConnectionState state = ConnectionState.REJECTED;
        try
        {
            Optional<byte[]> plaintext = hybridCipher.decrypt(packet, privateKey, protocol.requestAssociatedData());
            if (plaintext.isPresent())
            {
                state = relay(client, plaintext.get());
            }
        }
        finally
        {
            Arrays.fill(packet, (byte) 0);
        }

        return state;
    }

    private ConnectionState relay(SSLSocket client, byte[] request)
        throws IOException, CommunicationException, CryptographyException
    {
        ConnectionState state = ConnectionState.REJECTED;
        try
        {
            if (protocol.isRequest(request))
            {
                state = ConnectionState.SECURITY_FAILED;
                Optional<byte[]> sealed = authenticator.seal(request, key);
                if (sealed.isPresent())
                {
                    state = forward(client, sealed.get());
                }
            }
            else
            {
                LOGGER.warning("El proxy rechazó una operación no habilitada.");
            }
        }
        finally
        {
            Arrays.fill(request, (byte) 0);
        }

        return state;
    }

    private ConnectionState forward(SSLSocket client, byte[] packet)
        throws IOException, CommunicationException
    {
        ConnectionState state = ConnectionState.NO_RESPONSE;
        try (SSLSocket backend = (SSLSocket) backendContext.getSocketFactory().createSocket())
        {
            connector.connect(backend, backendAddress.getHostString(), backendAddress.getPort());
            Optional<byte[]> response = channel.exchange(backend, packet);
            if (response.isPresent())
            {
                state = forwardResponse(client, response.get());
            }
        }
        finally
        {
            Arrays.fill(packet, (byte) 0);
        }

        return state;
    }

    private ConnectionState forwardResponse(SSLSocket client, byte[] response)
        throws IOException, CommunicationException
    {
        ConnectionState state = ConnectionState.REJECTED;
        try
        {
            if (protocol.isResponse(response))
            {
                state = ConnectionState.COMMUNICATION_FAILED;
                if (channel.send(client, response))
                {
                    state = ConnectionState.COMPLETED;
                }
            }
            else
            {
                LOGGER.warning("El proxy rechazó una respuesta inválida del servidor.");
            }
        }
        finally
        {
            Arrays.fill(response, (byte) 0);
        }

        return state;
    }
}
