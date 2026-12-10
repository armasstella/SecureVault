package mx.uv.securevault.proxy.communication;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.communication.ConnectionScope;
import mx.uv.securevault.contracts.communication.ConnectionState;
import mx.uv.securevault.contracts.communication.IConnectionHandler;
import mx.uv.securevault.contracts.communication.TlsFrameChannel;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.PingProtocol;
import mx.uv.securevault.contracts.protocol.MessageCodec;
import mx.uv.securevault.contracts.protocol.ProtocolMessage;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.contracts.protocol.ProtocolLimits;
import mx.uv.securevault.security.authentication.M2mAuthenticator;
import mx.uv.securevault.security.encryption.HybridCipher;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;

public final class ProxyRequestHandler implements IConnectionHandler
{
    private static final int SERVER_PORT = 5505;
    private static final String SERVER_HOST = "localhost";
    private static final Logger LOGGER = Logger.getLogger(ProxyRequestHandler.class.getName());
    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final TlsFrameChannel channel = new TlsFrameChannel();
    private final PingProtocol protocol = new PingProtocol();
    private final MessageCodec codec = new MessageCodec();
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
    public ConnectionState handle(ConnectionScope connection)
    {
        SSLSocket client = connection.getClientSocket();
        ConnectionState state = ConnectionState.NO_RESPONSE;
        byte[] packet = null;
        byte[] request = null;
        byte[] envelope = null;
        byte[] response = null;

        try
        {
            connector.configureAcceptedSocket(client);
            Optional<byte[]> received = channel.receive(client);
            if (received.isPresent())
            {
                packet = received.get();
                state = ConnectionState.REJECTED;
                Optional<byte[]> decrypted = hybridCipher.decrypt(packet, privateKey, protocol.requestAssociatedData());
                if (decrypted.isPresent())
                {
                    request = decrypted.get();
                }
            }
            if (request != null && isAllowedRequest(request))
            {
                state = ConnectionState.SECURITY_FAILED;
                Optional<byte[]> sealed = authenticator.seal(request, key);
                if (sealed.isPresent())
                {
                    envelope = sealed.get();
                }
            }
            if (envelope != null)
            {
                state = ConnectionState.NO_RESPONSE;
                Optional<byte[]> reply = forward(connection, envelope);
                if (reply.isPresent())
                {
                    response = reply.get();
                    state = forwardResponse(client, response);
                }
            }
        }
        catch (IOException exception)
        {
            LOGGER.warning("Falló la comunicación del proxy. Tipo: " + exception.getClass().getSimpleName());
            state = ConnectionState.COMMUNICATION_FAILED;
        }
        catch (CommunicationException exception)
        {
            state = ConnectionState.COMMUNICATION_FAILED;
        }
        catch (CryptographyException exception)
        {
            state = ConnectionState.SECURITY_FAILED;
        }
        finally
        {
            clear(packet);
            clear(request);
            clear(envelope);
            clear(response);
        }

        return state;
    }

    private boolean isAllowedRequest(byte[] request)
    {
        ProtocolMessage<RequestType> message = codec.decodeRequest(request);
        boolean allowed = message != null;
        if (allowed)
        {
            message.clearPayload();
        }
        else
        {
            LOGGER.warning("El proxy rechazó una petición con formato inválido.");
        }

        return allowed;
    }

    private Optional<byte[]> forward(ConnectionScope connection, byte[] packet)
        throws IOException, CommunicationException
    {
        Optional<byte[]> response = Optional.empty();
        Socket transport = new Socket();
        if (connection.attachBackend(transport))
        {
            connector.connectTransport(transport, backendAddress);
            SSLSocket backend = (SSLSocket) backendContext.getSocketFactory().createSocket(
                transport, backendAddress.getHostString(), backendAddress.getPort(), true);
            if (connection.attachBackendTls(backend))
            {
                connector.handshakeClient(backend);
                response = channel.exchange(backend, packet);
            }
            else
            {
                backend.close();
            }
        }
        else
        {
            transport.close();
        }

        return response;
    }

    private ConnectionState forwardResponse(SSLSocket client, byte[] response)
        throws IOException, CommunicationException
    {
        ConnectionState state = ConnectionState.REJECTED;
        ProtocolMessage<ResultCode> message = codec.decodeResponse(response);
        if (message != null)
        {
            message.clearPayload();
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

        return state;
    }

    private void clear(byte[] data)
    {
        if (data != null)
        {
            Arrays.fill(data, (byte) 0);
        }
    }
}
