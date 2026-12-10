package mx.uv.securevault.server.communication;

import java.io.IOException;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.communication.ConnectionScope;
import mx.uv.securevault.contracts.communication.ConnectionState;
import mx.uv.securevault.contracts.communication.IConnectionHandler;
import mx.uv.securevault.contracts.communication.TlsFrameChannel;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.PingProtocol;
import mx.uv.securevault.contracts.protocol.ProtocolLimits;
import mx.uv.securevault.security.authentication.M2mAuthenticator;
import mx.uv.securevault.security.authentication.ReplayWindow;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;
import mx.uv.securevault.server.service.RequestDispatcher;

public final class ServerRequestHandler implements IConnectionHandler
{
    private static final Logger LOGGER = Logger.getLogger(ServerRequestHandler.class.getName());
    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final TlsFrameChannel channel = new TlsFrameChannel();
    private final PingProtocol protocol = new PingProtocol();
    private final M2mAuthenticator authenticator = new M2mAuthenticator(ProtocolLimits.MAX_MESSAGE_BYTES);
    private final ReplayWindow replayWindow = new ReplayWindow();
    private final byte[] key;
    private final RequestDispatcher dispatcher;

    public ServerRequestHandler(byte[] key)
    {
        this(key, null);
    }

    public ServerRequestHandler(byte[] key, RequestDispatcher dispatcher)
    {
        this.key = key;
        this.dispatcher = dispatcher;
    }

    @Override
    public ConnectionState handle(ConnectionScope connection)
    {
        SSLSocket socket = connection.getClientSocket();
        ConnectionState state = ConnectionState.NO_RESPONSE;
        byte[] packet = null;
        byte[] request = null;
        byte[] response = null;
        try
        {
            connector.configureAcceptedSocket(socket);
            Optional<byte[]> received = channel.receive(socket);
            if (received.isPresent())
            {
                packet = received.get();
                Optional<byte[]> authenticated = authenticator.open(packet, key, replayWindow);
                state = ConnectionState.REJECTED;
                if (authenticated.isPresent())
                {
                    request = authenticated.get();
                    response = createResponse(request);
                    if (response != null)
                    {
                        state = ConnectionState.COMMUNICATION_FAILED;
                        if (channel.send(socket, response))
                        {
                            state = ConnectionState.COMPLETED;
                        }
                    }
                }
                else
                {
                    LOGGER.warning("Solicitud M2M rechazada: autenticación o vigencia inválida, repetición o ventana saturada.");
                }
            }
        }
        catch (IOException exception)
        {
            LOGGER.warning("Falló la comunicación del servidor. Tipo: " + exception.getClass().getSimpleName());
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
            if (packet != null)
            {
                Arrays.fill(packet, (byte) 0);
            }
            if (request != null)
            {
                Arrays.fill(request, (byte) 0);
            }
            if (response != null)
            {
                Arrays.fill(response, (byte) 0);
            }
        }

        return state;
    }

    private byte[] createResponse(byte[] request)
    {
        byte[] response = null;
        if (dispatcher != null)
        {
            response = dispatcher.dispatch(request);
        }
        else if (protocol.isRequest(request))
        {
            response = protocol.createResponse();
        }
        else
        {
            LOGGER.warning("El servidor de prueba rechazó una operación no habilitada.");
        }
        return response;
    }
}
