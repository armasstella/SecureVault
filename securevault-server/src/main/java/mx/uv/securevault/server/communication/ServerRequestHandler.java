package mx.uv.securevault.server.communication;

import java.io.IOException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.communication.ConnectionHandler;
import mx.uv.securevault.contracts.communication.ConnectionState;
import mx.uv.securevault.contracts.communication.TlsFrameChannel;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.PingProtocol;
import mx.uv.securevault.contracts.protocol.ProtocolLimits;
import mx.uv.securevault.security.authentication.M2mAuthenticator;
import mx.uv.securevault.security.authentication.ReplayWindow;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;

public final class ServerRequestHandler implements ConnectionHandler
{
    private static final Logger LOGGER = Logger.getLogger(ServerRequestHandler.class.getName());
    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final TlsFrameChannel channel = new TlsFrameChannel();
    private final PingProtocol protocol = new PingProtocol();
    private final M2mAuthenticator authenticator = new M2mAuthenticator(ProtocolLimits.MAX_MESSAGE_BYTES);
    private final ReplayWindow replayWindow = new ReplayWindow();
    private final byte[] key;

    public ServerRequestHandler(byte[] key)
    {
        this.key = key;
    }

    @Override
    public ConnectionState handle(SSLSocket socket)
    {
        ConnectionState state = ConnectionState.COMMUNICATION_FAILED;
        try
        {
            connector.configureAcceptedSocket(socket);
            Optional<byte[]> packet = channel.receive(socket);
            if (packet.isPresent())
            {
                state = authenticateAndRespond(socket, packet.get());
            }
            else
            {
                state = ConnectionState.NO_RESPONSE;
            }
        }
        catch (SocketTimeoutException exception)
        {
            LOGGER.warning("Se agotó el tiempo de espera del servidor.");
        }
        catch (SSLException exception)
        {
            LOGGER.warning("El servidor rechazó o perdió la conexión TLS.");
        }
        catch (SocketException exception)
        {
            LOGGER.warning("Falló el socket del servidor.");
        }
        catch (IOException exception)
        {
            LOGGER.severe("Falló la entrada o salida del servidor. Tipo: " + exception.getClass().getSimpleName());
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

    private ConnectionState authenticateAndRespond(SSLSocket socket, byte[] packet)
        throws IOException, CommunicationException, CryptographyException
    {
        ConnectionState state = ConnectionState.REJECTED;
        try
        {
            Optional<byte[]> request = authenticator.open(packet, key, replayWindow);
            if (request.isPresent())
            {
                state = respond(socket, request.get());
            }
            else
            {
                LOGGER.warning("Solicitud M2M rechazada: autenticación o vigencia inválida, mensaje repetido o ventana saturada.");
            }
        }
        finally
        {
            Arrays.fill(packet, (byte) 0);
        }

        return state;
    }

    private ConnectionState respond(SSLSocket socket, byte[] request)
        throws IOException, CommunicationException
    {
        ConnectionState state = ConnectionState.REJECTED;
        try
        {
            if (protocol.isRequest(request))
            {
                state = ConnectionState.COMMUNICATION_FAILED;
                Optional<byte[]> response = protocol.createResponse();
                if (response.isPresent() && channel.send(socket, response.get()))
                {
                    state = ConnectionState.COMPLETED;
                }
            }
            else
            {
                LOGGER.warning("El servidor rechazó una operación no habilitada.");
            }
        }
        finally
        {
            Arrays.fill(request, (byte) 0);
        }

        return state;
    }
}
