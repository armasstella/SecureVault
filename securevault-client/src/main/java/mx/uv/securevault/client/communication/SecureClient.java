package mx.uv.securevault.client.communication;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.communication.TlsFrameChannel;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.AuthenticationProtocol;
import mx.uv.securevault.contracts.protocol.MessageCodec;
import mx.uv.securevault.contracts.protocol.PingProtocol;
import mx.uv.securevault.contracts.protocol.ProtocolMessage;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.security.encryption.HybridCipher;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.TlsSocketConnector;

public final class SecureClient
{
    private static final Logger LOGGER = Logger.getLogger(SecureClient.class.getName());
    private final TlsSocketConnector connector = new TlsSocketConnector();
    private final TlsFrameChannel channel = new TlsFrameChannel();
    private final MessageCodec codec = new MessageCodec();
    private final AuthenticationProtocol protocol = new AuthenticationProtocol();
    private final PingProtocol ping = new PingProtocol();
    private final HybridCipher hybridCipher = new HybridCipher();
    private final SSLContext context;
    private final PublicKey proxyKey;
    private final InetSocketAddress address;

    public SecureClient(SSLContext context, PublicKey proxyKey, InetSocketAddress address)
    {
        this.context = context;
        this.proxyKey = proxyKey;
        this.address = address;
    }

    public ProtocolMessage<ResultCode> login(String username, ReadOnceSecret secret)
    {
        char[] password = secret.readOnce();
        byte[] payload = protocol.loginPayload(username, password);
        Arrays.fill(password, '\0');
        ProtocolMessage<ResultCode> reply = exchange(RequestType.LOGIN, payload);
        return reply;
    }

    public ProtocolMessage<ResultCode> verifyMfa(byte[] challenge, ReadOnceSecret secret)
    {
        char[] code = secret.readOnce();
        byte[] payload = protocol.mfaPayload(challenge, code);
        Arrays.fill(code, '\0');
        ProtocolMessage<ResultCode> reply = exchange(RequestType.VERIFY_LOGIN_MFA, payload);
        return reply;
    }

    public ProtocolMessage<ResultCode> protectedRequest(RequestType type, String token, byte[] body)
    {
        byte[] payload = protocol.protectedPayload(token, body);
        clear(body);
        ProtocolMessage<ResultCode> reply = exchange(type, payload);
        return reply;
    }

    public ProtocolMessage<ResultCode> exchange(RequestType type, byte[] payload)
    {
        ProtocolMessage<ResultCode> reply = null;
        byte[] request = null;
        byte[] packet = null;
        byte[] response = null;
        if (payload != null)
        {
            try
            {
                request = codec.encodeRequest(type, payload);
                if (request != null)
                {
                    packet = hybridCipher.encrypt(request, proxyKey, ping.requestAssociatedData()).orElse(null);
                    if (packet != null)
                    {
                        response = transmit(packet);
                        reply = codec.decodeResponse(response);
                    }
                }
            }
            catch (CryptographyException exception)
            {
                LOGGER.warning("No fue posible proteger la petición del cliente.");
            }
            finally
            {
                clear(payload);
                clear(request);
                clear(packet);
                clear(response);
            }
        }
        return reply;
    }

    private byte[] transmit(byte[] packet)
    {
        byte[] response = null;
        try (SSLSocket proxy = (SSLSocket) context.getSocketFactory().createSocket())
        {
            connector.connect(proxy, address.getHostString(), address.getPort());
            response = channel.exchange(proxy, packet).orElse(null);
        }
        catch (IOException exception)
        {
            clear(response);
            response = null;
            LOGGER.warning("Falló la comunicación segura del cliente. Tipo: " + exception.getClass().getSimpleName());
        }
        catch (CommunicationException exception)
        {
            clear(response);
            response = null;
        }
        return response;
    }

    private void clear(byte[] data)
    {
        if (data != null)
        {
            Arrays.fill(data, (byte) 0);
        }
    }
}
