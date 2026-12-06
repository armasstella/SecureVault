package mx.uv.securevault.security.tls;

import java.io.IOException;
import java.net.InetSocketAddress;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public final class TlsSocketConnector
{
    private static final int CONNECT_TIMEOUT_MS = 5000;
    private static final int READ_TIMEOUT_MS = 5000;
    private static final int LAB_ACCEPT_TIMEOUT_MS = 180000;
    private static final int BACKLOG = 1;

    private final TlsContextFactory contextFactory = new TlsContextFactory();

    public void connect(SSLSocket socket, String host, int port) throws IOException
    {
        contextFactory.configureClientSocket(socket);
        socket.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
        socket.setSoTimeout(READ_TIMEOUT_MS);
        socket.startHandshake();
    }

    public void listen(SSLServerSocket listener, InetSocketAddress address) throws IOException
    {
        contextFactory.configureServerSocket(listener);
        listener.setSoTimeout(LAB_ACCEPT_TIMEOUT_MS);
        listener.bind(address, BACKLOG);
    }

    public void configureAcceptedSocket(SSLSocket socket) throws IOException
    {
        socket.setSoTimeout(READ_TIMEOUT_MS);
        socket.startHandshake();
    }
}
