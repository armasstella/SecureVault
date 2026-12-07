package mx.uv.securevault.contracts.communication;

import java.io.IOException;
import java.net.Socket;
import java.util.logging.Logger;
import javax.net.ssl.SSLSocket;

public final class ConnectionScope implements AutoCloseable
{
    private static final Logger LOGGER = Logger.getLogger(ConnectionScope.class.getName());
    private final SSLSocket clientSocket;
    private Socket backendSocket;
    private SSLSocket backendTlsSocket;
    private boolean closed;

    public ConnectionScope(SSLSocket clientSocket)
    {
        this.clientSocket = clientSocket;
    }

    public SSLSocket getClientSocket()
    {
        return clientSocket;
    }

    public synchronized boolean attachBackend(Socket socket)
    {
        boolean attached = !closed && backendSocket == null;
        if (attached)
        {
            backendSocket = socket;
        }

        return attached;
    }

    public synchronized boolean attachBackendTls(SSLSocket socket)
    {
        boolean attached = !closed && backendSocket != null && backendTlsSocket == null;
        if (attached)
        {
            backendTlsSocket = socket;
        }

        return attached;
    }

    @Override
    public void close()
    {
        Socket backend = null;
        SSLSocket backendTls = null;
        boolean shouldClose;
        synchronized (this)
        {
            shouldClose = !closed;
            if (shouldClose)
            {
                closed = true;
                backend = backendSocket;
                backendTls = backendTlsSocket;
            }
        }
        if (shouldClose)
        {
            if (backend != null)
            {
                closeSocket(backend);
            }
            if (backendTls != null)
            {
                closeSocket(backendTls);
            }
            closeSocket(clientSocket);
        }
    }

    private void closeSocket(Socket socket)
    {
        try
        {
            socket.close();
        }
        catch (IOException exception)
        {
            LOGGER.warning("No fue posible cerrar normalmente un socket del intercambio.");
        }
    }
}
