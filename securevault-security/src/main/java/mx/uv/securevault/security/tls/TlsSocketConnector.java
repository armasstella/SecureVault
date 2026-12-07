package mx.uv.securevault.security.tls;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLException;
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
        socket.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
        handshakeClient(socket);
    }

    public void connectTransport(Socket socket, InetSocketAddress address) throws IOException
    {
        socket.connect(address, CONNECT_TIMEOUT_MS);
    }

    public void handshakeClient(SSLSocket socket) throws IOException
    {
        contextFactory.configureClientSocket(socket);
        socket.setSoTimeout(READ_TIMEOUT_MS);
        socket.startHandshake();
        validateIdentityCertificate(socket.getSession().getPeerCertificates());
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
        validateIdentityCertificate(socket.getSession().getLocalCertificates());
    }

    private void validateIdentityCertificate(Certificate[] certificates) throws SSLException
    {
        if (certificates == null || certificates.length == 0 || !(certificates[0] instanceof X509Certificate))
        {
            throw new SSLException("No se dispone de un certificado X.509 de identidad TLS.");
        }
        try
        {
            X509Certificate certificate = (X509Certificate) certificates[0];
            certificate.checkValidity();
        }
        catch (CertificateException exception)
        {
            throw new SSLException("El certificado TLS está fuera de vigencia.", exception);
        }
    }
}
