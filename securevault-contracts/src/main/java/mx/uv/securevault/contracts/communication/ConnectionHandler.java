package mx.uv.securevault.contracts.communication;

import javax.net.ssl.SSLSocket;

public interface ConnectionHandler
{
    ConnectionState handle(SSLSocket socket);
}
