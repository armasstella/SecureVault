package mx.uv.securevault.contracts.communication;

public interface IConnectionHandler
{
    ConnectionState handle(ConnectionScope connection);
}
