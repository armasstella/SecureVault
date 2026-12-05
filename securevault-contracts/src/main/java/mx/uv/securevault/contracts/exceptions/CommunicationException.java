package mx.uv.securevault.contracts.exceptions;

public final class CommunicationException extends Exception
{
    private static final long serialVersionUID = 1L;

    public CommunicationException(String message, Throwable cause)
    {
        super(message, cause);
    }
}
