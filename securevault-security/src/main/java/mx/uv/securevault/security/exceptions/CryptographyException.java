package mx.uv.securevault.security.exceptions;

public final class CryptographyException extends Exception
{
    private static final long serialVersionUID = 1L;

    public CryptographyException(String message)
    {
        super(message);
    }

    public CryptographyException(String message, Throwable cause)
    {
        super(message, cause);
    }
}
