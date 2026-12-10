package mx.uv.securevault.contracts.protocol;

public enum ResultCode
{
    SUCCESS(0, true),
    MFA_REQUIRED(1, false),
    INVALID_REQUEST(2, false),
    AUTHENTICATION_FAILED(3, false),
    FORBIDDEN(4, false),
    NOT_FOUND(5, false),
    CONFLICT(6, false),
    INTEGRITY_REJECTED(7, false),
    RATE_LIMITED(8, false),
    INTERNAL_ERROR(9, false),
    INVALID_TOKEN(10, false),
    NOT_IMPLEMENTED(11, false);

    private final int code;
    private final boolean success;

    ResultCode(int code, boolean success)
    {
        this.code = code;
        this.success = success;
    }

    public int getCode()
    {
        return code;
    }

    public boolean isSuccess()
    {
        return success;
    }

    public static ResultCode fromCode(int code)
    {
        ResultCode resultCode = null;

        for (ResultCode value : values())
        {
            if (value.code == code)
            {
                resultCode = value;
            }
        }

        return resultCode;
    }
}
