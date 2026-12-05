package mx.uv.securevault.contracts.protocol;

import java.util.Optional;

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
    INVALID_TOKEN(10, false);

    private final int wireCode;
    private final boolean success;

    ResultCode(int wireCode, boolean success)
    {
        this.wireCode = wireCode;
        this.success = success;

    }

    public int getWireCode()
    {
        return wireCode;
    }

    public boolean isSuccess()
    {
        return success;
    }

    public static Optional<ResultCode> fromWireCode(int wireCode)
    {
        Optional<ResultCode> result = Optional.empty();

        for (ResultCode value : values())
        {
            if (value.wireCode == wireCode)
            {
                result = Optional.of(value);
            }
        }

        return result;
    }
}
