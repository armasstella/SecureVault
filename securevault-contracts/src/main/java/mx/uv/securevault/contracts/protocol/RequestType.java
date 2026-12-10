package mx.uv.securevault.contracts.protocol;

public enum RequestType
{
    PING(1),
    LOGIN(2),
    VERIFY_LOGIN_MFA(3),
    LOGOUT(4),
    REGISTER_ORDER(5),
    LIST_PENDING_ORDERS(6),
    REQUEST_AUTHORIZATION_MFA(7),
    DECIDE_ORDER(8),
    LIST_AUDIT_RECORDS(9),
    AUDIT_INTEGRITY(10),
    GET_ORDER_DETAIL(11),
    SESSION_STATUS(12),
    SESSION_IDENTITY(13),
    LIST_AUDIT_ORDERS(14),
    AUDIT_ORDERS(15);

    private final int code;

    RequestType(int code)
    {
        this.code = code;
    }

    public int getCode()
    {
        return code;
    }

    public static RequestType fromCode(int code)
    {
        RequestType requestType = null;

        for (RequestType value : values())
        {
            if (value.code == code)
            {
                requestType = value;
            }
        }

        return requestType;
    }
}
