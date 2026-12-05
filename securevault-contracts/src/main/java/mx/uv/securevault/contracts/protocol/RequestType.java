package mx.uv.securevault.contracts.protocol;

import java.util.Optional;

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
    GET_ORDER_DETAIL(11);

    private final int wireCode;

    RequestType(int wireCode)
    {
        this.wireCode = wireCode;

    }

    public int getWireCode()
    {
        return wireCode;
    }

    public static Optional<RequestType> fromWireCode(int wireCode)
    {
        Optional<RequestType> result = Optional.empty();

        for (RequestType value : values())
        {
            if (value.wireCode == wireCode)
            {
                result = Optional.of(value);
            }
        }

        return result;
    }
}
