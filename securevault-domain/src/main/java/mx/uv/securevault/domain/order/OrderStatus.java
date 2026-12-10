package mx.uv.securevault.domain.order;

public enum OrderStatus
{
    PENDING(0),
    APPROVED(1),
    REJECTED(2);

    private final int code;

    OrderStatus(int code)
    {
        this.code = code;
    }

    public int getCode()
    {
        return code;
    }

    public static OrderStatus fromCode(int code)
    {
        OrderStatus status = null;
        for (OrderStatus value : values())
        {
            if (value.code == code)
            {
                status = value;
            }
        }
        return status;
    }
}
