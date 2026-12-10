package mx.uv.securevault.domain.order;

public final class OrderDecision
{
    private final long authorizerId;
    private final long decidedAtMs;
    private final OrderStatus status;

    private OrderDecision(long authorizerId, long decidedAtMs, OrderStatus status)
    {
        this.authorizerId = authorizerId;
        this.decidedAtMs = decidedAtMs;
        this.status = status;
    }

    public static OrderDecision create(long authorizerId, long decidedAtMs, OrderStatus status)
    {
        OrderDecision decision = null;
        if (authorizerId > 0 && decidedAtMs > 0
            && (status == OrderStatus.APPROVED || status == OrderStatus.REJECTED))
        {
            decision = new OrderDecision(authorizerId, decidedAtMs, status);
        }
        return decision;
    }

    public long getAuthorizerId()
    {
        return authorizerId;
    }

    public long getDecidedAtMs()
    {
        return decidedAtMs;
    }

    public OrderStatus getStatus()
    {
        return status;
    }
}
