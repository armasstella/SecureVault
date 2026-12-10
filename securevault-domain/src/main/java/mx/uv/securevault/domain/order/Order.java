package mx.uv.securevault.domain.order;

import java.util.Arrays;
import mx.uv.securevault.domain.primitives.Beneficiary;
import mx.uv.securevault.domain.primitives.Money;
import mx.uv.securevault.domain.primitives.OrderDescription;
import mx.uv.securevault.domain.primitives.OrderId;

public final class Order
{
    public static final int DOCUMENT_HASH_LENGTH = 32;
    private final OrderId id;
    private final long operatorId;
    private final long createdAtMs;
    private final Money amount;
    private final Beneficiary beneficiary;
    private final OrderDescription description;
    private final byte[] documentHash;

    private Order(Origin origin, OrderDetails details, byte[] documentHash)
    {
        this.id = origin.id;
        this.operatorId = origin.operatorId;
        this.createdAtMs = origin.createdAtMs;
        this.amount = details.getAmount();
        this.beneficiary = details.getBeneficiary();
        this.description = details.getDescription();
        this.documentHash = Arrays.copyOf(documentHash, DOCUMENT_HASH_LENGTH);
    }

    public static Order create(Origin origin, OrderDetails details,
                               byte[] documentHash)
    {
        Order order = null;

        if (origin != null && details != null && documentHash != null
            && documentHash.length == DOCUMENT_HASH_LENGTH)
        {
            order = new Order(origin, details, documentHash);
        }

        return order;
    }

    public OrderId getId()
    {
        return id;
    }

    public long getOperatorId()
    {
        return operatorId;
    }

    public long getCreatedAtMs()
    {
        return createdAtMs;
    }

    public Money getAmount()
    {
        return amount;
    }

    public Beneficiary getBeneficiary()
    {
        return beneficiary;
    }

    public OrderDescription getDescription()
    {
        return description;
    }

    public byte[] getDocumentHash()
    {
        byte[] hash = Arrays.copyOf(documentHash, DOCUMENT_HASH_LENGTH);
        return hash;
    }

    public static final class Origin
    {
        private final OrderId id;
        private final long operatorId;
        private final long createdAtMs;

        private Origin(OrderId id, long operatorId, long createdAtMs)
        {
            this.id = id;
            this.operatorId = operatorId;
            this.createdAtMs = createdAtMs;
        }

        public static Origin create(OrderId id, long operatorId, long createdAtMs)
        {
            Origin origin = null;

            if (id != null && operatorId > 0 && createdAtMs > 0)
            {
                origin = new Origin(id, operatorId, createdAtMs);
            }

            return origin;
        }
    }
}
