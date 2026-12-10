package mx.uv.securevault.domain.order;

import mx.uv.securevault.domain.primitives.Beneficiary;
import mx.uv.securevault.domain.primitives.Money;
import mx.uv.securevault.domain.primitives.OrderDescription;

public final class OrderDetails
{
    private final Money amount;
    private final Beneficiary beneficiary;
    private final OrderDescription description;

    private OrderDetails(Money amount, Beneficiary beneficiary,
                         OrderDescription description)
    {
        this.amount = amount;
        this.beneficiary = beneficiary;
        this.description = description;
    }

    public static OrderDetails create(Money amount, Beneficiary beneficiary,
                                      OrderDescription description)
    {
        OrderDetails details = null;

        if (amount != null && beneficiary != null && description != null)
        {
            details = new OrderDetails(amount, beneficiary, description);
        }

        return details;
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
}
