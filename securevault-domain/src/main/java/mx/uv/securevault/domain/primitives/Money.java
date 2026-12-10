package mx.uv.securevault.domain.primitives;

import java.math.BigDecimal;
import java.util.regex.Pattern;

public final class Money
{
    private static final int SCALE = 2;
    private static final Pattern INPUT = Pattern.compile("(?:(?:0|[1-9][0-9]{0,11})(?:\\.[0-9]{0,2})?)?");
    private static final Pattern FORMAT = Pattern.compile("(?:0|[1-9][0-9]{0,11})(?:\\.[0-9]{1,2})?");
    private final BigDecimal value;

    private Money(BigDecimal value)
    {
        this.value = value;
    }

    public static boolean acceptsInput(String text)
    {
        boolean valid = text != null && INPUT.matcher(text).matches();
        return valid;
    }

    public static Money create(String text)
    {
        Money money = null;
        if (text != null && FORMAT.matcher(text).matches())
        {
            BigDecimal amount = new BigDecimal(text);
            if (amount.signum() > 0)
            {
                money = new Money(amount.setScale(SCALE));
            }
        }
        return money;
    }

    public BigDecimal getValue()
    {
        return value;
    }

    public long getCents()
    {
        long cents = value.movePointRight(SCALE).longValueExact();
        return cents;
    }
}
