package mx.uv.securevault.domain.primitives;

import java.util.regex.Pattern;

public final class OrderDescription
{
    private static final int MAX_LENGTH = 1000;
    private static final Pattern FORMAT = Pattern.compile("[\\p{L}\\p{M}\\p{N}\\p{P}\\p{S}\\p{Zs}\\n]*");
    private static final Pattern CONTENT = Pattern.compile("[\\p{L}\\p{M}\\p{N}\\p{P}\\p{S}]");
    private final String value;

    private OrderDescription(String value)
    {
        this.value = value;
    }

    public static boolean acceptsInput(String text)
    {
        boolean valid = text != null && text.length() <= MAX_LENGTH && FORMAT.matcher(text).matches();
        return valid;
    }

    public static OrderDescription create(String text)
    {
        OrderDescription description = null;
        if (acceptsInput(text) && CONTENT.matcher(text).find())
        {
            description = new OrderDescription(text);
        }
        return description;
    }

    public String getValue()
    {
        return value;
    }
}
