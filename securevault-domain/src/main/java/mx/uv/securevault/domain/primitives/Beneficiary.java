package mx.uv.securevault.domain.primitives;

import java.util.regex.Pattern;

public final class Beneficiary
{
    private static final int MAX_LENGTH = 120;
    private static final Pattern FORMAT = Pattern.compile("[\\p{L}\\p{M}\\p{Nd} .,'’&()/\\-]*");
    private static final Pattern CONTENT = Pattern.compile("[\\p{L}\\p{Nd}]");
    private final String value;

    private Beneficiary(String value)
    {
        this.value = value;
    }

    public static boolean acceptsInput(String text)
    {
        boolean valid = text != null && text.length() <= MAX_LENGTH && FORMAT.matcher(text).matches();
        return valid;
    }

    public static Beneficiary create(String text)
    {
        Beneficiary beneficiary = null;
        if (acceptsInput(text) && CONTENT.matcher(text).find())
        {
            beneficiary = new Beneficiary(text);
        }
        return beneficiary;
    }

    public String getValue()
    {
        return value;
    }
}
