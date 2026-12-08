package mx.uv.securevault.domain.primitives;

import java.util.regex.Pattern;

public final class Username
{
    private static final int MIN_LENGTH = 3;
    private static final int MAX_LENGTH = 32;
    private static final Pattern FORMAT = Pattern.compile("[a-z][a-z0-9_]*");
    private final String value;

    private Username(String value)
    {
        this.value = value;
    }

    public static Username create(String value)
    {
        Username username = null;
        if (isValid(value))
        {
            username = new Username(value);
        }

        return username;
    }

    public static boolean isValid(String value)
    {
        boolean valid = value != null && value.length() >= MIN_LENGTH
            && value.length() <= MAX_LENGTH && FORMAT.matcher(value).matches();

        return valid;
    }

    public String getValue()
    {
        return value;
    }
}
