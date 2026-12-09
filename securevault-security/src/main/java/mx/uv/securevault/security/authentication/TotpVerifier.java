package mx.uv.securevault.security.authentication;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class TotpVerifier
{
    public static final int SECRET_BYTES = 20;
    public static final long NO_MATCH = -1L;
    private static final int CODE_LENGTH = 6;
    private static final int CODE_MODULUS = 1000000;
    private static final long STEP_SECONDS = 30L;
    private static final int ALLOWED_DRIFT = 1;
    private static final int OFFSET_MASK = 0x0F;
    private static final int POSITIVE_BYTE_MASK = 0x7F;
    private static final int BYTE_MASK = 0xFF;
    private static final String ALGORITHM = "HmacSHA1";

    public boolean isValidCode(char[] code)
    {
        boolean valid = code != null && code.length == CODE_LENGTH;
        if (valid)
        {
            for (char digit : code)
            {
                valid = valid && digit >= '0' && digit <= '9';
            }
        }

        return valid;
    }

    public long matchStep(byte[] secret, char[] code, long epochSeconds) throws GeneralSecurityException
    {
        long matchedStep = NO_MATCH;
        if (secret != null && secret.length == SECRET_BYTES && isValidCode(code) && epochSeconds >= 0)
        {
            long currentStep = epochSeconds / STEP_SECONDS;
            int enteredCode = parseCode(code);
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(secret, ALGORITHM));
            for (long step = Math.max(0L, currentStep - ALLOWED_DRIFT);
                 step <= currentStep + ALLOWED_DRIFT; step++)
            {
                if (generateCode(mac, step) == enteredCode)
                {
                    matchedStep = step;
                }
            }
        }

        return matchedStep;
    }

    private int parseCode(char[] code)
    {
        int number = 0;
        for (char digit : code)
        {
            number = number * 10 + digit - '0';
        }

        return number;
    }

    private int generateCode(Mac mac, long step)
    {
        byte[] counter = ByteBuffer.allocate(Long.BYTES).putLong(step).array();
        byte[] digest = mac.doFinal(counter);
        int offset = digest[digest.length - 1] & OFFSET_MASK;
        int binary = (digest[offset] & POSITIVE_BYTE_MASK) << 24
            | (digest[offset + 1] & BYTE_MASK) << 16
            | (digest[offset + 2] & BYTE_MASK) << 8
            | (digest[offset + 3] & BYTE_MASK);
        int code = binary % CODE_MODULUS;
        Arrays.fill(digest, (byte) 0);

        return code;
    }
}
