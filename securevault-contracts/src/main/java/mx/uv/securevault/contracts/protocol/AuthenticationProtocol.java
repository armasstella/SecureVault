package mx.uv.securevault.contracts.protocol;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import java.util.regex.Pattern;

public final class AuthenticationProtocol
{
    public static final int CHALLENGE_BYTES = 2 * Long.BYTES;
    public static final int MFA_CODE_LENGTH = 6;
    private static final int MIN_USERNAME_LENGTH = 3;
    private static final int MAX_USERNAME_LENGTH = 32;
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final int MAX_TOKEN_LENGTH = 1024;
    private static final int MESSAGE_HEADER_BYTES = 3;
    private static final Pattern USERNAME_FORMAT = Pattern.compile("[a-z][a-z0-9_]*");
    private static final Pattern TOKEN_FORMAT = Pattern.compile("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+");

    public byte[] loginPayload(String username, char[] password)
    {
        byte[] payload = null;
        if (validUsername(username) && password != null && password.length > 0
            && password.length <= MAX_PASSWORD_LENGTH)
        {
            byte[] name = username.getBytes(StandardCharsets.US_ASCII);
            ByteBuffer buffer = ByteBuffer.allocate(Byte.BYTES + name.length + password.length * Character.BYTES);
            buffer.put((byte) name.length).put(name);
            for (char character : password)
            {
                buffer.putChar(character);
            }
            payload = buffer.array();
        }
        return payload;
    }

    public String loginUsername(byte[] payload)
    {
        String username = null;
        if (validLoginLength(payload))
        {
            int nameLength = Byte.toUnsignedInt(payload[0]);
            String name = new String(payload, Byte.BYTES, nameLength, StandardCharsets.US_ASCII);
            if (validUsername(name))
            {
                username = name;
            }
        }
        return username;
    }

    public char[] loginPassword(byte[] payload)
    {
        char[] password = null;
        if (validLoginLength(payload))
        {
            int offset = Byte.BYTES + Byte.toUnsignedInt(payload[0]);
            int length = (payload.length - offset) / Character.BYTES;
            ByteBuffer buffer = ByteBuffer.wrap(payload, offset, length * Character.BYTES);
            password = new char[length];
            for (int index = 0; index < length; index++)
            {
                password[index] = buffer.getChar();
            }
        }
        return password;
    }

    public byte[] challengePayload(UUID challenge)
    {
        byte[] payload = ByteBuffer.allocate(CHALLENGE_BYTES)
            .putLong(challenge.getMostSignificantBits()).putLong(challenge.getLeastSignificantBits()).array();
        return payload;
    }

    public byte[] mfaPayload(byte[] challenge, char[] code)
    {
        byte[] payload = null;
        if (challenge != null && challenge.length == CHALLENGE_BYTES && code != null
            && code.length == MFA_CODE_LENGTH)
        {
            ByteBuffer buffer = ByteBuffer.allocate(CHALLENGE_BYTES + MFA_CODE_LENGTH);
            buffer.put(challenge);
            boolean valid = true;
            for (char digit : code)
            {
                if (digit < '0' || digit > '9')
                {
                    valid = false;
                }
                buffer.put((byte) digit);
            }
            if (valid)
            {
                payload = buffer.array();
            }
            else
            {
                Arrays.fill(buffer.array(), (byte) 0);
            }
        }
        return payload;
    }

    public UUID mfaChallenge(byte[] payload)
    {
        UUID challenge = null;
        if (payload != null && payload.length == CHALLENGE_BYTES + MFA_CODE_LENGTH)
        {
            ByteBuffer buffer = ByteBuffer.wrap(payload);
            challenge = new UUID(buffer.getLong(), buffer.getLong());
        }
        return challenge;
    }

    public char[] mfaCode(byte[] payload)
    {
        char[] code = null;
        if (payload != null && payload.length == CHALLENGE_BYTES + MFA_CODE_LENGTH)
        {
            code = new char[MFA_CODE_LENGTH];
            for (int index = 0; index < MFA_CODE_LENGTH; index++)
            {
                code[index] = (char) Byte.toUnsignedInt(payload[CHALLENGE_BYTES + index]);
            }
        }
        return code;
    }

    public byte[] protectedPayload(String token, byte[] body)
    {
        byte[] payload = null;
        if (validToken(token) && body != null
            && body.length <= ProtocolLimits.MAX_MESSAGE_BYTES - MESSAGE_HEADER_BYTES - Short.BYTES - token.length())
        {
            byte[] encoded = token.getBytes(StandardCharsets.US_ASCII);
            payload = ByteBuffer.allocate(Short.BYTES + encoded.length + body.length)
                .putShort((short) encoded.length).put(encoded).put(body).array();
            Arrays.fill(encoded, (byte) 0);
        }
        return payload;
    }

    public String readToken(byte[] payload)
    {
        String token = null;
        if (payload != null && payload.length >= Short.BYTES)
        {
            int length = Short.toUnsignedInt(ByteBuffer.wrap(payload).getShort());
            if (length > 0 && length <= MAX_TOKEN_LENGTH && length <= payload.length - Short.BYTES)
            {
                String decoded = new String(payload, Short.BYTES, length, StandardCharsets.US_ASCII);
                if (validToken(decoded))
                {
                    token = decoded;
                }
            }
        }
        return token;
    }

    public boolean hasOnlyToken(byte[] payload, String token)
    {
        boolean valid = payload != null && token != null && payload.length == Short.BYTES + token.length();
        return valid;
    }

    private boolean validLoginLength(byte[] payload)
    {
        boolean valid = false;
        if (payload != null && payload.length > Byte.BYTES)
        {
            int nameLength = Byte.toUnsignedInt(payload[0]);
            int passwordBytes = payload.length - Byte.BYTES - nameLength;
            valid = nameLength >= MIN_USERNAME_LENGTH && nameLength <= MAX_USERNAME_LENGTH
                && passwordBytes > 0 && passwordBytes <= MAX_PASSWORD_LENGTH * Character.BYTES
                && passwordBytes % Character.BYTES == 0;
        }
        return valid;
    }

    private boolean validUsername(String username)
    {
        boolean valid = username != null && username.length() >= MIN_USERNAME_LENGTH
            && username.length() <= MAX_USERNAME_LENGTH && USERNAME_FORMAT.matcher(username).matches();
        return valid;
    }

    private boolean validToken(String token)
    {
        boolean valid = token != null && token.length() <= MAX_TOKEN_LENGTH && TOKEN_FORMAT.matcher(token).matches();
        return valid;
    }
}
