package mx.uv.securevault.contracts.protocol;

import java.nio.ByteBuffer;
import java.util.Arrays;

public final class DecisionProtocol
{
    public static final int ID_BYTES = 16;
    public static final int SIGNATURE_BYTES = 256;
    public static final int CODE_BYTES = 6;
    public static final int HEADER_BYTES = ID_BYTES + Long.BYTES + Byte.BYTES;
    private static final int APPROVED_CODE = 1;
    private static final int REJECTED_CODE = 2;
    private static final int BODY_BYTES = HEADER_BYTES + SIGNATURE_BYTES + CODE_BYTES;

    public byte[] encode(byte[] header, byte[] signature, char[] code)
    {
        byte[] payload = null;
        if (header != null && header.length == HEADER_BYTES && signature != null
            && signature.length == SIGNATURE_BYTES && validCode(code))
        {
            ByteBuffer buffer = ByteBuffer.allocate(BODY_BYTES).put(header).put(signature);
            for (char digit : code)
            {
                buffer.put((byte) digit);
            }
            payload = buffer.array();
        }
        return payload;
    }

    public byte[] header(byte[] id, long decidedAtMs, int status)
    {
        byte[] header = null;
        if (id != null && id.length == ID_BYTES && decidedAtMs > 0 && (status == APPROVED_CODE || status == REJECTED_CODE))
        {
            header = ByteBuffer.allocate(HEADER_BYTES).put(id).putLong(decidedAtMs)
                .put((byte) status).array();
        }
        return header;
    }

    public Request decode(byte[] payload, int offset)
    {
        Request request = null;
        if (payload != null && offset >= 0 && offset <= payload.length
            && payload.length - offset == BODY_BYTES)
        {
            ByteBuffer buffer = ByteBuffer.wrap(payload, offset, BODY_BYTES);
            byte[] header = new byte[HEADER_BYTES];
            byte[] signature = new byte[SIGNATURE_BYTES];
            char[] code = new char[CODE_BYTES];
            buffer.get(header).get(signature);
            for (int index = 0; index < code.length; index++)
            {
                code[index] = (char) Byte.toUnsignedInt(buffer.get());
            }
            if (validCode(code))
            {
                request = new Request(header, signature, code);
            }
            else
            {
                Arrays.fill(code, '\0');
            }
        }
        return request;
    }

    private boolean validCode(char[] code)
    {
        boolean valid = code != null && code.length == CODE_BYTES;
        for (int index = 0; valid && index < code.length; index++)
        {
            valid = code[index] >= '0' && code[index] <= '9';
        }
        return valid;
    }

    public static final class Request implements AutoCloseable
    {
        private final byte[] header;
        private final byte[] signature;
        private final char[] code;

        private Request(byte[] header, byte[] signature, char[] code)
        {
            this.header = header;
            this.signature = signature;
            this.code = code;
        }

        public byte[] getId()
        {
            byte[] id = Arrays.copyOf(header, ID_BYTES);
            return id;
        }

        public long getDecidedAtMs()
        {
            long date = ByteBuffer.wrap(header).getLong(ID_BYTES);
            return date;
        }

        public int getStatus()
        {
            int status = Byte.toUnsignedInt(header[HEADER_BYTES - 1]);
            return status;
        }

        public byte[] getSignature()
        {
            return signature;
        }

        public char[] getCode()
        {
            return code;
        }

        @Override
        public void close()
        {
            Arrays.fill(code, '\0');
            Arrays.fill(signature, (byte) 0);
        }
    }
}
