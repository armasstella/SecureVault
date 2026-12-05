package mx.uv.securevault.contracts.protocol;

import java.util.Arrays;

public final class ProtocolMessage<T extends Enum<T>>
{
    private final T code;
    private final byte[] payload;

    ProtocolMessage(T code, byte[] payload)
    {
        this.code = code;
        this.payload = payload;
    }

    public T getCode()
    {
        return code;
    }

    public byte[] getPayload()
    {
        return payload;
    }

    public void clearPayload()
    {
        Arrays.fill(payload, (byte) 0);
    }
}
