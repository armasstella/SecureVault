package mx.uv.securevault.contracts.protocol;

public final class ProtocolLimits
{
    public static final int MAX_DOCUMENT_BYTES = 5 * 1024 * 1024;
    public static final int MAX_FRAME_BYTES = 8 * 1024 * 1024;
    public static final int ENVELOPE_RESERVED_BYTES = 1024;
    public static final int MAX_MESSAGE_BYTES = MAX_FRAME_BYTES - ENVELOPE_RESERVED_BYTES;

    private ProtocolLimits()
    {
    }
}
