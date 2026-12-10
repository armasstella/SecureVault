package mx.uv.securevault.contracts.protocol;

import java.util.Arrays;

public final class MessageCodec
{
    private static final int VERSION = 1;
    private static final int REQUEST_KIND = 1;
    private static final int RESPONSE_KIND = 2;
    private static final int VERSION_OFFSET = 0;
    private static final int KIND_OFFSET = 1;
    private static final int CODE_OFFSET = 2;
    private static final int HEADER_LENGTH = 3;
    private static final int UNSIGNED_BYTE_MASK = 0xFF;

    public byte[] encodeRequest(RequestType type, byte[] payload)
    {
        byte[] encodedMessage = null;

        if (type != null)
        {
            encodedMessage = encode(REQUEST_KIND, type.getCode(), payload);
        }

        return encodedMessage;
    }

    public byte[] encodeResponse(ResultCode code, byte[] payload)
    {
        byte[] encodedMessage = null;

        if (code != null)
        {
            encodedMessage = encode(RESPONSE_KIND, code.getCode(), payload);
        }

        return encodedMessage;
    }

    public ProtocolMessage<RequestType> decodeRequest(byte[] message)
    {
        ProtocolMessage<RequestType> decodedMessage = null;

        if (hasValidHeader(message, REQUEST_KIND))
        {
            RequestType type = RequestType.fromCode(message[CODE_OFFSET] & UNSIGNED_BYTE_MASK);

            if (type != null)
            {
                decodedMessage = new ProtocolMessage<RequestType>(type, extractPayload(message));
            }
        }

        return decodedMessage;
    }

    public ProtocolMessage<ResultCode> decodeResponse(byte[] message)
    {
        ProtocolMessage<ResultCode> decodedMessage = null;

        if (hasValidHeader(message, RESPONSE_KIND))
        {
            ResultCode code = ResultCode.fromCode(message[CODE_OFFSET] & UNSIGNED_BYTE_MASK);

            if (code != null)
            {
                decodedMessage = new ProtocolMessage<ResultCode>(code, extractPayload(message));
            }
        }

        return decodedMessage;
    }

    private byte[] encode(int kind, int code, byte[] payload)
    {
        byte[] encodedMessage = null;

        if (payload != null && payload.length <= ProtocolLimits.MAX_MESSAGE_BYTES - HEADER_LENGTH)
        {
            byte[] message = new byte[HEADER_LENGTH + payload.length];
            message[VERSION_OFFSET] = (byte) VERSION;
            message[KIND_OFFSET] = (byte) kind;
            message[CODE_OFFSET] = (byte) code;
            System.arraycopy(payload, 0, message, HEADER_LENGTH, payload.length);
            encodedMessage = message;
        }

        return encodedMessage;
    }

    private boolean hasValidHeader(byte[] message, int kind)
    {
        boolean validHeader = message != null && message.length >= HEADER_LENGTH
            && message.length <= ProtocolLimits.MAX_MESSAGE_BYTES
            && message[VERSION_OFFSET] == VERSION && message[KIND_OFFSET] == kind;

        return validHeader;
    }

    private byte[] extractPayload(byte[] message)
    {
        byte[] payload = Arrays.copyOfRange(message, HEADER_LENGTH, message.length);

        return payload;
    }
}
