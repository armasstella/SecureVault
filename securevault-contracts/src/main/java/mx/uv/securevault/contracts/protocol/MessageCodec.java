package mx.uv.securevault.contracts.protocol;

import java.util.Arrays;
import java.util.Optional;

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

    public Optional<byte[]> encodeRequest(RequestType type, byte[] payload)
    {
        Optional<byte[]> result = Optional.empty();

        if (type != null)
        {
            result = encode(REQUEST_KIND, type.getWireCode(), payload);
        }

        return result;
    }

    public Optional<byte[]> encodeResponse(ResultCode code, byte[] payload)
    {
        Optional<byte[]> result = Optional.empty();

        if (code != null)
        {
            result = encode(RESPONSE_KIND, code.getWireCode(), payload);
        }

        return result;
    }

    public Optional<ProtocolMessage<RequestType>> decodeRequest(byte[] message)
    {
        Optional<ProtocolMessage<RequestType>> result = Optional.empty();

        if (hasValidHeader(message, REQUEST_KIND))
        {
            Optional<RequestType> type = RequestType.fromWireCode(message[CODE_OFFSET] & UNSIGNED_BYTE_MASK);

            if (type.isPresent())
            {
                result = Optional.of(new ProtocolMessage<RequestType>(type.get(), extractPayload(message)));
            }
        }

        return result;
    }

    public Optional<ProtocolMessage<ResultCode>> decodeResponse(byte[] message)
    {
        Optional<ProtocolMessage<ResultCode>> result = Optional.empty();

        if (hasValidHeader(message, RESPONSE_KIND))
        {
            Optional<ResultCode> code = ResultCode.fromWireCode(message[CODE_OFFSET] & UNSIGNED_BYTE_MASK);

            if (code.isPresent())
            {
                result = Optional.of(new ProtocolMessage<ResultCode>(code.get(), extractPayload(message)));
            }
        }

        return result;
    }

    private Optional<byte[]> encode(int kind, int code, byte[] payload)
    {
        Optional<byte[]> result = Optional.empty();

        if (payload != null && payload.length <= ProtocolLimits.MAX_MESSAGE_BYTES - HEADER_LENGTH)
        {
            byte[] message = new byte[HEADER_LENGTH + payload.length];
            message[VERSION_OFFSET] = (byte) VERSION;
            message[KIND_OFFSET] = (byte) kind;
            message[CODE_OFFSET] = (byte) code;
            System.arraycopy(payload, 0, message, HEADER_LENGTH, payload.length);
            result = Optional.of(message);
        }

        return result;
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
