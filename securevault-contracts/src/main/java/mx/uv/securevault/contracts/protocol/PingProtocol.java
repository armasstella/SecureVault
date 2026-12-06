package mx.uv.securevault.contracts.protocol;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

public final class PingProtocol
{
    private static final String REQUEST_CONTEXT = "SecureVault/v1/client-to-proxy";

    private final MessageCodec messageCodec = new MessageCodec();

    public Optional<byte[]> createRequest()
    {
        Optional<byte[]> request = messageCodec.encodeRequest(RequestType.PING, new byte[0]);

        return request;
    }

    public Optional<byte[]> createResponse()
    {
        Optional<byte[]> response = messageCodec.encodeResponse(ResultCode.SUCCESS, new byte[0]);

        return response;
    }

    public boolean isRequest(byte[] data)
    {
        boolean valid = false;
        Optional<ProtocolMessage<RequestType>> decoded = messageCodec.decodeRequest(data);

        if (decoded.isPresent())
        {
            ProtocolMessage<RequestType> message = decoded.get();
            valid = message.getCode() == RequestType.PING && message.getPayload().length == 0;
            message.clearPayload();
        }

        return valid;
    }

    public boolean isResponse(byte[] data)
    {
        boolean valid = false;
        Optional<ProtocolMessage<ResultCode>> decoded = messageCodec.decodeResponse(data);

        if (decoded.isPresent())
        {
            ProtocolMessage<ResultCode> message = decoded.get();
            valid = message.getCode() == ResultCode.SUCCESS && message.getPayload().length == 0;
            message.clearPayload();
        }

        return valid;
    }

    public byte[] requestAssociatedData()
    {
        byte[] associatedData = REQUEST_CONTEXT.getBytes(StandardCharsets.US_ASCII);

        return associatedData;
    }
}
