package mx.uv.securevault.contracts.protocol;

import java.nio.charset.StandardCharsets;

public final class PingProtocol
{
    private static final String REQUEST_CONTEXT = "SecureVault/v1/client-to-proxy";

    private final MessageCodec messageCodec = new MessageCodec();

    public byte[] createRequest()
    {
        byte[] request = messageCodec.encodeRequest(RequestType.PING, new byte[0]);

        return request;
    }

    public byte[] createResponse()
    {
        byte[] response = messageCodec.encodeResponse(ResultCode.SUCCESS, new byte[0]);

        return response;
    }

    public boolean isRequest(byte[] data)
    {
        boolean valid = false;
        ProtocolMessage<RequestType> message = messageCodec.decodeRequest(data);

        if (message != null)
        {
            valid = message.getCode() == RequestType.PING && message.getPayload().length == 0;
            message.clearPayload();
        }

        return valid;
    }

    public boolean isResponse(byte[] data)
    {
        boolean valid = false;
        ProtocolMessage<ResultCode> message = messageCodec.decodeResponse(data);

        if (message != null)
        {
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
