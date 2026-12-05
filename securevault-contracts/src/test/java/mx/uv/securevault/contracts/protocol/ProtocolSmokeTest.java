package mx.uv.securevault.contracts.protocol;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import mx.uv.securevault.contracts.communication.FrameCodec;
import mx.uv.securevault.contracts.exceptions.CommunicationException;

public final class ProtocolSmokeTest
{
    public static void main(String[] args) throws CommunicationException
    {
        checkMessages();
        checkInvalidMessages();
        checkFrames();
        checkInvalidFrames();
        checkTimeout();
        System.out.println("PASS: cinco grupos de comprobaciones del protocolo.");
    }

    private static void checkMessages()
    {
        MessageCodec codec = new MessageCodec();
        byte[] payload = new byte[] {0, 10, 13, (byte) 255};
        byte[] request = codec.encodeRequest(RequestType.LOGIN, payload).get();
        ProtocolMessage<RequestType> decoded = codec.decodeRequest(request).get();
        require(decoded.getCode() == RequestType.LOGIN && Arrays.equals(payload, decoded.getPayload()));
        decoded.clearPayload();
        require(Arrays.equals(new byte[payload.length], decoded.getPayload()));
        byte[] response = codec.encodeResponse(ResultCode.MFA_REQUIRED, payload).get();
        ProtocolMessage<ResultCode> result = codec.decodeResponse(response).get();
        require(result.getCode() == ResultCode.MFA_REQUIRED && !result.getCode().isSuccess());
        require(Arrays.equals(payload, result.getPayload()));
        require(ResultCode.SUCCESS.isSuccess());
        result.clearPayload();
    }

    private static void checkInvalidMessages()
    {
        MessageCodec codec = new MessageCodec();
        byte[] request = codec.encodeRequest(RequestType.PING, new byte[0]).get();
        require(codec.decodeRequest(request).isPresent());
        require(!codec.decodeResponse(request).isPresent());
        byte[] unknownVersion = Arrays.copyOf(request, request.length);
        unknownVersion[0] = 99;
        require(!codec.decodeRequest(unknownVersion).isPresent());
        byte[] unknownCode = Arrays.copyOf(request, request.length);
        unknownCode[2] = (byte) 255;
        require(!codec.decodeRequest(unknownCode).isPresent());
        require(!codec.decodeRequest(new byte[2]).isPresent());
        require(!codec.encodeRequest(RequestType.LOGIN, null).isPresent());
        require(!codec.encodeResponse(ResultCode.SUCCESS, new byte[ProtocolLimits.MAX_MESSAGE_BYTES]).isPresent());
    }

    private static void checkFrames() throws CommunicationException
    {
        FrameCodec codec = new FrameCodec();
        byte[] first = new byte[] {0, 10, 13, (byte) 255};
        byte[] second = new byte[] {42};
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        require(codec.write(output, first));
        require(codec.write(output, second));
        DataInputStream input = new DataInputStream(new FragmentedInputStream(bytes.toByteArray()));
        require(Arrays.equals(first, codec.read(input).get()));
        require(Arrays.equals(second, codec.read(input).get()));
    }

    private static void checkInvalidFrames() throws CommunicationException
    {
        FrameCodec codec = new FrameCodec();
        require(!codec.read(inputForLength(0)).isPresent());
        require(!codec.read(inputForLength(-1)).isPresent());
        require(!codec.read(inputForLength(ProtocolLimits.MAX_FRAME_BYTES + 1)).isPresent());
        require(!codec.read(inputForLength(3)).isPresent());
        require(!codec.read(new DataInputStream(new ByteArrayInputStream(new byte[] {0, 0}))).isPresent());
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        require(!codec.write(new DataOutputStream(bytes), new byte[0]));
        require(bytes.size() == 0);
    }

    private static void checkTimeout()
    {
        FrameCodec codec = new FrameCodec();
        boolean propagated = false;
        try
        {
            codec.read(new DataInputStream(new TimeoutInputStream()));
        }
        catch (CommunicationException exception)
        {
            propagated = exception.getCause() instanceof SocketTimeoutException;
        }
        require(propagated);
    }

    private static DataInputStream inputForLength(int length)
    {
        byte[] header = ByteBuffer.allocate(Integer.BYTES).putInt(length).array();
        DataInputStream input = new DataInputStream(new ByteArrayInputStream(header));

        return input;
    }

    private static void require(boolean condition)
    {
        if (!condition)
        {
            throw new AssertionError("Falló una comprobación del protocolo.");
        }
    }

    private static final class FragmentedInputStream extends ByteArrayInputStream
    {
        private FragmentedInputStream(byte[] data)
        {
            super(data);
        }

        @Override
        public synchronized int read(byte[] data, int offset, int length)
        {
            int bytesRead = super.read(data, offset, Math.min(length, 1));

            return bytesRead;
        }
    }

    private static final class TimeoutInputStream extends InputStream
    {
        @Override
        public int read() throws IOException
        {
            throw new SocketTimeoutException("Timeout simulado para la comprobación.");
        }
    }
}
