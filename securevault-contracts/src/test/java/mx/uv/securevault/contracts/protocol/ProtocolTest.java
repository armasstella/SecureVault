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
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProtocolTest
{
    @Test
    void messagesShouldPreserveCodeAndPayload()
    {
        MessageCodec codec = new MessageCodec();
        byte[] payload = new byte[] {0, 10, 13, (byte) 255};
        byte[] request = codec.encodeRequest(RequestType.LOGIN, payload);
        ProtocolMessage<RequestType> decoded = codec.decodeRequest(request);
        assertEquals(RequestType.LOGIN, decoded.getCode());
        assertArrayEquals(payload, decoded.getPayload());
        decoded.clearPayload();
        assertArrayEquals(new byte[payload.length], decoded.getPayload());
        byte[] response = codec.encodeResponse(ResultCode.MFA_REQUIRED, payload);
        ProtocolMessage<ResultCode> result = codec.decodeResponse(response);
        assertEquals(ResultCode.MFA_REQUIRED, result.getCode());
        assertFalse(result.getCode().isSuccess());
        assertArrayEquals(payload, result.getPayload());
        assertTrue(ResultCode.SUCCESS.isSuccess());
        result.clearPayload();
    }

    @Test
    void messagesShouldRejectInvalidHeadersAndPayloads()
    {
        MessageCodec codec = new MessageCodec();
        byte[] request = codec.encodeRequest(RequestType.PING, new byte[0]);
        assertNotNull(codec.decodeRequest(request));
        assertNull(codec.decodeResponse(request));
        byte[] unknownVersion = Arrays.copyOf(request, request.length);
        unknownVersion[0] = 99;
        assertNull(codec.decodeRequest(unknownVersion));
        byte[] unknownCode = Arrays.copyOf(request, request.length);
        unknownCode[2] = (byte) 255;
        assertNull(codec.decodeRequest(unknownCode));
        assertNull(codec.decodeRequest(new byte[2]));
        assertNull(codec.encodeRequest(RequestType.LOGIN, null));
        assertNull(codec.encodeResponse(ResultCode.SUCCESS, new byte[ProtocolLimits.MAX_MESSAGE_BYTES]));
    }

    @Test
    void framesShouldHandleFragmentedInput() throws CommunicationException
    {
        FrameCodec codec = new FrameCodec();
        byte[] first = new byte[] {0, 10, 13, (byte) 255};
        byte[] second = new byte[] {42};
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        assertTrue(codec.write(output, first));
        assertTrue(codec.write(output, second));
        DataInputStream input = new DataInputStream(new FragmentedInputStream(bytes.toByteArray()));
        assertArrayEquals(first, codec.read(input).get());
        assertArrayEquals(second, codec.read(input).get());
    }

    @Test
    void framesShouldRejectInvalidLengths() throws CommunicationException
    {
        FrameCodec codec = new FrameCodec();
        assertFalse(codec.read(inputForLength(0)).isPresent());
        assertFalse(codec.read(inputForLength(-1)).isPresent());
        assertFalse(codec.read(inputForLength(ProtocolLimits.MAX_FRAME_BYTES + 1)).isPresent());
        assertFalse(codec.read(inputForLength(3)).isPresent());
        assertFalse(codec.read(new DataInputStream(new ByteArrayInputStream(new byte[] {0, 0}))).isPresent());
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        assertFalse(codec.write(new DataOutputStream(bytes), new byte[0]));
        assertEquals(0, bytes.size());
    }

    @Test
    void readShouldPropagateTimeout()
    {
        FrameCodec codec = new FrameCodec();
        CommunicationException exception = assertThrows(CommunicationException.class,
            () -> codec.read(new DataInputStream(new TimeoutInputStream())));
        assertTrue(exception.getCause() instanceof SocketTimeoutException);
    }

    private static DataInputStream inputForLength(int length)
    {
        byte[] header = ByteBuffer.allocate(Integer.BYTES).putInt(length).array();
        DataInputStream input = new DataInputStream(new ByteArrayInputStream(header));

        return input;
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
