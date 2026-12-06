package mx.uv.securevault.contracts.communication;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Optional;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.contracts.exceptions.CommunicationException;

public final class TlsFrameChannel
{
    private final FrameCodec frameCodec = new FrameCodec();

    public Optional<byte[]> receive(SSLSocket socket) throws IOException, CommunicationException
    {
        DataInputStream input = new DataInputStream(socket.getInputStream());
        Optional<byte[]> frame = frameCodec.read(input);

        return frame;
    }

    public boolean send(SSLSocket socket, byte[] frame) throws IOException, CommunicationException
    {
        DataOutputStream output = new DataOutputStream(socket.getOutputStream());
        boolean sent = frameCodec.write(output, frame);

        return sent;
    }

    public Optional<byte[]> exchange(SSLSocket socket, byte[] frame) throws IOException, CommunicationException
    {
        Optional<byte[]> response = Optional.empty();

        if (send(socket, frame))
        {
            response = receive(socket);
        }

        return response;
    }
}
