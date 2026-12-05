package mx.uv.securevault.contracts.communication;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;
import mx.uv.securevault.contracts.exceptions.CommunicationException;
import mx.uv.securevault.contracts.protocol.ProtocolLimits;

public final class FrameCodec
{
    private static final String READ_ERROR = "No fue posible recibir la trama.";
    private static final String WRITE_ERROR = "No fue posible enviar la trama.";
    private static final Logger LOGGER = Logger.getLogger(FrameCodec.class.getName());

    public Optional<byte[]> read(DataInputStream input) throws CommunicationException
    {
        Optional<byte[]> result = Optional.empty();
        byte[] frame = null;

        if (input != null)
        {
            try
            {
                int length = input.readInt();

                if (isValidLength(length))
                {
                    frame = new byte[length];
                    input.readFully(frame);
                    result = Optional.of(frame);
                }
                else
                {
                    LOGGER.warning("Trama rechazada: longitud fuera del límite permitido.");
                }
            }
            catch (EOFException exception)
            {
                LOGGER.warning("Trama no recibida: conexión cerrada o mensaje incompleto.");
            }
            catch (SocketTimeoutException exception)
            {
                LOGGER.warning("Se agotó el tiempo de espera al recibir la trama.");
                throw new CommunicationException(READ_ERROR, exception);
            }
            catch (SSLException exception)
            {
                LOGGER.log(Level.SEVERE, "Falló la lectura TLS. Tipo: {0}", exception.getClass().getSimpleName());
                throw new CommunicationException(READ_ERROR, exception);
            }
            catch (SocketException exception)
            {
                LOGGER.log(Level.WARNING, "Falló el socket durante la lectura. Tipo: {0}", exception.getClass().getSimpleName());
                throw new CommunicationException(READ_ERROR, exception);
            }
            catch (IOException exception)
            {
                LOGGER.log(Level.SEVERE, "Falló la lectura de la trama. Tipo: {0}", exception.getClass().getSimpleName());
                throw new CommunicationException(READ_ERROR, exception);
            }
            finally
            {
                if (frame != null && !result.isPresent())
                {
                    Arrays.fill(frame, (byte) 0);
                }
            }
        }

        return result;
    }

    public boolean write(DataOutputStream output, byte[] frame) throws CommunicationException
    {
        boolean result = false;

        if (output != null && frame != null && isValidLength(frame.length))
        {
            try
            {
                output.writeInt(frame.length);
                output.write(frame);
                output.flush();
                result = true;
            }
            catch (SocketTimeoutException exception)
            {
                LOGGER.warning("Se agotó el tiempo de espera al enviar la trama.");
                throw new CommunicationException(WRITE_ERROR, exception);
            }
            catch (SSLException exception)
            {
                LOGGER.log(Level.SEVERE, "Falló la escritura TLS. Tipo: {0}", exception.getClass().getSimpleName());
                throw new CommunicationException(WRITE_ERROR, exception);
            }
            catch (SocketException exception)
            {
                LOGGER.log(Level.WARNING, "Falló el socket durante la escritura. Tipo: {0}", exception.getClass().getSimpleName());
                throw new CommunicationException(WRITE_ERROR, exception);
            }
            catch (IOException exception)
            {
                LOGGER.log(Level.SEVERE, "Falló la escritura de la trama. Tipo: {0}", exception.getClass().getSimpleName());
                throw new CommunicationException(WRITE_ERROR, exception);
            }
        }

        return result;
    }

    private boolean isValidLength(int length)
    {
        boolean validLength = length > 0 && length <= ProtocolLimits.MAX_FRAME_BYTES;

        return validLength;
    }
}
