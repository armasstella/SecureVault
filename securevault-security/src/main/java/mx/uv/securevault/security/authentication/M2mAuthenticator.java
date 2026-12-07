package mx.uv.securevault.security.authentication;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;
import java.util.logging.Logger;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.HmacSha256;

public final class M2mAuthenticator
{
    private static final byte[] PREFIX = "SV-M2M-1:securevault-proxy".getBytes(StandardCharsets.US_ASCII);
    private static final int NONCE_BYTES = 16;
    private static final int MAC_BYTES = 32;
    private static final int KEY_BYTES = 32;
    private static final int HEADER_BYTES = PREFIX.length + Long.BYTES + NONCE_BYTES;
    private static final String SEAL_ERROR = "No fue posible autenticar el mensaje M2M.";
    private static final String OPEN_ERROR = "No fue posible verificar el mensaje M2M.";
    private static final Logger LOGGER = Logger.getLogger(M2mAuthenticator.class.getName());
    private final HmacSha256 hmac = new HmacSha256();
    private final int maxMessageBytes;

    public M2mAuthenticator(int maxMessageBytes)
    {
        this.maxMessageBytes = maxMessageBytes;
    }

    public Optional<byte[]> seal(byte[] message, byte[] key) throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();
        if (message != null && message.length > 0 && message.length <= maxMessageBytes && isValidKey(key))
        {
            byte[] body = null;
            byte[] mac = null;
            try
            {
                body = createBody(message);
                Optional<byte[]> generated = hmac.generate(body, key);
                if (generated.isPresent())
                {
                    mac = generated.get();
                    ByteBuffer packet = ByteBuffer.allocate(body.length + MAC_BYTES);
                    packet.put(body);
                    packet.put(mac);
                    result = Optional.of(packet.array());
                }
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe(SEAL_ERROR);
                throw new CryptographyException(SEAL_ERROR, exception);
            }
            catch (ProviderException exception)
            {
                LOGGER.severe(SEAL_ERROR);
                throw new CryptographyException(SEAL_ERROR, exception);
            }
            finally
            {
                if (body != null)
                {
                    Arrays.fill(body, (byte) 0);
                }
                if (mac != null)
                {
                    Arrays.fill(mac, (byte) 0);
                }
            }
        }

        return result;
    }

    public Optional<byte[]> open(byte[] packet, byte[] key, ReplayWindow replayWindow)
        throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();
        if (isValidPacket(packet) && isValidKey(key) && replayWindow != null)
        {
            int bodyLength = packet.length - MAC_BYTES;
            byte[] body = Arrays.copyOf(packet, bodyLength);
            byte[] mac = Arrays.copyOfRange(packet, bodyLength, packet.length);
            try
            {
                if (hmac.verify(body, key, mac) && acceptHeader(body, replayWindow))
                {
                    byte[] message = Arrays.copyOfRange(body, HEADER_BYTES, body.length);
                    result = Optional.of(message);
                }
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe(OPEN_ERROR);
                throw new CryptographyException(OPEN_ERROR, exception);
            }
            catch (ProviderException exception)
            {
                LOGGER.severe(OPEN_ERROR);
                throw new CryptographyException(OPEN_ERROR, exception);
            }
            finally
            {
                Arrays.fill(body, (byte) 0);
                Arrays.fill(mac, (byte) 0);
            }
        }

        return result;
    }

    private byte[] createBody(byte[] message)
    {
        byte[] nonce = new byte[NONCE_BYTES];
        SecureRandom random = new SecureRandom();
        random.nextBytes(nonce);
        ByteBuffer buffer = ByteBuffer.allocate(HEADER_BYTES + message.length);
        buffer.put(PREFIX);
        buffer.putLong(System.currentTimeMillis());
        buffer.put(nonce);
        buffer.put(message);
        byte[] body = buffer.array();

        return body;
    }

    private boolean acceptHeader(byte[] body, ReplayWindow replayWindow)
    {
        ByteBuffer buffer = ByteBuffer.wrap(body);
        byte[] prefix = new byte[PREFIX.length];
        buffer.get(prefix);
        long timestamp = buffer.getLong();
        UUID nonce = new UUID(buffer.getLong(), buffer.getLong());
        boolean accepted = Arrays.equals(prefix, PREFIX) && replayWindow.accept(nonce, timestamp);

        return accepted;
    }

    private boolean isValidPacket(byte[] packet)
    {
        boolean valid = packet != null && packet.length > HEADER_BYTES + MAC_BYTES
            && packet.length - HEADER_BYTES - MAC_BYTES <= maxMessageBytes;

        return valid;
    }

    private boolean isValidKey(byte[] key)
    {
        boolean valid = key != null && key.length == KEY_BYTES;

        return valid;
    }
}
