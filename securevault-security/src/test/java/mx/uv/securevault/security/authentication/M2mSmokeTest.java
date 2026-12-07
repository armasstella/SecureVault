package mx.uv.securevault.security.authentication;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.HmacSha256;

public final class M2mSmokeTest
{
    private static final int KEY_BYTES = 32;
    private static final int MAC_BYTES = 32;
    private static final int MAX_MESSAGE_BYTES = 1024;
    private static final int TIMESTAMP_OFFSET = "SV-M2M-1:securevault-proxy".getBytes(StandardCharsets.US_ASCII).length;
    private static final Logger LOGGER = Logger.getLogger(M2mSmokeTest.class.getName());
    private final M2mAuthenticator authenticator = new M2mAuthenticator(MAX_MESSAGE_BYTES);
    private final HmacSha256 hmac = new HmacSha256();

    public static void main(String[] args)
    {
        M2mSmokeTest test = new M2mSmokeTest();
        boolean success = test.run();

        if (success)
        {
            System.out.println("PASS: autenticación M2M, manipulación, PSK incorrecta, identidad, vigencia y replay.");
        }
        else
        {
            System.exit(1);
        }
    }

    private boolean run()
    {
        byte[] key = new byte[KEY_BYTES];
        Arrays.fill(key, (byte) 7);
        byte[] message = new byte[] {1, 2, 3};
        boolean success = false;
        try
        {
            Optional<byte[]> sealed = authenticator.seal(message, key);
            if (sealed.isPresent())
            {
                byte[] packet = sealed.get();
                success = testInvalidPackets(packet, key) && testReplay(packet, key, message);
            }
        }
        catch (CryptographyException exception)
        {
            LOGGER.severe("No fue posible completar la comprobación M2M.");
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe("No fue posible generar el HMAC de la comprobación M2M.");
        }
        finally
        {
            Arrays.fill(key, (byte) 0);
        }

        return success;
    }

    private boolean testReplay(byte[] packet, byte[] key, byte[] message) throws CryptographyException
    {
        ReplayWindow window = new ReplayWindow();
        Optional<byte[]> opened = authenticator.open(packet, key, window);
        boolean success = opened.isPresent() && Arrays.equals(message, opened.get())
            && !authenticator.open(packet, key, window).isPresent();
        Optional<byte[]> fresh = authenticator.seal(message, key);
        success = success && fresh.isPresent() && authenticator.open(fresh.get(), key, window).isPresent();

        return success;
    }

    private boolean testInvalidPackets(byte[] packet, byte[] key)
        throws CryptographyException, GeneralSecurityException
    {
        byte[] wrongKey = new byte[KEY_BYTES];
        byte[] altered = packet.clone();
        altered[altered.length - MAC_BYTES - 1] ^= 1;
        ReplayWindow window = new ReplayWindow();
        boolean success = !authenticator.open(packet, wrongKey, window).isPresent()
            && !authenticator.open(altered, key, window).isPresent()
            && !authenticator.open(new byte[3], key, window).isPresent();
        byte[] expired = packet.clone();
        ByteBuffer.wrap(expired).putLong(TIMESTAMP_OFFSET, System.currentTimeMillis() - 120000L);
        success = success && rejectResigned(expired, key, window);
        byte[] future = packet.clone();
        ByteBuffer.wrap(future).putLong(TIMESTAMP_OFFSET, System.currentTimeMillis() + 120000L);
        success = success && rejectResigned(future, key, window);
        byte[] wrongIdentity = packet.clone();
        wrongIdentity[TIMESTAMP_OFFSET - 1] ^= 1;
        success = success && rejectResigned(wrongIdentity, key, window);
        success = success && authenticator.open(packet, key, window).isPresent();

        return success;
    }

    private boolean rejectResigned(byte[] packet, byte[] key, ReplayWindow window)
        throws CryptographyException, GeneralSecurityException
    {
        int bodyLength = packet.length - MAC_BYTES;
        byte[] body = Arrays.copyOf(packet, bodyLength);
        Optional<byte[]> mac = hmac.generate(body, key);
        boolean rejected = false;
        if (mac.isPresent())
        {
            System.arraycopy(mac.get(), 0, packet, bodyLength, MAC_BYTES);
            rejected = !authenticator.open(packet, key, window).isPresent();
        }

        return rejected;
    }
}
