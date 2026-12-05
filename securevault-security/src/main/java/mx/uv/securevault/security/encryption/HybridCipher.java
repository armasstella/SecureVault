package mx.uv.securevault.security.encryption;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Optional;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class HybridCipher
{
    private static final int ENCRYPTED_KEY_LENGTH = 256;
    private static final int AES_PACKET_OVERHEAD = 28;
    private static final int PACKET_OVERHEAD = ENCRYPTED_KEY_LENGTH + AES_PACKET_OVERHEAD;

    private final AesGcmCipher aesCipher = new AesGcmCipher();
    private final RsaOaepCipher rsaCipher = new RsaOaepCipher();

    public Optional<byte[]> encrypt(byte[] plaintext, PublicKey publicKey, byte[] associatedData)
        throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();

        if (plaintext != null && publicKey != null && associatedData != null
            && plaintext.length <= Integer.MAX_VALUE - PACKET_OVERHEAD)
        {
            byte[] aesKey = aesCipher.generateKey();

            try
            {
                Optional<byte[]> encryptedKey = rsaCipher.encryptKey(aesKey, publicKey);

                if (encryptedKey.isPresent())
                {
                    Optional<byte[]> encryptedData = aesCipher.encrypt(plaintext, aesKey, associatedData);

                    if (encryptedData.isPresent())
                    {
                        result = Optional.of(assemblePacket(encryptedKey.get(), encryptedData.get()));
                    }
                }
            }
            catch (CryptographyException exception)
            {
                throw new CryptographyException("No fue posible completar el cifrado híbrido.", exception);
            }
            finally
            {
                Arrays.fill(aesKey, (byte) 0);
            }
        }

        return result;
    }

    public Optional<byte[]> decrypt(byte[] packet, PrivateKey privateKey, byte[] associatedData)
        throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();

        if (packet != null && packet.length >= PACKET_OVERHEAD && privateKey != null && associatedData != null)
        {
            byte[] encryptedKey = Arrays.copyOf(packet, ENCRYPTED_KEY_LENGTH);
            Optional<byte[]> recoveredKey = rsaCipher.decryptKey(encryptedKey, privateKey);

            if (recoveredKey.isPresent())
            {
                result = decryptWithKey(packet, recoveredKey.get(), associatedData);
            }
        }

        return result;
    }

    private byte[] assemblePacket(byte[] encryptedKey, byte[] encryptedData)
    {
        byte[] packet = new byte[encryptedKey.length + encryptedData.length];
        System.arraycopy(encryptedKey, 0, packet, 0, encryptedKey.length);
        System.arraycopy(encryptedData, 0, packet, encryptedKey.length, encryptedData.length);
        return packet;
    }

    private Optional<byte[]> decryptWithKey(byte[] packet, byte[] aesKey, byte[] associatedData)
        throws CryptographyException
    {
        Optional<byte[]> result;

        try
        {
            byte[] encryptedData = Arrays.copyOfRange(packet, ENCRYPTED_KEY_LENGTH, packet.length);
            result = aesCipher.decrypt(encryptedData, aesKey, associatedData);
        }
        catch (CryptographyException exception)
        {
            throw new CryptographyException("No fue posible completar el descifrado híbrido.", exception);
        }
        finally
        {
            Arrays.fill(aesKey, (byte) 0);
        }

        return result;
    }
}
