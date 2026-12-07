package mx.uv.securevault.security.encryption;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class AesGcmCipher
{
    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_LENGTH = 16;
    private static final int IV_LENGTH = 12;
    private static final int TAG_LENGTH = 16;
    private static final int TAG_LENGTH_BITS = TAG_LENGTH * Byte.SIZE;
    private static final int OVERHEAD = IV_LENGTH + TAG_LENGTH;
    private static final String ERROR_MESSAGE = "No fue posible completar la operación de cifrado.";
    private static final Logger LOGGER = Logger.getLogger(AesGcmCipher.class.getName());

    public byte[] generateKey() throws GeneralSecurityException
    {
        KeyGenerator generator = KeyGenerator.getInstance(ALGORITHM);
        generator.init(KEY_LENGTH * Byte.SIZE);
        byte[] key = generator.generateKey().getEncoded();
        if (key == null || key.length != KEY_LENGTH)
        {
            if (key != null)
            {
                Arrays.fill(key, (byte) 0);
            }
            throw new GeneralSecurityException(ERROR_MESSAGE);
        }

        return key;
    }

    public Optional<byte[]> encrypt(byte[] plaintext, byte[] key, byte[] associatedData)
        throws GeneralSecurityException
    {
        Optional<byte[]> result = Optional.empty();

        if (isValidInput(plaintext, key, associatedData) && plaintext.length <= Integer.MAX_VALUE - OVERHEAD)
        {
            byte[] iv = generateRandomBytes(IV_LENGTH);
            Cipher cipher = initializeCipher(Cipher.ENCRYPT_MODE, key, iv);
            byte[] ciphertext = encryptData(cipher, plaintext, associatedData);

            if (ciphertext.length != plaintext.length + TAG_LENGTH)
            {
                throw new GeneralSecurityException(ERROR_MESSAGE);
            }

            byte[] packet = new byte[IV_LENGTH + ciphertext.length];
            System.arraycopy(iv, 0, packet, 0, IV_LENGTH);
            System.arraycopy(ciphertext, 0, packet, IV_LENGTH, ciphertext.length);
            result = Optional.of(packet);
        }

        return result;
    }

    public Optional<byte[]> decrypt(byte[] packet, byte[] key, byte[] associatedData)
        throws GeneralSecurityException
    {
        Optional<byte[]> result = Optional.empty();

        if (isValidInput(packet, key, associatedData) && packet.length >= OVERHEAD)
        {
            byte[] iv = Arrays.copyOf(packet, IV_LENGTH);
            Cipher cipher = initializeCipher(Cipher.DECRYPT_MODE, key, iv);
            result = decryptData(cipher, packet, associatedData);

            if (result.isPresent() && result.get().length != packet.length - OVERHEAD)
            {
                Arrays.fill(result.get(), (byte) 0);

                throw new GeneralSecurityException(ERROR_MESSAGE);
            }
        }

        return result;
    }

    private boolean isValidInput(byte[] data, byte[] key, byte[] associatedData)
    {
        boolean valid = data != null && key != null && key.length == KEY_LENGTH && associatedData != null;

        return valid;
    }

    private byte[] generateRandomBytes(int length)
    {
        byte[] randomBytes = new byte[length];

        SecureRandom random = new SecureRandom();
        random.nextBytes(randomBytes);

        return randomBytes;
    }

    private Cipher initializeCipher(int mode, byte[] key, byte[] iv) throws GeneralSecurityException
    {
        Cipher cipher;

        cipher = Cipher.getInstance(TRANSFORMATION);
        SecretKeySpec secretKey = new SecretKeySpec(key, ALGORITHM);
        GCMParameterSpec parameters = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
        cipher.init(mode, secretKey, parameters);

        return cipher;
    }

    private byte[] encryptData(Cipher cipher, byte[] plaintext, byte[] associatedData)
        throws GeneralSecurityException
    {
        byte[] ciphertext;

        cipher.updateAAD(associatedData);
        ciphertext = cipher.doFinal(plaintext);

        return ciphertext;
    }

    private Optional<byte[]> decryptData(Cipher cipher, byte[] packet, byte[] associatedData)
        throws GeneralSecurityException
    {
        Optional<byte[]> result = Optional.empty();

        try
        {
            cipher.updateAAD(associatedData);
            byte[] plaintext = cipher.doFinal(packet, IV_LENGTH, packet.length - IV_LENGTH);
            result = Optional.of(plaintext);
        }
        catch (AEADBadTagException exception)
        {
            LOGGER.warning("Descifrado AES-GCM rechazado: la etiqueta de autenticación no coincide.");
        }

        return result;
    }
}
