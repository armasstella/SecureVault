package mx.uv.securevault.security.encryption;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import mx.uv.securevault.security.exceptions.CryptographyException;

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

    public byte[] generateKey() throws CryptographyException
    {
        return generateRandomBytes(KEY_LENGTH, "la llave AES");
    }

    public Optional<byte[]> encrypt(byte[] plaintext, byte[] key, byte[] associatedData)
        throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();

        if (isValidInput(plaintext, key, associatedData) && plaintext.length <= Integer.MAX_VALUE - OVERHEAD)
        {
            byte[] iv = generateRandomBytes(IV_LENGTH, "el vector de inicialización AES-GCM");
            Cipher cipher = initializeCipher(Cipher.ENCRYPT_MODE, key, iv);
            byte[] ciphertext = encryptData(cipher, plaintext, associatedData);

            if (ciphertext.length != plaintext.length + TAG_LENGTH)
            {
                LOGGER.severe("AES-GCM produjo una longitud de cifrado inesperada.");
                throw new CryptographyException(ERROR_MESSAGE);
            }

            byte[] packet = new byte[IV_LENGTH + ciphertext.length];
            System.arraycopy(iv, 0, packet, 0, IV_LENGTH);
            System.arraycopy(ciphertext, 0, packet, IV_LENGTH, ciphertext.length);
            result = Optional.of(packet);
        }

        return result;
    }

    public Optional<byte[]> decrypt(byte[] packet, byte[] key, byte[] associatedData)
        throws CryptographyException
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
                LOGGER.severe("AES-GCM produjo una longitud de descifrado inesperada.");
                throw new CryptographyException(ERROR_MESSAGE);
            }
        }

        return result;
    }

    private boolean isValidInput(byte[] data, byte[] key, byte[] associatedData)
    {
        return data != null && key != null && key.length == KEY_LENGTH && associatedData != null;
    }

    private byte[] generateRandomBytes(int length, String purpose) throws CryptographyException
    {
        byte[] randomBytes = new byte[length];

        try
        {
            SecureRandom random = new SecureRandom();
            random.nextBytes(randomBytes);
        }
        catch (ProviderException exception)
        {
            Arrays.fill(randomBytes, (byte) 0);
            LOGGER.log(Level.SEVERE, "El proveedor aleatorio falló al generar " + purpose + ". Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }

        return randomBytes;
    }

    private Cipher initializeCipher(int mode, byte[] key, byte[] iv) throws CryptographyException
    {
        Cipher cipher;

        try
        {
            cipher = Cipher.getInstance(TRANSFORMATION);
            SecretKeySpec secretKey = new SecretKeySpec(key, ALGORITHM);
            GCMParameterSpec parameters = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
            cipher.init(mode, secretKey, parameters);
        }
        catch (NoSuchAlgorithmException exception)
        {
            LOGGER.log(Level.SEVERE, "El algoritmo AES-GCM no está disponible.", exception);
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (NoSuchPaddingException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor no admite la configuración NoPadding de AES-GCM.", exception);
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (InvalidKeyException exception)
        {
            LOGGER.log(Level.SEVERE, "AES-GCM rechazó la llave criptográfica. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (InvalidAlgorithmParameterException exception)
        {
            LOGGER.log(Level.SEVERE, "AES-GCM rechazó los parámetros de inicialización. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor criptográfico falló al inicializar AES-GCM. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }

        return cipher;
    }

    private byte[] encryptData(Cipher cipher, byte[] plaintext, byte[] associatedData)
        throws CryptographyException
    {
        byte[] ciphertext;

        try
        {
            cipher.updateAAD(associatedData);
            ciphertext = cipher.doFinal(plaintext);
        }
        catch (IllegalBlockSizeException exception)
        {
            LOGGER.log(Level.SEVERE, "AES-GCM rechazó el tamaño del bloque durante el cifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (BadPaddingException exception)
        {
            LOGGER.log(Level.SEVERE, "AES-GCM presentó un fallo inesperado de padding durante el cifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (IllegalStateException exception)
        {
            LOGGER.log(Level.SEVERE, "AES-GCM presentó un estado inválido durante el cifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor criptográfico falló durante el cifrado AES-GCM. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }

        return ciphertext;
    }

    private Optional<byte[]> decryptData(Cipher cipher, byte[] packet, byte[] associatedData)
        throws CryptographyException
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
        catch (BadPaddingException exception)
        {
            LOGGER.log(Level.SEVERE, "AES-GCM presentó un fallo de padding durante el descifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (IllegalBlockSizeException exception)
        {
            LOGGER.log(Level.SEVERE, "AES-GCM rechazó el tamaño del bloque durante el descifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (IllegalStateException exception)
        {
            LOGGER.log(Level.SEVERE, "AES-GCM presentó un estado inválido durante el descifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor criptográfico falló durante el descifrado AES-GCM. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }

        return result;
    }
}
