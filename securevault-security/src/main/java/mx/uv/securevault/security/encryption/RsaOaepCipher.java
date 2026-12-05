package mx.uv.securevault.security.encryption;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class RsaOaepCipher
{
    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final int RSA_KEY_BITS = 2048;
    private static final int ENCRYPTED_KEY_LENGTH = RSA_KEY_BITS / Byte.SIZE;
    private static final int AES_KEY_LENGTH = 16;
    private static final String ERROR_MESSAGE = "No fue posible completar la operación RSA.";
    private static final Logger LOGGER = Logger.getLogger(RsaOaepCipher.class.getName());

    public Optional<byte[]> encryptKey(byte[] aesKey, PublicKey publicKey) throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();

        if (aesKey != null && aesKey.length == AES_KEY_LENGTH && isValidPublicKey(publicKey))
        {
            Cipher cipher = initializeCipher(Cipher.ENCRYPT_MODE, publicKey);
            byte[] encryptedKey = encryptData(cipher, aesKey);

            if (encryptedKey.length != ENCRYPTED_KEY_LENGTH)
            {
                LOGGER.severe("RSA-OAEP produjo una longitud de cifrado inesperada.");
                throw new CryptographyException(ERROR_MESSAGE);
            }

            result = Optional.of(encryptedKey);
        }

        return result;
    }

    public Optional<byte[]> decryptKey(byte[] encryptedKey, PrivateKey privateKey) throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();

        if (encryptedKey != null && encryptedKey.length == ENCRYPTED_KEY_LENGTH
            && isValidPrivateKey(privateKey))
        {
            Cipher cipher = initializeCipher(Cipher.DECRYPT_MODE, privateKey);
            result = decryptData(cipher, encryptedKey);
        }

        return result;
    }

    private boolean isValidPublicKey(PublicKey publicKey)
    {
        return publicKey instanceof RSAPublicKey
            && ((RSAPublicKey) publicKey).getModulus().bitLength() == RSA_KEY_BITS;
    }

    private boolean isValidPrivateKey(PrivateKey privateKey)
    {
        return privateKey instanceof RSAPrivateKey
            && ((RSAPrivateKey) privateKey).getModulus().bitLength() == RSA_KEY_BITS;
    }

    private Cipher initializeCipher(int mode, Key key) throws CryptographyException
    {
        Cipher cipher;

        try
        {
            cipher = Cipher.getInstance(TRANSFORMATION);
            OAEPParameterSpec parameters = new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
            cipher.init(mode, key, parameters);
        }
        catch (NoSuchAlgorithmException exception)
        {
            LOGGER.log(Level.SEVERE, "El algoritmo RSA-OAEP no está disponible.", exception);
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (NoSuchPaddingException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor no admite el padding OAEP de RSA.", exception);
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (InvalidKeyException exception)
        {
            LOGGER.log(Level.SEVERE, "RSA-OAEP rechazó la llave criptográfica. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (InvalidAlgorithmParameterException exception)
        {
            LOGGER.log(Level.SEVERE, "RSA-OAEP rechazó los parámetros de inicialización. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor falló al inicializar RSA-OAEP. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }

        return cipher;
    }

    private byte[] encryptData(Cipher cipher, byte[] aesKey) throws CryptographyException
    {
        byte[] encryptedKey;

        try
        {
            encryptedKey = cipher.doFinal(aesKey);
        }
        catch (IllegalBlockSizeException exception)
        {
            LOGGER.log(Level.SEVERE, "RSA-OAEP rechazó el tamaño de la llave AES durante el cifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (BadPaddingException exception)
        {
            LOGGER.log(Level.SEVERE, "RSA-OAEP presentó un fallo inesperado de padding durante el cifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (IllegalStateException exception)
        {
            LOGGER.log(Level.SEVERE, "RSA-OAEP presentó un estado inválido durante el cifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor falló durante el cifrado RSA-OAEP. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }

        return encryptedKey;
    }

    private Optional<byte[]> decryptData(Cipher cipher, byte[] encryptedKey) throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();

        try
        {
            byte[] aesKey = cipher.doFinal(encryptedKey);

            if (aesKey.length == AES_KEY_LENGTH)
            {
                result = Optional.of(aesKey);
            }
            else
            {
                Arrays.fill(aesKey, (byte) 0);
                LOGGER.warning("Descifrado RSA-OAEP rechazado: llave cifrada inválida.");
            }
        }
        catch (BadPaddingException exception)
        {
            LOGGER.warning("Descifrado RSA-OAEP rechazado: llave cifrada inválida.");
        }
        catch (IllegalBlockSizeException exception)
        {
            LOGGER.warning("Descifrado RSA-OAEP rechazado: llave cifrada inválida.");
        }
        catch (IllegalStateException exception)
        {
            LOGGER.log(Level.SEVERE, "RSA-OAEP presentó un estado inválido durante el descifrado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor falló durante el descifrado RSA-OAEP. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(ERROR_MESSAGE, exception);
        }

        return result;
    }
}
