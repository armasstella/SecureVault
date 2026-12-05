package mx.uv.securevault.security.signature;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class RsaDigitalSignature
{
    private static final String ALGORITHM = "SHA256withRSA";
    private static final int RSA_KEY_BITS = 2048;
    private static final int SIGNATURE_LENGTH = RSA_KEY_BITS / Byte.SIZE;
    private static final String SIGN_ERROR = "No fue posible generar la firma digital.";
    private static final String VERIFY_ERROR = "No fue posible verificar la firma digital.";
    private static final Logger LOGGER = Logger.getLogger(RsaDigitalSignature.class.getName());

    public Optional<byte[]> sign(byte[] data, PrivateKey privateKey) throws CryptographyException
    {
        Optional<byte[]> result = Optional.empty();

        if (data != null && isValidPrivateKey(privateKey))
        {
            byte[] signature = signData(data, privateKey);

            if (signature.length != SIGNATURE_LENGTH)
            {
                LOGGER.severe("SHA256withRSA produjo una firma de longitud inesperada.");
                throw new CryptographyException(SIGN_ERROR);
            }

            result = Optional.of(signature);
        }

        return result;
    }

    public boolean verify(byte[] data, byte[] signature, PublicKey publicKey)
        throws CryptographyException
    {
        boolean valid = false;

        if (data != null && isValidPublicKey(publicKey) && isValidSignature(signature, publicKey))
        {
            valid = verifyData(data, signature, publicKey);
        }

        return valid;
    }

    private boolean isValidPrivateKey(PrivateKey privateKey)
    {
        return privateKey instanceof RSAPrivateKey
            && ((RSAPrivateKey) privateKey).getModulus().bitLength() == RSA_KEY_BITS;
    }

    private boolean isValidPublicKey(PublicKey publicKey)
    {
        return publicKey instanceof RSAPublicKey
            && ((RSAPublicKey) publicKey).getModulus().bitLength() == RSA_KEY_BITS;
    }

    private boolean isValidSignature(byte[] signature, PublicKey publicKey)
    {
        boolean valid = false;

        if (signature != null && signature.length == SIGNATURE_LENGTH)
        {
            BigInteger signatureValue = new BigInteger(1, signature);
            BigInteger modulus = ((RSAPublicKey) publicKey).getModulus();
            valid = signatureValue.signum() > 0 && signatureValue.compareTo(modulus) < 0;
        }

        return valid;
    }

    private byte[] signData(byte[] data, PrivateKey privateKey) throws CryptographyException
    {
        byte[] signedData;

        try
        {
            Signature signer = Signature.getInstance(ALGORITHM);
            signer.initSign(privateKey);
            signer.update(data);
            signedData = signer.sign();
        }
        catch (NoSuchAlgorithmException exception)
        {
            LOGGER.log(Level.SEVERE, "El algoritmo SHA256withRSA no está disponible para firmar.", exception);
            throw new CryptographyException(SIGN_ERROR, exception);
        }
        catch (InvalidKeyException exception)
        {
            LOGGER.log(Level.SEVERE, "SHA256withRSA rechazó la llave privada de firma. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(SIGN_ERROR, exception);
        }
        catch (SignatureException exception)
        {
            LOGGER.log(Level.SEVERE, "Falló la generación de la firma SHA256withRSA. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(SIGN_ERROR, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor criptográfico falló al generar la firma digital. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(SIGN_ERROR, exception);
        }

        return signedData;
    }

    private boolean verifyData(byte[] data, byte[] signature, PublicKey publicKey)
        throws CryptographyException
    {
        boolean valid;

        try
        {
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(publicKey);
            verifier.update(data);
            valid = verifier.verify(signature);
        }
        catch (NoSuchAlgorithmException exception)
        {
            LOGGER.log(Level.SEVERE, "El algoritmo SHA256withRSA no está disponible para verificar.", exception);
            throw new CryptographyException(VERIFY_ERROR, exception);
        }
        catch (InvalidKeyException exception)
        {
            LOGGER.log(Level.SEVERE, "SHA256withRSA rechazó la llave pública de verificación. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(VERIFY_ERROR, exception);
        }
        catch (SignatureException exception)
        {
            LOGGER.log(Level.SEVERE, "No se pudo completar la verificación SHA256withRSA. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(VERIFY_ERROR, exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor criptográfico falló al verificar la firma digital. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException(VERIFY_ERROR, exception);
        }

        return valid;
    }
}
