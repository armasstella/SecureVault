package mx.uv.securevault.security.authentication;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import mx.uv.securevault.security.encryption.AesGcmCipher;

public final class TotpSmokeTest
{
    public static void main(String[] args)
    {
        TotpSmokeTest test = new TotpSmokeTest();
        boolean success = false;
        try
        {
            test.verifyReferenceVectors();
            test.verifySecretProtection();
            success = true;
            System.out.println("PASS: vectores RFC 6238, formato, ventana temporal y protección AES-GCM del secreto MFA.");
        }
        catch (GeneralSecurityException exception)
        {
            System.err.println("FAIL: error criptográfico durante las pruebas MFA.");
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private void verifyReferenceVectors() throws GeneralSecurityException
    {
        byte[] secret = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        TotpVerifier verifier = new TotpVerifier();
        require(verifier.matchStep(secret, "287082".toCharArray(), 59L) == 1L, "RFC 6238: 59 s");
        require(verifier.matchStep(secret, "081804".toCharArray(), 1111111109L) == 37037036L,
            "RFC 6238: 1111111109 s");
        require(verifier.matchStep(secret, "050471".toCharArray(), 1111111111L) == 37037037L,
            "RFC 6238: 1111111111 s");
        require(verifier.matchStep(secret, "005924".toCharArray(), 1234567890L) == 41152263L,
            "RFC 6238: 1234567890 s");
        require(verifier.matchStep(secret, "279037".toCharArray(), 2000000000L) == 66666666L,
            "RFC 6238: 2000000000 s");
        require(verifier.matchStep(secret, "353130".toCharArray(), 20000000000L) == 666666666L,
            "RFC 6238: 20000000000 s");
        require(verifier.matchStep(secret, "287082".toCharArray(), 60L) == 1L, "Paso anterior");
        require(verifier.matchStep(secret, "287082".toCharArray(), 90L) == TotpVerifier.NO_MATCH, "Paso vencido");
        require(verifier.matchStep(secret, "28708x".toCharArray(), 59L) == TotpVerifier.NO_MATCH, "Formato inválido");
        require(verifier.matchStep(secret, "28708".toCharArray(), 59L) == TotpVerifier.NO_MATCH, "Longitud inválida");
        Arrays.fill(secret, (byte) 0);
    }

    private void verifySecretProtection() throws GeneralSecurityException
    {
        byte[] secret = new byte[TotpVerifier.SECRET_BYTES];
        byte[] key = new AesGcmCipher().generateKey();
        try (MfaSecretCipher cipher = new MfaSecretCipher(key))
        {
            byte[] encrypted = cipher.encrypt(1L, secret);
            require(encrypted != null && encrypted.length == 48, "Formato cifrado");
            byte[] recovered = cipher.decrypt(1L, encrypted);
            require(Arrays.equals(secret, recovered), "Recuperación del secreto");
            Arrays.fill(recovered, (byte) 0);
            require(cipher.decrypt(2L, encrypted) == null, "Secreto asociado a otro usuario");
            encrypted[encrypted.length - 1] ^= 1;
            require(cipher.decrypt(1L, encrypted) == null, "Alteración detectada");
        }
        catch (GeneralSecurityException exception)
        {
            throw new AssertionError("Falló la comprobación criptográfica.", exception);
        }
        require(Arrays.equals(key, new byte[key.length]), "Llave borrada al cerrar");
    }

    private void require(boolean condition, String message)
    {
        if (!condition)
        {
            throw new AssertionError(message);
        }
    }
}
