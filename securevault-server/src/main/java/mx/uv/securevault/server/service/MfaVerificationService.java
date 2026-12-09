package mx.uv.securevault.server.service;

import java.security.GeneralSecurityException;
import java.security.ProviderException;
import java.time.Instant;
import java.util.Arrays;
import java.util.logging.Logger;
import mx.uv.securevault.dataaccess.repository.MfaRepository;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.security.authentication.MfaSecretCipher;
import mx.uv.securevault.security.authentication.TotpVerifier;

public final class MfaVerificationService
{
    private static final Logger LOGGER = Logger.getLogger(MfaVerificationService.class.getName());
    private final MfaRepository repository;
    private final MfaSecretCipher secretCipher;
    private final TotpVerifier verifier = new TotpVerifier();

    public MfaVerificationService(MfaRepository repository, MfaSecretCipher secretCipher)
    {
        this.repository = repository;
        this.secretCipher = secretCipher;
    }

    public MfaVerification verify(UserIdentity identity, ReadOnceSecret submittedCode)
    {
        MfaVerification verification = MfaVerification.REJECTED;
        char[] code = submittedCode.readOnce();
        byte[] encryptedSecret = null;
        byte[] secret = null;
        try
        {
            if (identity != null && verifier.isValidCode(code))
            {
                encryptedSecret = repository.findEncryptedSecret(identity);
                if (encryptedSecret != null)
                {
                    secret = secretCipher.decrypt(identity.getId(), encryptedSecret);
                    if (secret == null)
                    {
                        LOGGER.severe("El secreto MFA almacenado no pudo autenticarse.");
                        verification = MfaVerification.ERROR;
                    }
                    else
                    {
                        long step = verifier.matchStep(secret, code, Instant.now().getEpochSecond());
                        if (step != TotpVerifier.NO_MATCH && repository.consumeStep(identity, step, encryptedSecret))
                        {
                            verification = MfaVerification.VERIFIED;
                        }
                    }
                }
            }
        }
        catch (PersistenceException exception)
        {
            verification = MfaVerification.ERROR;
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe("No fue posible verificar el código MFA. Tipo: "
                + exception.getClass().getSimpleName());
            verification = MfaVerification.ERROR;
        }
        catch (ProviderException exception)
        {
            LOGGER.severe("El proveedor criptográfico no pudo verificar el código MFA.");
            verification = MfaVerification.ERROR;
        }
        finally
        {
            Arrays.fill(code, '\0');
            if (secret != null)
            {
                Arrays.fill(secret, (byte) 0);
            }
            if (encryptedSecret != null)
            {
                Arrays.fill(encryptedSecret, (byte) 0);
            }
        }

        return verification;
    }
}
