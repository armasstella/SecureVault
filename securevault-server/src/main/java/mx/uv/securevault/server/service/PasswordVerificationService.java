package mx.uv.securevault.server.service;

import java.util.Arrays;
import mx.uv.securevault.domain.authentication.UserCredentials;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.domain.primitives.Username;
import mx.uv.securevault.domain.repository.IUserRepository;
import mx.uv.securevault.security.authentication.PasswordHasher;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class PasswordVerificationService
{
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final String TIMING_PROTECTION_HASH =
        "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$"
            + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private final IUserRepository userRepository;
    private final PasswordHasher passwordHasher;

    public PasswordVerificationService(IUserRepository userRepository, PasswordHasher passwordHasher)
    {
        this.userRepository = userRepository;
        this.passwordHasher = passwordHasher;
    }

    public PasswordVerification verify(String username, ReadOnceSecret secret)
    {
        PasswordVerification verification = PasswordVerification.rejected();
        char[] password = secret.readOnce();
        try
        {
            Username validatedUsername = Username.create(username);
            if (validatedUsername != null && password.length > 0 && password.length <= MAX_PASSWORD_LENGTH)
            {
                UserCredentials credentials = userRepository.findByUsername(validatedUsername);
                if (credentials != null && credentials.isActive())
                {
                    if (passwordHasher.verify(password, credentials.getPasswordHash()))
                    {
                        verification = PasswordVerification.verified(credentials.getIdentity());
                    }
                }
                else
                {
                    passwordHasher.verify(password, TIMING_PROTECTION_HASH);
                }
            }
        }
        catch (PersistenceException exception)
        {
            verification = PasswordVerification.failed();
        }
        catch (CryptographyException exception)
        {
            verification = PasswordVerification.failed();
        }
        finally
        {
            Arrays.fill(password, '\0');
        }

        return verification;
    }
}
