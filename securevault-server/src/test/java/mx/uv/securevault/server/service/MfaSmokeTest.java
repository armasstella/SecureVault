package mx.uv.securevault.server.service;

import java.io.Console;
import java.io.IOError;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.util.Arrays;
import mx.uv.securevault.dataaccess.connection.DatabaseConfiguration;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.dataaccess.repository.MfaRepository;
import mx.uv.securevault.dataaccess.repository.UserRepository;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.security.authentication.MfaSecretCipher;
import mx.uv.securevault.security.authentication.PasswordHasher;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class MfaSmokeTest
{
    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();
        if (console != null && args.length == 2)
        {
            MfaSmokeTest test = new MfaSmokeTest();
            success = test.run(console, args);
        }
        else
        {
            System.err.println("Indica el almacén de confianza MySQL y el almacén de protección MFA.");
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private boolean run(Console console, String[] args)
    {
        boolean success = false;
        MySqlConnectionFactory configuredDatabase = new DatabaseConfiguration().read(console, args[0]);
        if (configuredDatabase != null)
        {
            try (MySqlConnectionFactory database = configuredDatabase;
                 MfaSecretCipher cipher = MfaSecretCipher.read(console, Paths.get(args[1])))
            {
                PasswordVerificationService passwords = new PasswordVerificationService(
                    new UserRepository(database), new PasswordHasher());
                String username = console.readLine("Usuario de SecureVault: ");
                PasswordVerification password = passwords.verify(username,
                    new ReadOnceSecret(console.readPassword("Contraseña de SecureVault: ")));
                if (password.getStatus() == PasswordVerification.Status.FIRST_FACTOR_VERIFIED)
                {
                    System.out.println("PASS: contraseña de usuario real verificada.");
                    MfaVerificationService mfa = new MfaVerificationService(new MfaRepository(database), cipher);
                    success = verifyMfa(console, password, mfa);
                }
                else
                {
                    System.err.println("FAIL: no se verificó la contraseña.");
                }
            }
            catch (CryptographyException exception)
            {
                System.err.println("FAIL: no fue posible cargar la protección MFA.");
            }
            catch (InvalidPathException exception)
            {
                System.err.println("FAIL: ruta inválida.");
            }
            catch (IOError exception)
            {
                System.err.println("FAIL: no fue posible leer la consola.");
            }
        }

        return success;
    }

    private boolean verifyMfa(Console console, PasswordVerification password, MfaVerificationService mfa)
    {
        boolean success = false;
        char[] code = null;
        char[] replay = null;
        try
        {
            code = console.readPassword("Código MFA actual (distinto al de inscripción): ");
            if (code != null)
            {
                replay = Arrays.copyOf(code, code.length);
                MfaVerification invalid = mfa.verify(password.getIdentity(), new ReadOnceSecret(new char[]{'x'}));
                MfaVerification accepted = mfa.verify(password.getIdentity(), new ReadOnceSecret(code));
                if (invalid == MfaVerification.REJECTED && accepted == MfaVerification.VERIFIED)
                {
                    System.out.println("PASS: código MFA válido y formato inválido rechazado.");
                    MfaVerification repeated = mfa.verify(password.getIdentity(), new ReadOnceSecret(replay));
                    success = repeated == MfaVerification.REJECTED;
                    if (success)
                    {
                        System.out.println("PASS: reutilización del código MFA rechazada.");
                    }
                }
                if (!success)
                {
                    System.err.println("FAIL: no se verificaron todos los escenarios MFA.");
                }
            }
        }
        catch (IOError exception)
        {
            System.err.println("FAIL: no fue posible leer el código MFA.");
        }
        finally
        {
            if (code != null)
            {
                Arrays.fill(code, '\0');
            }
            if (replay != null)
            {
                Arrays.fill(replay, '\0');
            }
        }

        return success;
    }
}
