package mx.uv.securevault.server.service;

import java.io.Console;
import java.util.Arrays;
import mx.uv.securevault.dataaccess.connection.DatabaseConfiguration;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.dataaccess.repository.UserRepository;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserCredentials;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.domain.primitives.Username;
import mx.uv.securevault.domain.repository.IUserRepository;
import mx.uv.securevault.security.authentication.PasswordHasher;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class PasswordVerificationSmokeTest
{
    public static void main(String[] args)
    {
        PasswordVerificationSmokeTest test = new PasswordVerificationSmokeTest();
        boolean success = false;
        try
        {
            test.verifySyntheticAccounts();
            success = true;
            if (args.length == 1)
            {
                success = test.verifyDatabase(args[0]);
            }
            else if (args.length != 0)
            {
                success = false;
            }
        }
        catch (CryptographyException exception)
        {
            System.err.println("FAIL: error criptográfico durante la prueba.");
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private void verifySyntheticAccounts() throws CryptographyException
    {
        require(Username.isValid("operator_01"), "Nombre válido");
        require(!Username.isValid("Operator"), "Mayúsculas rechazadas");
        require(Username.create(" operator ") == null, "Espacios rechazados");
        require(Username.create(null) == null, "Nombre ausente");
        PasswordHasher hasher = new PasswordHasher();
        String passwordHash = hasher.hash(testPassword());
        require(passwordHash != null, "Generación de hash sintético");
        UserIdentity identity = new UserIdentity(1L, Role.OPERATOR);
        UserCredentials active = new UserCredentials(identity, passwordHash, true);
        UserCredentials disabled = new UserCredentials(identity, passwordHash, false);
        IUserRepository repository = username -> active;
        PasswordVerificationService service = new PasswordVerificationService(repository, hasher);
        char[] source = testPassword();
        ReadOnceSecret secret = new ReadOnceSecret(source);
        PasswordVerification verified = service.verify("operator", secret);
        require(verified.getStatus() == PasswordVerification.Status.FIRST_FACTOR_VERIFIED
            && verified.getIdentity() != null && verified.getIdentity().getId() == 1L
            && verified.getIdentity().getRole() == Role.OPERATOR, "Primer factor correcto");
        require(Arrays.equals(source, new char[source.length]) && secret.readOnce().length == 0,
            "Consumo de contraseña");
        requireRejected(service.verify("operator", secret), "Secreto reutilizado");
        requireRejected(service.verify("operator", new ReadOnceSecret(new char[]{'x'})), "Contraseña incorrecta");
        requireRejected(service.verify("operator' OR '1'='1", new ReadOnceSecret(testPassword())),
            "Entrada SQL inválida");
        requireRejected(service.verify("operator", new ReadOnceSecret(new char[129])), "Longitud excesiva");
        service = new PasswordVerificationService(username -> disabled, hasher);
        requireRejected(service.verify("operator", new ReadOnceSecret(testPassword())), "Cuenta deshabilitada");
        service = new PasswordVerificationService(username -> null, hasher);
        requireRejected(service.verify("unknown", new ReadOnceSecret(testPassword())), "Cuenta inexistente");
        service = new PasswordVerificationService(username -> {
            throw new PersistenceException("Fallo simulado.");
        }, hasher);
        requireError(service.verify("operator", new ReadOnceSecret(testPassword())), "Fallo de persistencia");
        UserCredentials corrupt = new UserCredentials(identity, "invalid", true);
        service = new PasswordVerificationService(username -> corrupt, hasher);
        requireError(service.verify("operator", new ReadOnceSecret(testPassword())), "Hash malformado");
        System.out.println("PASS: autenticación primaria con identidades sintéticas.");
    }

    private boolean verifyDatabase(String trustStorePath)
    {
        boolean success = false;
        Console console = System.console();
        if (console != null)
        {
            MySqlConnectionFactory configuredDatabase = new DatabaseConfiguration().read(console, trustStorePath);
            if (configuredDatabase != null)
            {
                try (MySqlConnectionFactory database = configuredDatabase)
                {
                    UserRepository repository = new UserRepository(database);
                    PasswordVerificationService service = new PasswordVerificationService(repository, new PasswordHasher());
                    requireDisabled(repository, "operator", Role.OPERATOR);
                    requireDisabled(repository, "authorizer", Role.AUTHORIZER);
                    requireDisabled(repository, "auditor", Role.AUDITOR);
                    requireRejected(service.verify("operator", new ReadOnceSecret(testPassword())), "Operador inactivo");
                    requireRejected(service.verify("authorizer", new ReadOnceSecret(testPassword())), "Autorizador inactivo");
                    requireRejected(service.verify("auditor", new ReadOnceSecret(testPassword())), "Auditor inactivo");
                    requireRejected(service.verify("unknown_4_1", new ReadOnceSecret(testPassword())), "Usuario inexistente");
                    success = true;
                    System.out.println("PASS: consulta JDBC y rechazo de usuarios no aprovisionados.");
                }
                catch (PersistenceException exception)
                {
                    System.err.println("FAIL: no fue posible consultar los usuarios.");
                }
            }
        }

        return success;
    }

    private void requireDisabled(UserRepository repository, String username, Role role) throws PersistenceException
    {
        UserCredentials account = repository.findByUsername(
            Username.create(username));
        require(account != null && !account.isActive()
            && account.getIdentity().getRole() == role, "Cuenta inicial y rol: " + username);
    }

    private void requireRejected(PasswordVerification verification, String message)
    {
        require(verification.getStatus() == PasswordVerification.Status.REJECTED
            && verification.getIdentity() == null, message);
    }

    private void requireError(PasswordVerification verification, String message)
    {
        require(verification.getStatus() == PasswordVerification.Status.ERROR
            && verification.getIdentity() == null, message);
    }

    private void require(boolean condition, String message)
    {
        if (!condition)
        {
            throw new AssertionError(message);
        }
    }

    private char[] testPassword()
    {
        char[] password = {'S', 'y', 'n', 't', 'h', 'e', 't', 'i', 'c', '!', '4', '1'};

        return password;
    }
}
