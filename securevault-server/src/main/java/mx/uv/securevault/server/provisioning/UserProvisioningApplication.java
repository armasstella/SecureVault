package mx.uv.securevault.server.provisioning;

import java.io.Console;
import java.io.IOError;
import java.io.IOException;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;
import java.util.logging.Logger;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.security.authentication.MfaSecretCipher;
import mx.uv.securevault.security.authentication.PasswordHasher;
import mx.uv.securevault.security.authentication.TotpVerifier;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.Sha256Hasher;

public final class UserProvisioningApplication
{
    private static final int ARGUMENT_COUNT = 4;
    private static final long OPERATOR_ID = 1L;
    private static final long AUTHORIZER_ID = 2L;
    private static final long AUDITOR_ID = 3L;
    private static final int MIN_PASSWORD_LENGTH = 12;
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final int RSA_KEY_BITS = 2048;
    private static final int SIGNATURE_USAGE_INDEX = 0;
    private static final int MAX_PUBLIC_KEY_BYTES = 512;
    private static final int MAX_CERTIFICATE_BYTES = 16 * 1024;
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final String HEX_ALPHABET = "0123456789ABCDEF";
    private static final Logger LOGGER = Logger.getLogger(UserProvisioningApplication.class.getName());
    private final Console console;
    private final TotpVerifier verifier = new TotpVerifier();

    private UserProvisioningApplication(Console console)
    {
        this.console = console;
    }

    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();
        if (console != null && args.length == ARGUMENT_COUNT)
        {
            UserProvisioningApplication application = new UserProvisioningApplication(console);
            success = application.provision(args);
        }
        else
        {
            LOGGER.severe("Indica usuario, almacén MFA, certificado público de firma (o -) y archivo SQL nuevo.");
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private boolean provision(String[] args)
    {
        boolean success = false;
        UserIdentity identity = findInitialIdentity(args[0]);
        if (identity != null)
        {
            try (MfaSecretCipher cipher = MfaSecretCipher.read(console, Paths.get(args[1])))
            {
                Path output = Paths.get(args[3]);
                if (Files.exists(output))
                {
                    LOGGER.warning("El archivo SQL ya existe. No se sobrescribirá.");
                }
                else
                {
                    byte[] publicKey = readSigningKey(identity.getRole(), args[2]);
                    String sql = prepareAccount(identity, cipher, publicKey);
                    if (sql != null)
                    {
                        writeScript(output, sql);
                        success = true;
                        System.out.println("Script local generado. Aplica el SQL como administrador y comprueba una fila modificada.");
                    }
                }
            }
            catch (CryptographyException exception)
            {
                System.err.println("No fue posible aprovisionar la cuenta.");
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe("No fue posible preparar las credenciales criptográficas. Tipo: "
                    + exception.getClass().getSimpleName());
            }
            catch (IOException exception)
            {
                LOGGER.severe("No fue posible leer el certificado o guardar el script de aprovisionamiento.");
            }
            catch (InvalidPathException exception)
            {
                LOGGER.severe("Una ruta de aprovisionamiento no es válida.");
            }
            catch (IOError exception)
            {
                LOGGER.severe("No fue posible leer los datos desde la consola.");
            }
        }
        else
        {
            LOGGER.warning("El usuario indicado no corresponde a una cuenta inicial de SecureVault.");
        }

        return success;
    }

    private UserIdentity findInitialIdentity(String username)
    {
        UserIdentity identity = null;
        if ("operator".equals(username))
        {
            identity = new UserIdentity(OPERATOR_ID, Role.OPERATOR);
        }
        else if ("authorizer".equals(username))
        {
            identity = new UserIdentity(AUTHORIZER_ID, Role.AUTHORIZER);
        }
        else if ("auditor".equals(username))
        {
            identity = new UserIdentity(AUDITOR_ID, Role.AUDITOR);
        }

        return identity;
    }

    private byte[] readSigningKey(Role role, String certificatePath) throws IOException, GeneralSecurityException
    {
        byte[] encoded = null;
        if (role == Role.AUDITOR)
        {
            if (!"-".equals(certificatePath))
            {
                throw new GeneralSecurityException("El auditor no requiere certificado de firma.");
            }
        }
        else
        {
            Path certificate = Paths.get(certificatePath);
            if (!Files.isRegularFile(certificate) || Files.size(certificate) > MAX_CERTIFICATE_BYTES)
            {
                throw new GeneralSecurityException("Archivo de certificado de firma inválido.");
            }
            ByteArrayInputStream input = new ByteArrayInputStream(Files.readAllBytes(certificate));
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            X509Certificate signingCertificate = (X509Certificate) factory.generateCertificate(input);
            signingCertificate.checkValidity();
            PublicKey publicKey = signingCertificate.getPublicKey();
            boolean[] usage = signingCertificate.getKeyUsage();
            if (!(publicKey instanceof RSAPublicKey)
                || ((RSAPublicKey) publicKey).getModulus().bitLength() != RSA_KEY_BITS
                || usage == null || usage.length <= SIGNATURE_USAGE_INDEX || !usage[SIGNATURE_USAGE_INDEX])
            {
                throw new GeneralSecurityException("Certificado de firma inválido.");
            }
            encoded = publicKey.getEncoded();
            if (encoded == null || encoded.length == 0 || encoded.length > MAX_PUBLIC_KEY_BYTES)
            {
                throw new GeneralSecurityException("Llave pública de firma inválida.");
            }
        }

        return encoded;
    }

    private String prepareAccount(UserIdentity identity, MfaSecretCipher cipher, byte[] publicKey)
        throws CryptographyException
    {
        String sql = null;
        String passwordHash = readPasswordHash();
        if (passwordHash != null)
        {
            byte[] secret = new byte[TotpVerifier.SECRET_BYTES];
            try
            {
                new SecureRandom().nextBytes(secret);
                long enrollmentStep = confirmEnrollment(secret);
                if (enrollmentStep != TotpVerifier.NO_MATCH)
                {
                    byte[] encryptedSecret = cipher.encrypt(identity.getId(), secret);
                    if (encryptedSecret == null)
                    {
                        throw new GeneralSecurityException("No fue posible proteger el secreto MFA.");
                    }
                    String assignments = credentialAssignments(passwordHash, encryptedSecret, enrollmentStep);
                    sql = buildSql(identity, assignments, publicKey);
                }
                else
                {
                    LOGGER.warning("El código de inscripción no coincide. No se generó el script.");
                }
            }
            catch (GeneralSecurityException exception)
            {
                LOGGER.severe("No fue posible preparar las credenciales MFA. Tipo: "
                    + exception.getClass().getSimpleName());
            }
            catch (ProviderException exception)
            {
                LOGGER.severe("El proveedor criptográfico no pudo preparar las credenciales MFA.");
            }
            finally
            {
                Arrays.fill(secret, (byte) 0);
            }
        }

        return sql;
    }

    private String readPasswordHash() throws CryptographyException
    {
        String passwordHash = null;
        char[] password = null;
        char[] confirmation = null;
        try
        {
            password = console.readPassword("Nueva contraseña de SecureVault (12 a 128 caracteres): ");
            confirmation = console.readPassword("Confirma la nueva contraseña: ");
            if (password != null && password.length >= MIN_PASSWORD_LENGTH
                && password.length <= MAX_PASSWORD_LENGTH && Arrays.equals(password, confirmation))
            {
                passwordHash = new PasswordHasher().hash(password);
            }
            if (passwordHash == null)
            {
                LOGGER.warning("La contraseña no cumple la longitud requerida, su formato es inválido o no coincide.");
            }
        }
        catch (IOError exception)
        {
            LOGGER.severe("No fue posible leer la contraseña de la cuenta.");
        }
        finally
        {
            clear(password);
            clear(confirmation);
        }

        return passwordHash;
    }

    private long confirmEnrollment(byte[] secret) throws GeneralSecurityException
    {
        long step = TotpVerifier.NO_MATCH;
        char[] enrollmentKey = encodeBase32(secret);
        char[] code = null;
        try
        {
            console.writer().println("Registra la siguiente clave en tu autenticador TOTP (SHA-1, 6 dígitos, 30 segundos):");
            console.writer().println(enrollmentKey);
            console.writer().flush();
            code = console.readPassword("Código actual de la aplicación autenticadora: ");
            step = verifier.matchStep(secret, code, Instant.now().getEpochSecond());
        }
        catch (IOError exception)
        {
            LOGGER.warning("No fue posible confirmar la inscripción MFA.");
        }
        finally
        {
            clear(enrollmentKey);
            clear(code);
        }

        return step;
    }

    private char[] encodeBase32(byte[] secret)
    {
        char[] encoded = new char[(secret.length * Byte.SIZE + 4) / 5];
        int buffer = 0;
        int bits = 0;
        int index = 0;
        for (byte value : secret)
        {
            buffer = (buffer << Byte.SIZE) | (value & 0xFF);
            bits += Byte.SIZE;
            while (bits >= 5)
            {
                bits -= 5;
                encoded[index++] = BASE32_ALPHABET.charAt((buffer >> bits) & 31);
            }
        }
        if (bits > 0)
        {
            encoded[index] = BASE32_ALPHABET.charAt((buffer << (5 - bits)) & 31);
        }

        return encoded;
    }

    private String credentialAssignments(String passwordHash, byte[] encryptedSecret, long enrollmentStep)
    {
        String assignments = "password_hash = " + hexLiteral(passwordHash.getBytes(StandardCharsets.US_ASCII))
            + ", encrypted_mfa_secret = " + hexLiteral(encryptedSecret)
            + ", last_mfa_step = " + enrollmentStep;

        return assignments;
    }

    private String buildSql(UserIdentity identity, String credentialAssignments, byte[] publicKey)
        throws CryptographyException, GeneralSecurityException
    {
        String signingValues = "signing_public_key = NULL, signing_key_fingerprint = NULL";
        if (publicKey != null)
        {
            byte[] fingerprint = new Sha256Hasher().hash(publicKey).orElse(null);
            if (fingerprint == null)
            {
                throw new GeneralSecurityException("No fue posible obtener la huella de la llave pública.");
            }
            signingValues = "signing_public_key = " + hexLiteral(publicKey)
                + ", signing_key_fingerprint = " + hexLiteral(fingerprint);
        }
        String roleCode = identity.getRole().name();
        String username = roleCode.toLowerCase(Locale.ROOT);
        String sql = "USE securevault;\nSTART TRANSACTION;\nUPDATE users SET "
            + credentialAssignments + ", " + signingValues
            + ", active = TRUE WHERE id = " + identity.getId() + " AND username = '" + username
            + "' AND role_code = '" + roleCode + "' AND active = FALSE;\n"
            + "SELECT ROW_COUNT() AS provisioned_rows;\nCOMMIT;\n";

        return sql;
    }

    private String hexLiteral(byte[] bytes)
    {
        StringBuilder hex = new StringBuilder("X'");
        for (byte value : bytes)
        {
            hex.append(HEX_ALPHABET.charAt((value & 0xFF) >>> 4));
            hex.append(HEX_ALPHABET.charAt(value & 0x0F));
        }
        hex.append("'");
        String literal = hex.toString();

        return literal;
    }

    private void writeScript(Path output, String sql) throws IOException
    {
        Files.write(output, sql.getBytes(StandardCharsets.US_ASCII), StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE);
    }

    private void clear(char[] characters)
    {
        if (characters != null)
        {
            Arrays.fill(characters, '\0');
        }
    }
}
