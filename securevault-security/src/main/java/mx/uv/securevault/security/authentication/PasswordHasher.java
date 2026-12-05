package mx.uv.securevault.security.authentication;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import mx.uv.securevault.security.exceptions.CryptographyException;
import org.bouncycastle.crypto.CryptoServiceConstraintsException;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

public final class PasswordHasher
{
    private static final int MEMORY_KIB = 19 * 1024;
    private static final int ITERATIONS = 2;
    private static final int PARALLELISM = 1;
    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final int MAX_UTF8_BYTES_PER_CHAR = 3;
    private static final String PREFIX = "$argon2id$v=19$m=" + MEMORY_KIB
        + ",t=" + ITERATIONS + ",p=" + PARALLELISM + "$";
    private static final Pattern HASH_PATTERN = Pattern.compile(Pattern.quote(PREFIX)
        + "([A-Za-z0-9+/]{21}[AQgw])\\$([A-Za-z0-9+/]{42}[AEIMQUYcgkosw048])");
    private static final Base64.Encoder ENCODER = Base64.getEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getDecoder();

    private static final Logger LOGGER = Logger.getLogger(PasswordHasher.class.getName());

    public Optional<String> hash(char[] password) throws CryptographyException
    {
        Optional<String> result = Optional.empty();
        byte[] passwordBytes = consumePassword(password);

        if (passwordBytes.length > 0)
        {
            byte[] salt = new byte[SALT_LENGTH];
            byte[] hash = new byte[HASH_LENGTH];

            try
            {
                SecureRandom secureRandom = new SecureRandom();
                secureRandom.nextBytes(salt);

                deriveHash(passwordBytes, salt, hash);
                result = Optional.of(PREFIX + ENCODER.encodeToString(salt)
                    + "$" + ENCODER.encodeToString(hash));
            }
            catch (ProviderException exception)
            {
                LOGGER.log(Level.SEVERE, "No fue posible generar el salt. Tipo: {0}",
                    exception.getClass().getSimpleName());
                throw new CryptographyException("No fue posible generar el salt.", exception);
            }
            finally
            {
                Arrays.fill(passwordBytes, (byte) 0);
                Arrays.fill(salt, (byte) 0);
                Arrays.fill(hash, (byte) 0);
            }
        }

        return result;
    }

    public boolean verify(char[] password, String storedHash) throws CryptographyException
    {
        boolean verified = false;
        byte[] passwordBytes = consumePassword(password);
        byte[] salt = new byte[0];
        byte[] expectedHash = new byte[0];
        byte[] actualHash = new byte[HASH_LENGTH];

        try
        {
            if (passwordBytes.length > 0 && storedHash != null)
            {
                Matcher matcher = HASH_PATTERN.matcher(storedHash);

                if (matcher.matches())
                {
                    salt = DECODER.decode(matcher.group(1));
                    expectedHash = DECODER.decode(matcher.group(2));

                    deriveHash(passwordBytes, salt, actualHash);
                    verified = MessageDigest.isEqual(expectedHash, actualHash);
                }
            }
        }
        catch (IllegalArgumentException exception)
        {
            LOGGER.log(Level.SEVERE, "No fue posible decodificar el hash almacenado. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException("No fue posible verificar la contraseña.", exception);
        }
        finally
        {
            Arrays.fill(passwordBytes, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(expectedHash, (byte) 0);
            Arrays.fill(actualHash, (byte) 0);
        }

        return verified;
    }

    private byte[] consumePassword(char[] password)
    {
        byte[] encoded = new byte[0];

        if (password != null)
        {
            if (password.length > 0 && password.length <= MAX_PASSWORD_LENGTH)
            {
                CharsetEncoder encoder = StandardCharsets.UTF_8.newEncoder();
                ByteBuffer buffer = ByteBuffer.allocate(password.length * MAX_UTF8_BYTES_PER_CHAR);

                if (encoder.encode(CharBuffer.wrap(password), buffer, true).isUnderflow()
                    && encoder.flush(buffer).isUnderflow())
                {
                    encoded = Arrays.copyOf(buffer.array(), buffer.position());
                }

                Arrays.fill(buffer.array(), (byte) 0);
            }

            Arrays.fill(password, '\0');
        }

        return encoded;
    }

    private void deriveHash(byte[] password, byte[] salt, byte[] hash) throws CryptographyException
    {
        Argon2Parameters.Builder builder = null;
        Argon2Parameters parameters = null;

        try
        {
            builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id);
            builder.withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(MEMORY_KIB)
                .withIterations(ITERATIONS)
                .withParallelism(PARALLELISM)
                .withSalt(salt);
            parameters = builder.build();
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(parameters);
            if (generator.generateBytes(password, hash) != HASH_LENGTH)
            {
                LOGGER.severe("Argon2id no produjo un hash de la longitud esperada.");
                throw new CryptographyException("No fue posible procesar la contraseña.");
            }
        }
        catch (ProviderException exception)
        {
            LOGGER.log(Level.SEVERE, "El proveedor criptográfico falló durante Argon2id. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException("No fue posible procesar la contraseña.", exception);
        }
        catch (CryptoServiceConstraintsException exception)
        {
            LOGGER.log(Level.SEVERE, "Argon2id rechazado por las restricciones criptográficas. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException("No fue posible procesar la contraseña.", exception);
        }
        catch (UnsupportedOperationException exception)
        {
            LOGGER.log(Level.SEVERE, "La versión o variante de Argon2id no es compatible. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException("No fue posible procesar la contraseña.", exception);
        }
        catch (IllegalArgumentException exception)
        {
            LOGGER.log(Level.SEVERE, "Argon2id recibió parámetros incompatibles. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException("No fue posible procesar la contraseña.", exception);
        }
        catch (IllegalStateException exception)
        {
            LOGGER.log(Level.SEVERE, "Argon2id presenta un estado o configuración inválidos. Tipo: {0}",
                exception.getClass().getSimpleName());
            throw new CryptographyException("No fue posible procesar la contraseña.", exception);
        }
        finally
        {
            if (parameters != null)
            {
                parameters.clear();
            }

            if (builder != null)
            {
                builder.clear();
            }
        }
    }
}
