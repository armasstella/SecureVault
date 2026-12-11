package mx.uv.securevault.server.service;

import java.io.Console;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.ProviderException;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.logging.Logger;
import javax.crypto.SecretKey;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.HmacSha256;
import mx.uv.securevault.security.tls.KeyStoreLoader;
import mx.uv.securevault.security.configuration.PasswordReader;

public final class JwtTokenService implements AutoCloseable
{
    private static final int KEY_BYTES = 32;
    private static final int MAX_TOKEN_LENGTH = 1024;
    private static final long LIFETIME_SECONDS = 900L;
    private static final long MILLIS_PER_SECOND = 1000L;
    private static final String KEY_ALIAS = "jwt-key";
    private static final String ALGORITHM = "HmacSHA256";
    private static final String ALGORITHM_OID = "1.2.840.113549.2.9";
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();
    private static final String HEADER = ENCODER.encodeToString(
        "{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
    private static final String PAYLOAD_PREFIX = "{\"iss\":\"SecureVault\",\"aud\":\"SecureVault-Core\",\"sub\":\"";
    private static final Pattern PAYLOAD = Pattern.compile(Pattern.quote(PAYLOAD_PREFIX)
        + "([1-9][0-9]{0,18})\",\"role\":\"(OPERATOR|AUTHORIZER|AUDITOR)\",\"iat\":"
        + "([1-9][0-9]{0,11}),\"exp\":([1-9][0-9]{0,11}),\"jti\":\""
        + "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\"\\}");
    private static final Pattern SEGMENT = Pattern.compile("[A-Za-z0-9_-]+");
    private static final Logger LOGGER = Logger.getLogger(JwtTokenService.class.getName());
    private final HmacSha256 hmac = new HmacSha256();
    private final byte[] key;
    private final Clock clock;
    private boolean closed;

    JwtTokenService(byte[] key, Clock clock)
    {
        this.key = Arrays.copyOf(key, key.length);
        this.clock = clock;
    }

    public static JwtTokenService read(Console console, Path path) throws CryptographyException
    {
        JwtTokenService tokens;
        char[] password = PasswordReader.read(console, "Contraseña del almacén de protección MFA y JWT: ");
        try
        {
            tokens = read(new KeyStoreLoader().load(path, password), password);
        }
        finally
        {
            if (password != null)
            {
                Arrays.fill(password, '\0');
            }
        }

        return tokens;
    }

    public static JwtTokenService read(KeyStore store, char[] password) throws CryptographyException
    {
        JwtTokenService tokens;
        byte[] encodedKey = null;
        try
        {
            Key storedKey = store.getKey(KEY_ALIAS, password);
            if (storedKey instanceof SecretKey
                && (ALGORITHM.equalsIgnoreCase(storedKey.getAlgorithm())
                || ALGORITHM_OID.equals(storedKey.getAlgorithm())))
            {
                encodedKey = storedKey.getEncoded();
            }
            if (encodedKey == null || encodedKey.length != KEY_BYTES)
            {
                throw new GeneralSecurityException("Llave JWT inválida.");
            }
            tokens = new JwtTokenService(encodedKey, Clock.systemUTC());
        }
        catch (GeneralSecurityException exception)
        {
            LOGGER.severe("No fue posible recuperar la llave JWT.");
            throw new CryptographyException("No fue posible preparar la firma JWT.", exception);
        }
        catch (ProviderException exception)
        {
            LOGGER.severe("El proveedor criptográfico no pudo recuperar la llave JWT.");
            throw new CryptographyException("No fue posible preparar la firma JWT.", exception);
        }
        finally
        {
            if (encodedKey != null)
            {
                Arrays.fill(encodedKey, (byte) 0);
            }
        }
        return tokens;
    }

    synchronized String issue(UserIdentity identity) throws GeneralSecurityException
    {
        ensureOpen();
        String token = null;
        if (identity != null && identity.getId() > 0 && identity.getRole() != null)
        {
            long issuedAt = clock.instant().getEpochSecond();
            long expiresAt = issuedAt + LIFETIME_SECONDS;
            String payload = PAYLOAD_PREFIX + identity.getId() + "\",\"role\":\""
                + identity.getRole().name() + "\",\"iat\":" + issuedAt + ",\"exp\":"
                + expiresAt + ",\"jti\":\"" + UUID.randomUUID() + "\"}";
            String unsignedToken = HEADER + "." + ENCODER.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
            byte[] signature = hmac.generate(unsignedToken.getBytes(StandardCharsets.US_ASCII), key).orElse(null);
            if (signature != null)
            {
                token = unsignedToken + "." + ENCODER.encodeToString(signature);
                Arrays.fill(signature, (byte) 0);
            }
        }
        return token;
    }

    synchronized JwtClaims verify(String token) throws GeneralSecurityException
    {
        ensureOpen();
        JwtClaims claims = null;
        if (token != null && token.length() <= MAX_TOKEN_LENGTH)
        {
            String[] parts = token.split("\\.", -1);
            if (hasValidStructure(parts))
            {
                claims = verifyParts(parts);
            }
        }
        return claims;
    }

    private boolean hasValidStructure(String[] parts)
    {
        boolean valid = parts.length == 3 && HEADER.equals(parts[0])
            && SEGMENT.matcher(parts[1]).matches() && parts[2].length() == 43
            && SEGMENT.matcher(parts[2]).matches();
        return valid;
    }

    private JwtClaims verifyParts(String[] parts) throws GeneralSecurityException
    {
        JwtClaims claims = null;
        byte[] signature = null;
        byte[] payload = null;
        try
        {
            signature = DECODER.decode(parts[2]);
            payload = DECODER.decode(parts[1]);
            String unsignedToken = parts[0] + "." + parts[1];
            if (ENCODER.encodeToString(signature).equals(parts[2])
                && ENCODER.encodeToString(payload).equals(parts[1])
                && hmac.verify(unsignedToken.getBytes(StandardCharsets.US_ASCII), key, signature))
            {
                claims = parseClaims(new String(payload, StandardCharsets.UTF_8));
            }
        }
        catch (IllegalArgumentException exception)
        {
            claims = null;
        }
        finally
        {
            if (signature != null)
            {
                Arrays.fill(signature, (byte) 0);
            }
            if (payload != null)
            {
                Arrays.fill(payload, (byte) 0);
            }
        }
        return claims;
    }

    private JwtClaims parseClaims(String payload)
    {
        JwtClaims claims = null;
        Matcher matcher = PAYLOAD.matcher(payload);
        if (matcher.matches())
        {
            try
            {
                long userId = Long.parseLong(matcher.group(1));
                Role role = Role.valueOf(matcher.group(2));
                long issuedAt = Long.parseLong(matcher.group(3));
                long expiresAt = Long.parseLong(matcher.group(4));
                long now = clock.instant().getEpochSecond();
                if (issuedAt <= now && now < expiresAt && expiresAt - issuedAt == LIFETIME_SECONDS)
                {
                    claims = new JwtClaims(new UserIdentity(userId, role), expiresAt * MILLIS_PER_SECOND);
                }
            }
            catch (NumberFormatException exception)
            {
                claims = null;
            }
        }
        return claims;
    }

    private void ensureOpen() throws GeneralSecurityException
    {
        if (closed || key.length != KEY_BYTES)
        {
            throw new GeneralSecurityException("La firma JWT no está disponible.");
        }
    }

    @Override
    public synchronized void close()
    {
        Arrays.fill(key, (byte) 0);
        closed = true;
    }
}
